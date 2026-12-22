package istio

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/navikt/union-operator/internal/allowlist"
	uniontypes "github.com/navikt/union-operator/internal/types"
	istionetworking "istio.io/client-go/pkg/apis/networking/v1beta1"
	istiosecurity "istio.io/client-go/pkg/apis/security/v1beta1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

func (r *Reconciler) CleanupAllResources(ctx context.Context, utsa *uniontypes.TeamServiceAccounts) error {
	log := logf.FromContext(ctx)

	if err := r.CleanupUTSAServiceAccountAuthzPolicies(ctx, utsa); err != nil {
		return err
	}

	log.Info("Completed cleanup of all istio resources for deleted UnionTeamServiceAccounts",
		"project", utsa.Project,
		"domain", utsa.Domain,
	)

	return nil
}

func (r *Reconciler) CleanupUnusedHosts(ctx context.Context, utsas []uniontypes.TeamServiceAccounts) error {
	if err := r.cleanupInternalHosts(ctx, utsas); err != nil {
		return err
	}

	if err := r.cleanupExternalHosts(ctx, utsas); err != nil {
		return err
	}

	return nil
}

func (r *Reconciler) retireCloudSQLRouting(ctx context.Context, reader client.Reader) error {
	gateway := &istionetworking.Gateway{}
	err := reader.Get(ctx, client.ObjectKey{Namespace: EgressNamespace, Name: cloudSQLGatewayName}, gateway)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if gateway.Labels[managedByLabel] != managedByValue {
		return fmt.Errorf("cannot retire Cloud SQL Gateway %s: resource is not managed by union-operator", gateway.Name)
	}

	for _, server := range gateway.Spec.Servers {
		if server.GetPort().GetNumber() != cloudSQLPort || server.GetPort().GetProtocol() != tlsProtocol {
			return fmt.Errorf("cannot retire Cloud SQL Gateway %s: unexpected listener", gateway.Name)
		}
	}
	for _, server := range gateway.Spec.Servers {
		for _, host := range server.Hosts {
			if err := r.retireCloudSQLHost(ctx, reader, host); err != nil {
				return err
			}
		}
	}
	return r.deleteRetiredResource(ctx, gateway)
}

func (r *Reconciler) retireCloudSQLHost(ctx context.Context, reader client.Reader, host string) error {
	ip, ok := strings.CutSuffix(host, ".cloudsql")
	if !ok {
		return fmt.Errorf("unexpected host on managed Cloud SQL Gateway: %q", host)
	}
	name := "cloudsql-" + ip
	for _, resource := range []struct {
		name string
		obj  client.Object
	}{
		{name, &istionetworking.VirtualService{}},
		{name, &istionetworking.ServiceEntry{}},
		{name + "-to-gateway", &istionetworking.DestinationRule{}},
		{name + "-from-gateway", &istionetworking.DestinationRule{}},
	} {
		err := reader.Get(ctx, client.ObjectKey{Namespace: EgressNamespace, Name: resource.name}, resource.obj)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return err
		}
		labels := resource.obj.GetLabels()
		if labels[managedByLabel] != managedByValue || labels["host"] != hostLabelValue(host) || labels[externalTLSLabel] == externalTLSValue {
			continue
		}
		if err := r.deleteRetiredResource(ctx, resource.obj); err != nil {
			return err
		}
	}

	var policies istiosecurity.AuthorizationPolicyList
	if err := reader.List(ctx, &policies, inEgressNamespace(), client.MatchingLabels{
		managedByLabel: managedByValue, "host": hostLabelValue(host), "host-type": hostTypeLabelExternal,
	}); err != nil {
		return err
	}
	for _, policy := range policies.Items {
		rules := policy.Spec.Rules
		if policy.Labels[externalTLSLabel] == externalTLSValue || len(rules) != 1 || len(rules[0].GetWhen()) != 1 {
			continue
		}
		condition := rules[0].GetWhen()[0]
		if condition.GetKey() == "connection.sni" && slices.Equal(condition.GetValues(), []string{host}) {
			if err := r.deleteRetiredResource(ctx, policy); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *Reconciler) deleteRetiredResource(ctx context.Context, obj client.Object) error {
	return client.IgnoreNotFound(r.Delete(ctx, obj, client.Preconditions{
		UID: new(obj.GetUID()), ResourceVersion: new(obj.GetResourceVersion()),
	}))
}

// CleanupUTSAServiceAccountAuthzPolicies also removes owned policies for accounts
// that were removed from the spec before the UTSA was deleted.
func (r *Reconciler) CleanupUTSAServiceAccountAuthzPolicies(ctx context.Context, utsa *uniontypes.TeamServiceAccounts) error {
	return r.cleanupOwnedServiceAccountAuthzPolicies(ctx, utsa, nil)
}

// PruneServiceAccountAuthzPolicies removes policies for deleted accounts
// and legacy external policies for hosts no longer allowed by a retained account.
func (r *Reconciler) PruneServiceAccountAuthzPolicies(ctx context.Context, utsa *uniontypes.TeamServiceAccounts) error {
	currentSAs := make(map[string]map[string]struct{}, len(utsa.ServiceAccounts))
	for _, sa := range utsa.ServiceAccounts {
		hosts := make(map[string]struct{}, len(sa.ExternalAllowlist))
		for _, host := range sa.ExternalAllowlist {
			hosts[hostLabelValue(host.Host)] = struct{}{}
		}
		currentSAs[sa.Name] = hosts
	}
	return r.cleanupOwnedServiceAccountAuthzPolicies(ctx, utsa, currentSAs)
}

func (r *Reconciler) cleanupOwnedServiceAccountAuthzPolicies(
	ctx context.Context,
	utsa *uniontypes.TeamServiceAccounts,
	keep map[string]map[string]struct{},
) error {
	env := utsa.UnionEnv
	if env.OwnerUID() == "" {
		return fmt.Errorf("could not clean up AuthorizationPolicies without a UTSA UID")
	}
	accounts := &corev1.ServiceAccountList{}
	if err := r.List(ctx, accounts, client.InNamespace(env.Namespace())); err != nil {
		return err
	}
	owned := make(map[string]struct{}, len(accounts.Items))
	if keep == nil {
		for _, sa := range utsa.ServiceAccounts {
			owned[sa.Name] = struct{}{}
		}
	}
	for _, account := range accounts.Items {
		if env.Owns(&account) {
			owned[account.Name] = struct{}{}
		} else {
			delete(owned, account.Name)
		}
	}

	apList := &istiosecurity.AuthorizationPolicyList{}
	if err := r.List(ctx, apList, inEgressNamespace(), client.MatchingLabels{
		"project":      env.Project,
		"domain":       env.Domain,
		managedByLabel: managedByValue,
	}); err != nil {
		return err
	}

	var errs []error
	for _, ap := range apList.Items {
		saName := ap.Labels["service-account"]
		if hosts, retained := keep[saName]; retained {
			host := ap.Labels["host"]
			if host == "" || ap.Labels["host-type"] != hostTypeLabelExternal || ap.Labels[externalTLSLabel] == externalTLSValue {
				continue
			}
			if _, allowed := hosts[host]; allowed {
				continue
			}
		}
		if _, ok := owned[saName]; !ok {
			logf.FromContext(ctx).V(1).Info("Left AuthorizationPolicy unchanged: no matching ServiceAccount owned by this UTSA",
				"serviceAccount", saName, "utsa", env.UTSAOwnerReference.Name, "project", env.Project, "domain", env.Domain,
				"authorizationPolicy", ap.Name)
			continue
		}
		if err := r.Delete(ctx, ap, client.Preconditions{
			UID: new(ap.UID), ResourceVersion: new(ap.ResourceVersion),
		}); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			errs = append(errs, fmt.Errorf("delete obsolete AuthorizationPolicy %s: %w", ap.Name, err))
			continue
		}
		logf.FromContext(ctx).Info("Deleted obsolete AuthorizationPolicy",
			"name", ap.Name,
			"namespace", ap.Namespace,
			"serviceAccount", saName,
			"project", env.Project,
			"domain", env.Domain,
		)
	}

	return errors.Join(errs...)
}

func (r *Reconciler) cleanupInternalHosts(ctx context.Context, utsas []uniontypes.TeamServiceAccounts) error {
	for _, utsa := range utsas {
		for _, sa := range utsa.ServiceAccounts {
			account := &corev1.ServiceAccount{}
			if err := r.Get(ctx, types.NamespacedName{
				Name: sa.Name, Namespace: utsa.UnionEnv.Namespace(),
			}, account); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return err
			}
			if !utsa.Owns(account) {
				continue
			}
			hosts := &istiosecurity.AuthorizationPolicyList{}
			err := r.List(ctx, hosts, inEgressNamespace(), client.MatchingLabels{
				"project":         utsa.Project,
				"domain":          utsa.Domain,
				"service-account": sa.Name,
				"host-type":       hostTypeLabelInternal,
				managedByLabel:    managedByValue,
			})
			if err != nil {
				return err
			}

			for _, host := range hosts.Items {
				if !containsHost(host, sa.InternalAllowlist) {
					if err := r.Delete(ctx, host, client.Preconditions{
						UID: new(host.UID), ResourceVersion: new(host.ResourceVersion),
					}); err != nil && !apierrors.IsNotFound(err) {
						return err
					}
				}
			}
		}
	}

	return nil
}

func containsHost(existing *istiosecurity.AuthorizationPolicy, internalAllowlist []allowlist.Host) bool {
	for _, host := range internalAllowlist {
		if existing.Labels["parent-host"] == host.LabelValue() {
			return true
		}
	}
	return false
}

func (r *Reconciler) cleanupExternalHosts(ctx context.Context, utsas []uniontypes.TeamServiceAccounts) error {
	log := logf.FromContext(ctx)

	externalHostsInUse := make(map[string]bool)
	for _, utsa := range utsas {
		for _, sa := range utsa.ServiceAccounts {
			for _, host := range sa.ExternalAllowlist {
				externalHostsInUse[host.Host] = true
			}
		}
	}

	gateway := &istionetworking.Gateway{}
	err := r.Get(ctx, types.NamespacedName{Name: externalGatewayName, Namespace: EgressNamespace}, gateway)
	if err != nil {
		if apierrors.IsNotFound(err) {
			log.Info("Gateway not found, skipping cleanup")
			return nil
		}
		return err
	}

	for _, server := range gateway.Spec.Servers {
		if server.Port.Protocol == httpsProtocol {
			for _, host := range server.Hosts {
				if _, ok := externalHostsInUse[host]; !ok {
					if err := r.removeExternalHost(ctx, host); err != nil {
						return err
					}
				}
			}
			hosts := slices.Collect(maps.Keys(externalHostsInUse))
			slices.Sort(hosts)
			server.Hosts = hosts

			if len(hosts) == 0 {
				return r.Delete(ctx, gateway)
			}

			if err := r.Update(ctx, gateway); err != nil {
				return err
			}
		}
	}

	return nil
}

func (r *Reconciler) removeExternalHost(ctx context.Context, host string) error {
	var errs []error
	for _, list := range []client.ObjectList{
		&istionetworking.ServiceEntryList{},
		&istionetworking.VirtualServiceList{},
		&istionetworking.DestinationRuleList{},
		&istiosecurity.AuthorizationPolicyList{},
	} {
		if err := r.removeByHostLabel(ctx, host, list); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (r *Reconciler) removeByHostLabel(ctx context.Context, host string, list client.ObjectList) error {
	if err := r.List(ctx, list, inEgressNamespace(), matchingHostLabel(host), client.MatchingLabels{managedByLabel: managedByValue}); err != nil {
		return err
	}

	items, err := meta.ExtractList(list)
	if err != nil {
		return err
	}

	var errs []error
	for _, item := range items {
		if obj, ok := item.(client.Object); ok {
			if obj.GetLabels()[externalTLSLabel] == externalTLSValue {
				continue
			}
			if err := r.deleteRetiredResource(ctx, obj); err != nil {
				errs = append(errs, err)
			}
		}
	}

	return errors.Join(errs...)
}

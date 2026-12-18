package istio

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"

	uniontypes "github.com/navikt/union-operator/internal/types"
	"google.golang.org/protobuf/proto"
	security "istio.io/api/security/v1beta1"
	istiotype "istio.io/api/type/v1beta1"
	istionetworking "istio.io/client-go/pkg/apis/networking/v1beta1"
	istiosecurity "istio.io/client-go/pkg/apis/security/v1beta1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

const externalTLSGuardName = externalTLSGatewayName + "-default-deny"

type ExternalTLSDestinationError struct {
	err error
}

func (e *ExternalTLSDestinationError) Error() string { return e.err.Error() }
func (e *ExternalTLSDestinationError) Unwrap() error { return e.err }

// ReconcileExternalTLS manages the shared route set and only grants access to
// service accounts whose live owner matches the requesting UTSA.
func (r *Reconciler) ReconcileExternalTLS(ctx context.Context, reader client.Reader, accounts []uniontypes.ServiceAccount, current types.UID) (err error) {
	defer func() {
		err = errors.Join(err, r.retireCloudSQLRouting(ctx, reader))
	}()
	legacy := legacyRouteIndex(accounts)
	var service *corev1.Service
	var eligible []uniontypes.ServiceAccount
	for _, sa := range accounts {
		if len(sa.CloudSQL)+len(sa.TLSDestinations)+len(sa.TCPDestinations) == 0 {
			continue
		}
		var actual corev1.ServiceAccount
		if err := reader.Get(ctx, client.ObjectKey{Namespace: sa.Namespace(), Name: sa.Name}, &actual); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return err
		}
		if sa.Owns(&actual) && actual.DeletionTimestamp.IsZero() {
			eligible = append(eligible, sa)
		}
	}
	if len(eligible) > 0 {
		var gateway corev1.Service
		err := reader.Get(ctx, client.ObjectKey{Namespace: EgressNamespace, Name: ExternalGatewayServiceName}, &gateway)
		switch {
		case err == nil:
			service = &gateway
		case !apierrors.IsNotFound(err):
			return err
		}
	}

	var rejected error
	for i := range eligible {
		sa := &eligible[i]
		report := func(err error) {
			if sa.OwnerUID() == current && rejected == nil {
				rejected = fmt.Errorf("service account %q: %w", sa.Name, err)
			}
		}
		sa.TLSDestinations = validatedTLSHosts(sa.TLSDestinations, legacy, service, report)
		sa.TCPDestinations = validatedTLSIPs(sa.TCPDestinations, legacy, service, report)
		if len(sa.CloudSQL) > 0 {
			destinations := make([]uniontypes.TCPDestination, 0, len(sa.CloudSQL))
			for _, instance := range sa.CloudSQL {
				ip, err := netip.ParseAddr(instance.IP)
				if err != nil {
					report(fmt.Errorf("invalid Cloud SQL IP: %w", err))
					continue
				}
				destinations = append(destinations, uniontypes.TCPDestination{IP: ip.Unmap(), Ports: []int32{cloudSQLPort}})
			}
			valid := validatedTLSIPs(destinations, legacy, service, report)
			sa.TCPDestinations = append(slices.Clip(sa.TCPDestinations), valid...)
		}
	}
	bundle, err := BuildExternalTLSResources(eligible, service)
	if err != nil {
		return err
	}
	if err := r.syncExternalTLS(ctx, reader, bundle); err != nil {
		return err
	}
	if rejected != nil {
		return &ExternalTLSDestinationError{err: rejected}
	}
	return nil
}

func validatedTLSHosts(destinations []uniontypes.TLSDestination, legacy legacyRoutes, service *corev1.Service, report func(error)) []uniontypes.TLSDestination {
	var valid []uniontypes.TLSDestination
	for _, dest := range destinations {
		if err := legacy.checkHost(dest.Host); err != nil {
			report(err)
			continue
		}
		dest.Ports = validatedTLSPorts(dest.Host, dest.Ports, service, report)
		if len(dest.Ports) > 0 {
			valid = append(valid, dest)
		}
	}
	return valid
}

func validatedTLSIPs(destinations []uniontypes.TCPDestination, legacy legacyRoutes, service *corev1.Service, report func(error)) []uniontypes.TCPDestination {
	var valid []uniontypes.TCPDestination
	for _, dest := range destinations {
		if _, err := legacy.checkIP(dest); err != nil {
			report(err)
			continue
		}
		dest.Ports = validatedTLSPorts(dest.IP.String(), dest.Ports, service, report)
		if len(dest.Ports) > 0 {
			valid = append(valid, dest)
		}
	}
	return valid
}

func validatedTLSPorts(destination string, ports []int32, service *corev1.Service, report func(error)) []int32 {
	var valid []int32
	for _, port := range ports {
		if _, err := externalTLSTargetPort(service, port); err != nil {
			report(fmt.Errorf("destination %q: %w", destination, err))
			continue
		}
		valid = append(valid, port)
	}
	return valid
}

func (r *Reconciler) syncExternalTLS(ctx context.Context, reader client.Reader, bundle []client.Object) error {
	var policies, routes []client.Object
	for _, obj := range bundle {
		if _, ok := obj.(*istiosecurity.AuthorizationPolicy); ok {
			policies = append(policies, obj)
		} else {
			routes = append(routes, obj)
		}
	}
	guard := &istiosecurity.AuthorizationPolicy{
		ObjectMeta: externalTLSMetadata(externalTLSGuardName),
		Spec: security.AuthorizationPolicy{
			Action:   security.AuthorizationPolicy_ALLOW,
			Selector: &istiotype.WorkloadSelector{MatchLabels: externalTLSGatewaySelector()},
		},
	}
	// Keep the gateway closed while replacing policies or tearing down routes.
	if len(routes) > 0 {
		if err := r.ensureExternalTLSObject(ctx, reader, guard); err != nil {
			return err
		}
	}
	if err := r.pruneExternalTLS(ctx, reader, &istiosecurity.AuthorizationPolicyList{}, policies, externalTLSGuardName); err != nil {
		return err
	}
	for _, list := range []client.ObjectList{
		&istionetworking.GatewayList{}, &istionetworking.VirtualServiceList{},
		&istionetworking.ServiceEntryList{}, &istionetworking.DestinationRuleList{},
	} {
		if err := r.pruneExternalTLS(ctx, reader, list, routes, ""); err != nil {
			return err
		}
	}
	for _, set := range [][]client.Object{routes, policies} {
		for _, obj := range set {
			if err := r.ensureExternalTLSObject(ctx, reader, obj); err != nil {
				return err
			}
		}
	}
	if len(routes) == 0 {
		return r.pruneExternalTLS(ctx, reader, &istiosecurity.AuthorizationPolicyList{}, nil, "")
	}
	return nil
}

func (r *Reconciler) pruneExternalTLS(ctx context.Context, reader client.Reader, list client.ObjectList, wanted []client.Object, keepName string) error {
	if err := reader.List(ctx, list, inEgressNamespace(), client.MatchingLabels{
		managedByLabel: managedByValue, externalTLSLabel: externalTLSValue,
	}); err != nil {
		return err
	}
	items, err := meta.ExtractList(list)
	if err != nil {
		return err
	}
	names := make(map[reflect.Type]map[string]bool)
	for _, obj := range wanted {
		kind := reflect.TypeOf(obj)
		if names[kind] == nil {
			names[kind] = make(map[string]bool)
		}
		names[kind][obj.GetName()] = true
	}
	for _, item := range items {
		obj, ok := item.(client.Object)
		if !ok {
			return fmt.Errorf("unexpected external TLS resource type %T", item)
		}
		if obj.GetName() == keepName || names[reflect.TypeOf(obj)][obj.GetName()] {
			continue
		}
		err := r.Delete(ctx, obj, client.Preconditions{UID: new(obj.GetUID()), ResourceVersion: new(obj.GetResourceVersion())})
		if err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return nil
}

func (r *Reconciler) ensureExternalTLSObject(ctx context.Context, reader client.Reader, desired client.Object) error {
	existing := desired.DeepCopyObject().(client.Object)
	key := client.ObjectKeyFromObject(desired)
	if err := reader.Get(ctx, key, existing); err != nil {
		if apierrors.IsNotFound(err) {
			return r.Create(ctx, desired)
		}
		return err
	}
	if existing.GetLabels()[managedByLabel] != managedByValue || existing.GetLabels()[externalTLSLabel] != externalTLSValue {
		return fmt.Errorf("cannot manage external TLS resource %T %s: name is already in use", desired, key)
	}
	currentSpec, err := externalTLSObjectSpec(existing)
	if err != nil {
		return err
	}
	desiredSpec, err := externalTLSObjectSpec(desired)
	if err != nil {
		return err
	}
	labels := maps.Clone(existing.GetLabels())
	maps.Copy(labels, desired.GetLabels())
	annotations := maps.Clone(existing.GetAnnotations())
	if len(desired.GetAnnotations()) > 0 {
		if annotations == nil {
			annotations = make(map[string]string)
		}
		maps.Copy(annotations, desired.GetAnnotations())
	}
	specChanged := !proto.Equal(currentSpec, desiredSpec)
	if !specChanged && maps.Equal(labels, existing.GetLabels()) && maps.Equal(annotations, existing.GetAnnotations()) {
		return nil
	}
	before := existing.DeepCopyObject().(client.Object)
	existing.SetLabels(labels)
	existing.SetAnnotations(annotations)
	if specChanged {
		proto.Reset(currentSpec)
		proto.Merge(currentSpec, desiredSpec)
	}
	if err := r.Patch(ctx, existing, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
		return err
	}
	logf.FromContext(ctx).V(1).Info("Updated external TLS resource", "resource", key, "kind", fmt.Sprintf("%T", desired))
	return nil
}

func externalTLSObjectSpec(obj client.Object) (proto.Message, error) {
	switch obj := obj.(type) {
	case *istionetworking.Gateway:
		return &obj.Spec, nil
	case *istionetworking.VirtualService:
		return &obj.Spec, nil
	case *istionetworking.ServiceEntry:
		return &obj.Spec, nil
	case *istionetworking.DestinationRule:
		return &obj.Spec, nil
	case *istiosecurity.AuthorizationPolicy:
		return &obj.Spec, nil
	default:
		return nil, fmt.Errorf("unexpected external TLS resource type %T", obj)
	}
}

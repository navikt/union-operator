package controller

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	datanavnov1 "github.com/navikt/union-operator/api/v1alpha1"
	datanavnov2 "github.com/navikt/union-operator/api/v1alpha2"
	"github.com/navikt/union-operator/internal/adapter"
	"github.com/navikt/union-operator/internal/istio"
	"github.com/navikt/union-operator/internal/serviceaccount"
	uniontypes "github.com/navikt/union-operator/internal/types"
	networking "istio.io/api/networking/v1beta1"
	istionetworking "istio.io/client-go/pkg/apis/networking/v1beta1"
	istiosecurity "istio.io/client-go/pkg/apis/security/v1beta1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestCloudSQLCutoverToSharedExternalGateway(t *testing.T) {
	for _, version := range []string{"v1alpha1", "v1alpha2"} {
		t.Run(version, func(t *testing.T) {
			ctx := t.Context()
			instance := datanavnov1.CloudSQLInstance{IP: "192.0.2.10"}
			legacy := &datanavnov1.UnionTeamServiceAccounts{
				ObjectMeta: metav1.ObjectMeta{Name: "owner", Namespace: "project-domain", UID: "owner-uid"},
				Spec: datanavnov1.UnionTeamServiceAccountsSpec{
					Project: "project", Domain: "domain",
					ServiceAccounts: []datanavnov1.UnionServiceAccount{{Name: "worker", CloudSQL: []datanavnov1.CloudSQLInstance{instance}}},
				},
			}
			var utsa client.Object = legacy
			if version == "v1alpha2" {
				converted := &datanavnov2.UnionTeamServiceAccounts{}
				if err := legacy.ConvertTo(converted); err != nil {
					t.Fatal(err)
				}
				utsa = converted
			}
			scheme := runtime.NewScheme()
			for _, add := range []func(*runtime.Scheme) error{
				corev1.AddToScheme, datanavnov1.AddToScheme, datanavnov2.AddToScheme, uniontypes.AddToScheme,
				istionetworking.AddToScheme, istiosecurity.AddToScheme,
			} {
				if err := add(scheme); err != nil {
					t.Fatal(err)
				}
			}
			legacyGateway := &istionetworking.Gateway{
				ObjectMeta: metav1.ObjectMeta{Namespace: istio.EgressNamespace, Name: "istio-egressgateway-cloudsql",
					Labels: map[string]string{"app.kubernetes.io/managed-by": "union-operator"}},
				Spec: networking.Gateway{Servers: []*networking.Server{{
					Port: &networking.Port{Number: 3307, Protocol: "TLS"}, Hosts: []string{instance.Host()},
				}}},
			}
			oldMeta := metav1.ObjectMeta{Namespace: istio.EgressNamespace, Name: instance.Name(),
				Labels: map[string]string{"app.kubernetes.io/managed-by": "union-operator", "host": instance.Host()}}
			c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(utsa).
				WithObjects(utsa, legacyGateway, &istionetworking.ServiceEntry{ObjectMeta: oldMeta}).Build()
			r := UnionTeamServiceAccountsReconciler{
				Client: c, UseV1Alpha2: version == "v1alpha2", UnionConfig: &uniontypes.UnionDataplaneConfig{GCPProjectName: "gcp-project"},
				Persister: noOpPersister{},
			}
			request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(utsa)}
			reconcile := func() error {
				_, err := r.Reconcile(ctx, request)
				return err
			}
			var missingListener *istio.ExternalTLSDestinationError
			if err := reconcile(); !errors.As(err, &missingListener) {
				t.Fatalf("expected missing listener to reject destination, got %v", err)
			}
			for _, obj := range []client.Object{legacyGateway, &istionetworking.ServiceEntry{ObjectMeta: oldMeta}} {
				if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); !apierrors.IsNotFound(err) {
					t.Fatalf("legacy resource %T remained available without shared listener: %v", obj, err)
				}
			}
			service := &corev1.Service{ObjectMeta: metav1.ObjectMeta{
				Name: istio.ExternalGatewayServiceName, Namespace: istio.EgressNamespace,
			}, Spec: corev1.ServiceSpec{
				Selector: map[string]string{"app": istio.ExternalGatewayServiceName, "istio": "egressgateway"},
				Ports:    []corev1.ServicePort{{Name: "tls-443", Protocol: corev1.ProtocolTCP, Port: 443, TargetPort: intstr.FromInt32(10443)}},
			}}
			if err := c.Create(ctx, service); err != nil {
				t.Fatal(err)
			}
			if err := reconcile(); err != nil {
				t.Fatal(err)
			}
			assertSharedCloudSQLRoute(t, c, instance.IP)
			for _, resource := range []struct {
				key client.ObjectKey
				obj client.Object
			}{
				{client.ObjectKeyFromObject(legacyGateway), &istionetworking.Gateway{}},
				{client.ObjectKey{Namespace: istio.EgressNamespace, Name: instance.Name()}, &istionetworking.ServiceEntry{}},
				{client.ObjectKey{Namespace: istio.EgressNamespace, Name: instance.Name()}, &istionetworking.VirtualService{}},
				{client.ObjectKey{Namespace: istio.EgressNamespace, Name: instance.Name() + "-to-gateway"}, &istionetworking.DestinationRule{}},
				{client.ObjectKey{Namespace: istio.EgressNamespace, Name: instance.Name() + "-from-gateway"}, &istionetworking.DestinationRule{}},
			} {
				if err := c.Get(ctx, resource.key, resource.obj); !apierrors.IsNotFound(err) {
					t.Fatalf("legacy resource %T %s not retired: %v", resource.obj, resource.key, err)
				}
			}
			if err := c.Delete(ctx, utsa); err != nil {
				t.Fatal(err)
			}
			if err := reconcile(); err != nil {
				t.Fatal(err)
			}
			var entries istionetworking.ServiceEntryList
			if err := c.List(ctx, &entries); err != nil || len(entries.Items) != 0 {
				t.Fatalf("Cloud SQL destinations left after deletion: %v, %v", entries.Items, err)
			}
		})
	}
}

func assertSharedCloudSQLRoute(t *testing.T, c client.Client, ip string) {
	t.Helper()
	ctx := t.Context()
	var entries istionetworking.ServiceEntryList
	if err := c.List(ctx, &entries, client.MatchingLabels{"data.nav.no/external-tls": "true"}); err != nil || len(entries.Items) != 1 {
		t.Fatalf("expected one TCP destination: %v, %v", entries.Items, err)
	}
	entry := &entries.Items[0].Spec
	if !slices.Equal(entry.Addresses, []string{ip + "/32"}) || entry.GetPorts()[0].GetNumber() != 3307 {
		t.Fatalf("Cloud SQL client address or port changed: %v", entry)
	}
	var gateway istionetworking.Gateway
	key := client.ObjectKey{Namespace: istio.EgressNamespace, Name: istio.ExternalGatewayServiceName + "-tls"}
	if err := c.Get(ctx, key, &gateway); err != nil {
		t.Fatal(err)
	}
	server := gateway.Spec.Servers[0]
	if server.GetPort().GetNumber() != 443 || server.GetTls().GetMode() != networking.ServerTLSSettings_ISTIO_MUTUAL {
		t.Fatalf("expected shared listener with outer mTLS: %v", server)
	}
	var policies istiosecurity.AuthorizationPolicyList
	if err := c.List(ctx, &policies); err != nil || len(policies.Items) != 2 {
		t.Fatalf("expected only default deny and a scoped Cloud SQL grant: %v, %v", policies.Items, err)
	}
	for i := range policies.Items {
		rules := policies.Items[i].Spec.Rules
		if len(rules) == 0 {
			continue
		}
		rule := rules[0]
		if !slices.Equal(rule.From[0].Source.Principals, []string{"cluster.local/ns/project-domain/sa/worker"}) ||
			!slices.Equal(rule.To[0].Operation.Ports, []string{"10443"}) || rule.When[0].Key != "connection.sni" ||
			!slices.Equal(rule.When[0].Values, server.Hosts) {
			t.Fatalf("expected authorization bound to principal, targetPort and SNI: %v", rule)
		}
	}
}

func TestV1Alpha2ReconcileKeepsLegacyAccessAndRevokesTCP(t *testing.T) {
	ctx := t.Context()
	legacy := &datanavnov1.UnionTeamServiceAccounts{
		ObjectMeta: metav1.ObjectMeta{Name: "owner", Namespace: "project-domain", UID: "owner-uid"},
		Spec: datanavnov1.UnionTeamServiceAccountsSpec{
			Project: "project", Domain: "domain",
			ServiceAccounts: []datanavnov1.UnionServiceAccount{{
				Name:              "worker",
				ExternalAllowlist: []datanavnov1.Host{{Host: "external.example.com", Paths: []string{"/api"}}},
				InternalAllowlist: []datanavnov1.Host{{Host: "unknown-internal.example.com"}},
				CloudSQL:          []datanavnov1.CloudSQLInstance{{IP: "192.0.2.10"}},
			}},
		},
	}
	utsa := &datanavnov2.UnionTeamServiceAccounts{}
	if err := legacy.ConvertTo(utsa); err != nil {
		t.Fatal(err)
	}
	utsa.Spec.ServiceAccounts[0].Allowlist = append(utsa.Spec.ServiceAccounts[0].Allowlist,
		datanavnov2.Host{IP: "192.0.2.20", Protocol: "tcp", Ports: []int32{5432}})
	gateway := &corev1.Service{ObjectMeta: metav1.ObjectMeta{
		Name: istio.ExternalGatewayServiceName, Namespace: istio.EgressNamespace,
	}, Spec: corev1.ServiceSpec{
		Selector: map[string]string{"app": istio.ExternalGatewayServiceName, "istio": "egressgateway"},
		Ports:    []corev1.ServicePort{{Name: "tls-443", Protocol: corev1.ProtocolTCP, Port: 443, TargetPort: intstr.FromInt32(10443)}},
	}}
	iam := &uniontypes.IAMPolicyMember{ObjectMeta: metav1.ObjectMeta{
		Name: "worker-workload-identity-user", Namespace: legacy.Namespace,
		OwnerReferences: adapter.FromV1Alpha1(legacy, "gcp-project").UnionEnv.OwnerReferences(),
	}, Spec: uniontypes.IAMPolicyMemberSpec{Role: "roles/iam.workloadIdentityUser"}}
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, datanavnov2.AddToScheme, uniontypes.AddToScheme,
		istionetworking.AddToScheme, istiosecurity.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(utsa).
		WithObjects(utsa, gateway, iam).Build()
	r := UnionTeamServiceAccountsReconciler{
		Client: c, UseV1Alpha2: true, UnionConfig: &uniontypes.UnionDataplaneConfig{GCPProjectName: "gcp-project"},
		OnpremHosts: uniontypes.OnpremHostMap{"external.example.com": {Protocol: "TCP"}},
		Persister:   noOpPersister{},
	}
	request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(utsa)}
	reconcile := func() error {
		_, err := r.Reconcile(ctx, request)
		return err
	}
	if err := reconcile(); err != nil {
		t.Fatal(err)
	}
	assertLegacyAndTCPPolicies(t, c, 2)
	if err := c.Get(ctx, client.ObjectKeyFromObject(iam), iam); err != nil {
		t.Fatal(err)
	}
	if owner := metav1.GetControllerOf(iam); owner == nil || owner.APIVersion != datanavnov2.GroupVersion.String() ||
		owner.UID != legacy.UID || iam.Spec.Role != "roles/iam.workloadIdentityUser" {
		t.Fatalf("IAM ownership or binding changed unexpectedly: %v", iam)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(gateway), gateway); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, gateway); err != nil {
		t.Fatal(err)
	}
	var rejected *istio.ExternalTLSDestinationError
	if err := reconcile(); !errors.As(err, &rejected) {
		t.Fatalf("expected a port validation error after gateway removal, got %v", err)
	}
	assertLegacyAndTCPPolicies(t, c, 0)
	if err := c.Get(ctx, request.NamespacedName, utsa); err != nil {
		t.Fatal(err)
	}
	if condition := meta.FindStatusCondition(utsa.Status.Conditions, "Degraded"); condition == nil || condition.Reason != "InvalidExternalTLSDestination" {
		t.Fatalf("expected validation error in status, got %v", condition)
	}
	utsa.Spec.ServiceAccounts[0].Allowlist = utsa.Spec.ServiceAccounts[0].Allowlist[:3]
	if err := c.Update(ctx, utsa); err != nil {
		t.Fatal(err)
	}
	gateway.ResourceVersion = ""
	if err := c.Create(ctx, gateway); err != nil {
		t.Fatal(err)
	}
	if err := reconcile(); err != nil {
		t.Fatal(err)
	}
	var entries istionetworking.ServiceEntryList
	if err := c.List(ctx, &entries, client.MatchingLabels{"data.nav.no/external-tls": "true"}); err != nil {
		t.Fatal(err)
	}
	if len(entries.Items) != 1 || !slices.Equal(entries.Items[0].Spec.Addresses, []string{"192.0.2.10/32"}) {
		t.Fatalf("expected only the Cloud SQL route after gateway restoration: %v", entries.Items)
	}
	assertLegacyAndTCPPolicies(t, c, 1)
}

func assertLegacyAndTCPPolicies(t *testing.T, c client.Client, wantTCPGrants int) {
	t.Helper()
	var list istiosecurity.AuthorizationPolicyList
	if err := c.List(t.Context(), &list); err != nil {
		t.Fatal(err)
	}
	var external bool
	var tcpGrants int
	for _, policy := range list.Items {
		host := policy.Labels["host"]
		if len(policy.Spec.Rules) != 1 {
			continue
		}
		rule := policy.Spec.Rules[0]
		switch {
		case host == "external.example.com":
			external = policy.Labels["host-type"] == "external" && len(rule.To) == 1 &&
				slices.Equal(rule.To[0].Operation.Paths, []string{"/api"})
		case host == (datanavnov1.CloudSQLInstance{IP: "192.0.2.10"}).Host():
			t.Fatal("created a legacy Cloud SQL policy")
		case host == "unknown-internal.example.com":
			t.Fatal("created a policy for an unmapped legacy internal host")
		case policy.Labels["host-type"] == "external-tls":
			if len(rule.To) != 1 || !slices.Equal(rule.To[0].Operation.Ports, []string{"10443"}) {
				t.Fatalf("policy not bound to the shared gateway target port: %v", rule)
			}
			tcpGrants++
		}
	}
	if !external || tcpGrants != wantTCPGrants {
		t.Fatalf("unexpected policies: preserved legacy external=%v, shared TCP grants=%d, want %d",
			external, tcpGrants, wantTCPGrants)
	}
}

func TestReconcileReportsOwnershipConflictAndRecovery(t *testing.T) {
	ctx := context.Background()
	utsa := &datanavnov1.UnionTeamServiceAccounts{
		ObjectMeta: metav1.ObjectMeta{
			Name: "contender", Namespace: "project-domain", UID: "contender-uid",
			Generation: 2, Finalizers: []string{unionFinalizer},
		},
		Spec: datanavnov1.UnionTeamServiceAccountsSpec{
			Project: "project", Domain: "domain",
			ServiceAccounts: []datanavnov1.UnionServiceAccount{{
				Name:              "shared",
				ExternalAllowlist: []datanavnov1.Host{{Host: "example.com"}},
			}},
		},
	}
	winner := utsa.DeepCopy()
	winner.Name = "winner"
	winner.UID = "winner-uid"
	winnerEnv := adapter.FromV1Alpha1(winner, "gcp-project").UnionEnv
	account := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{
		Name: "shared", Namespace: winnerEnv.Namespace(), OwnerReferences: winnerEnv.OwnerReferences(),
	}}
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, datanavnov1.AddToScheme, uniontypes.AddToScheme,
		istionetworking.AddToScheme, istiosecurity.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(utsa).
		WithObjects(utsa, account).Build()
	r := UnionTeamServiceAccountsReconciler{
		Client: c, UnionConfig: &uniontypes.UnionDataplaneConfig{GCPProjectName: "gcp-project"},
		Persister: noOpPersister{},
	}
	request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(utsa)}
	_, err := r.Reconcile(ctx, request)
	var conflict *serviceaccount.OwnershipConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("expected ownership conflict, got %v", err)
	}
	current := &datanavnov1.UnionTeamServiceAccounts{}
	if err := c.Get(ctx, request.NamespacedName, current); err != nil {
		t.Fatal(err)
	}
	condition := meta.FindStatusCondition(current.Status.Conditions, "Degraded")
	if condition == nil || condition.Status != metav1.ConditionTrue ||
		condition.Reason != "ResourceOwnershipConflict" || condition.ObservedGeneration != utsa.Generation ||
		!strings.Contains(condition.Message, winner.Name) {
		t.Fatalf("missing ownership conflict details: %+v", condition)
	}
	for _, list := range []client.ObjectList{
		&uniontypes.IAMServiceAccountList{}, &uniontypes.IAMPolicyMemberList{},
		&istiosecurity.AuthorizationPolicyList{}, &istionetworking.GatewayList{},
		&istionetworking.ServiceEntryList{}, &istionetworking.DestinationRuleList{}, &istionetworking.VirtualServiceList{},
	} {
		if err := c.List(ctx, list); err != nil {
			t.Fatal(err)
		}
		items, err := meta.ExtractList(list)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) != 0 {
			t.Fatalf("created resources despite reservation conflict: %T", list)
		}
	}

	if err := c.Delete(ctx, account); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, request); err != nil {
		t.Fatalf("failed to recover after reservation became available: %v", err)
	}
	if err := c.Get(ctx, request.NamespacedName, current); err != nil {
		t.Fatal(err)
	}
	condition = meta.FindStatusCondition(current.Status.Conditions, "Degraded")
	if condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != "Reconciled" {
		t.Fatalf("ownership conflict was not cleared: %+v", condition)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(account), account); err != nil {
		t.Fatal(err)
	}
	if !adapter.FromV1Alpha1(current, "gcp-project").Owns(account) {
		t.Fatal("account was not reserved by the recovered UTSA")
	}
}
func TestReconcileCleansPoliciesBeforeRemovingAccounts(t *testing.T) {
	for _, deleting := range []bool{false, true} {
		name := "removed-account"
		if deleting {
			name = "deleted-utsa"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			utsa := &datanavnov1.UnionTeamServiceAccounts{
				ObjectMeta: metav1.ObjectMeta{
					Name: "owner", Namespace: "project-domain", UID: "owner-uid",
					Finalizers: []string{unionFinalizer},
				},
				Spec: datanavnov1.UnionTeamServiceAccountsSpec{Project: "project", Domain: "domain"},
			}
			if deleting {
				utsa.DeletionTimestamp = new(metav1.Now())
			}
			env := adapter.FromV1Alpha1(utsa, "gcp-project").UnionEnv
			account := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{
				Name: "removed", Namespace: env.Namespace(), OwnerReferences: env.OwnerReferences(),
			}}
			// This is an existing policy whose service account has already been
			// removed from the desired spec, but still exists in the cluster.
			policy := &istiosecurity.AuthorizationPolicy{ObjectMeta: metav1.ObjectMeta{
				Name: "legacy", Namespace: "istio-egress",
				Labels: map[string]string{
					"project": env.Project, "domain": env.Domain, "service-account": account.Name,
					"app.kubernetes.io/managed-by": "union-operator",
				},
			}}
			foreignEnv := *env
			foreignEnv.UTSAOwnerReference = &uniontypes.UTSAOwnerReference{
				APIVersion: datanavnov1.GroupVersion.String(),
				Kind:       uniontypes.UTSAKind, Name: "foreign", UID: "foreign-uid",
			}
			foreignAccount := account.DeepCopy()
			foreignAccount.Name = "foreign"
			foreignAccount.OwnerReferences = foreignEnv.OwnerReferences()
			foreignPolicy := policy.DeepCopy()
			foreignPolicy.Name = "foreign"
			foreignPolicy.Labels["service-account"] = foreignAccount.Name
			removedAccount := env.ServiceAccountByName(account.Name)
			iam := &uniontypes.IAMServiceAccount{ObjectMeta: metav1.ObjectMeta{
				Name:      removedAccount.GoogleServiceAccountName(),
				Namespace: env.Namespace(), OwnerReferences: env.OwnerReferences(),
			}}
			scheme := runtime.NewScheme()
			for _, add := range []func(*runtime.Scheme) error{
				corev1.AddToScheme, datanavnov1.AddToScheme, uniontypes.AddToScheme,
				istionetworking.AddToScheme, istiosecurity.AddToScheme,
			} {
				if err := add(scheme); err != nil {
					t.Fatal(err)
				}
			}
			c := fake.NewClientBuilder().WithScheme(scheme).
				WithObjects(utsa, account, iam, policy, foreignAccount, foreignPolicy).Build()
			r := UnionTeamServiceAccountsReconciler{
				Client: c, UnionConfig: &uniontypes.UnionDataplaneConfig{GCPProjectName: "gcp-project"},
				Persister: noOpPersister{},
			}
			request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(utsa)}
			result, err := r.Reconcile(ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			if result.RequeueAfter != 0 {
				t.Fatal("unexpected ownership migration requeue")
			}
			for _, obj := range []client.Object{account, iam, policy} {
				if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); !apierrors.IsNotFound(err) {
					t.Errorf("owned %T was not cleaned up: %v", obj, err)
				}
			}
			for _, obj := range []client.Object{foreignAccount, foreignPolicy} {
				if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
					t.Errorf("foreign-owned %T was deleted: %v", obj, err)
				}
			}
		})
	}
}

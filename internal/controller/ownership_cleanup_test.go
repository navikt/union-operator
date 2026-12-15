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
		Ports:    []corev1.ServicePort{{Name: "tls-db", Protocol: corev1.ProtocolTCP, Port: 5432, TargetPort: intstr.FromInt32(15432)}},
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
	assertLegacyAndTCPPolicies(t, c, "15432")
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
	gateway.Spec.Ports[0].TargetPort = intstr.FromInt32(25432)
	if err := c.Update(ctx, gateway); err != nil {
		t.Fatal(err)
	}
	if err := reconcile(); err != nil {
		t.Fatal(err)
	}
	assertLegacyAndTCPPolicies(t, c, "25432")
	if err := c.Delete(ctx, gateway); err != nil {
		t.Fatal(err)
	}
	var rejected *istio.ExternalTLSDestinationError
	if err := reconcile(); !errors.As(err, &rejected) {
		t.Fatalf("expected a port validation error after gateway removal, got %v", err)
	}
	assertLegacyAndTCPPolicies(t, c, "")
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
	if err := reconcile(); err != nil {
		t.Fatal(err)
	}
	var entries istionetworking.ServiceEntryList
	if err := c.List(ctx, &entries, client.MatchingLabels{"data.nav.no/external-tls": "true"}); err != nil {
		t.Fatal(err)
	}
	if len(entries.Items) != 0 {
		t.Fatalf("left unused native TCP routes: %v", entries.Items)
	}
}

func assertLegacyAndTCPPolicies(t *testing.T, c client.Client, wantTargetPort string) {
	t.Helper()
	var list istiosecurity.AuthorizationPolicyList
	if err := c.List(t.Context(), &list); err != nil {
		t.Fatal(err)
	}
	var external, cloudSQL bool
	var targetPort string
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
			cloudSQL = len(rule.When) == 1 && rule.When[0].Key == "connection.sni" &&
				slices.Equal(rule.When[0].Values, []string{host})
		case host == "unknown-internal.example.com":
			t.Fatal("created a policy for an unmapped legacy internal host")
		case policy.Labels["host-type"] == "external-tls":
			if len(rule.To) == 1 && len(rule.To[0].Operation.Ports) == 1 {
				targetPort = rule.To[0].Operation.Ports[0]
			}
		}
	}
	if !external || !cloudSQL || targetPort != wantTargetPort {
		t.Fatalf("unexpected policies: preserved legacy external=%v cloudSQL=%v, native TCP target port=%q, want %q",
			external, cloudSQL, targetPort, wantTargetPort)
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

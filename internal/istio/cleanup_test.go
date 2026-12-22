package istio

import (
	"context"
	"testing"

	"github.com/navikt/union-operator/internal/allowlist"
	uniontypes "github.com/navikt/union-operator/internal/types"
	istionetworking "istio.io/client-go/pkg/apis/networking/v1beta1"
	istiosecurity "istio.io/client-go/pkg/apis/security/v1beta1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestAuthorizationPolicyCleanupRevokesOnlyTheAccountThatLostAnExternalHost(t *testing.T) {
	ctx := t.Context()
	env := testServiceAccount().UnionEnv
	revoked := env.ServiceAccountByName("revoked")
	allowed := env.ServiceAccountByName("allowed")
	revoked.ExternalAllowlist = []allowlist.Host{{Host: testHostVG}}
	allowed.ExternalAllowlist = revoked.ExternalAllowlist
	unmanaged := cleanupTestPolicy(t, revoked.Name, env)
	unmanaged.Name += "-unmanaged"
	delete(unmanaged.Labels, managedByLabel)
	account := func(sa uniontypes.ServiceAccount) *corev1.ServiceAccount {
		return &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{
			Name: sa.Name, Namespace: env.Namespace(), OwnerReferences: env.OwnerReferences(),
		}}
	}
	r := Reconciler{Client: hostTestClient(t, account(revoked), account(allowed))}
	desired := &uniontypes.TeamServiceAccounts{
		UnionEnv: env, ServiceAccounts: []uniontypes.ServiceAccount{revoked, allowed},
	}
	if err := r.EnsureExternalHosts(ctx, desired.ServiceAccounts); err != nil {
		t.Fatal(err)
	}
	if err := r.EnsureAuthorizationPolicies(ctx, desired.ServiceAccounts); err != nil {
		t.Fatal(err)
	}
	if err := r.Create(ctx, unmanaged); err != nil {
		t.Fatal(err)
	}
	desired.ServiceAccounts[0].ExternalAllowlist = nil
	contender := *env
	contender.UTSAOwnerReference = &uniontypes.UTSAOwnerReference{UID: "contender"}
	if err := r.PruneServiceAccountAuthzPolicies(ctx, &uniontypes.TeamServiceAccounts{
		UnionEnv: &contender, ServiceAccounts: []uniontypes.ServiceAccount{contender.ServiceAccountByName(revoked.Name)},
	}); err != nil {
		t.Fatal(err)
	}
	policy := cleanupTestPolicy(t, revoked.Name, env)
	if err := r.Get(ctx, client.ObjectKeyFromObject(policy), policy); err != nil {
		t.Fatalf("conflicting UTSA deleted the owner's policy: %v", err)
	}

	for range 2 {
		if err := r.PruneServiceAccountAuthzPolicies(ctx, desired); err != nil {
			t.Fatal(err)
		}
		if err := r.CleanupUnusedHosts(ctx, []uniontypes.TeamServiceAccounts{*desired}); err != nil {
			t.Fatal(err)
		}
	}

	var policies istiosecurity.AuthorizationPolicyList
	if err := r.List(ctx, &policies, inEgressNamespace()); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		cleanupTestPolicy(t, allowed.Name, env).Name: testHostVG,
		unmanaged.Name: testHostVG,
	}
	for _, ap := range policies.Items {
		if host, ok := want[ap.Name]; !ok || ap.Labels["host"] != hostLabelValue(host) {
			t.Errorf("unexpected policy %s: %v", ap.Name, ap.Labels)
		}
		delete(want, ap.Name)
	}
	if len(want) != 0 {
		t.Errorf("missing policies: %v", want)
	}
	gateway := &istionetworking.Gateway{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: EgressNamespace, Name: externalGatewayName}, gateway); err != nil {
		t.Fatal(err)
	}
	if len(gateway.Spec.Servers) != 1 || len(gateway.Spec.Servers[0].Hosts) != 1 || gateway.Spec.Servers[0].Hosts[0] != testHostVG {
		t.Fatalf("shared Gateway lost its host: %v", gateway.Spec.Servers)
	}
}

func cleanupTestPolicy(t *testing.T, name string, env *uniontypes.UnionEnv) *istiosecurity.AuthorizationPolicy {
	t.Helper()
	policy, err := newAuthorizationPolicy(env.ServiceAccountByName(name),
		&authPolicyData{Host: testHostVG, HostName: testHostVG}, testHostVG, httpsProtocol, hostTypeLabelExternal)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func TestAuthorizationPolicyCleanupUsesLabelsAndAccountOwnership(t *testing.T) {
	for _, all := range []bool{false, true} {
		name := "removed-accounts"
		if all {
			name = "deleted-utsa"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			sa := testServiceAccount()
			foreignEnv := *sa.UnionEnv
			foreignEnv.UTSAOwnerReference = &uniontypes.UTSAOwnerReference{UID: "foreign-uid"}
			removed := cleanupTestPolicy(t, "removed", sa.UnionEnv)
			retained := cleanupTestPolicy(t, "retained", sa.UnionEnv)
			foreign := cleanupTestPolicy(t, "foreign", &foreignEnv)
			unowned := cleanupTestPolicy(t, "unowned", sa.UnionEnv)
			missing := cleanupTestPolicy(t, "missing", sa.UnionEnv)
			otherProject := removed.DeepCopy()
			otherProject.Name += "-other-project"
			otherProject.Labels["project"] = "other-project"
			otherDomain := removed.DeepCopy()
			otherDomain.Name += "-other-domain"
			otherDomain.Labels["domain"] = "other-domain"
			unmanaged := removed.DeepCopy()
			unmanaged.Name += "-unmanaged"
			delete(unmanaged.Labels, managedByLabel)
			missingLabel := removed.DeepCopy()
			missingLabel.Name += "-missing-label"
			delete(missingLabel.Labels, "service-account")
			policies := []*istiosecurity.AuthorizationPolicy{
				removed, retained, foreign, unowned, missing, otherProject, otherDomain, unmanaged, missingLabel,
			}
			objects := make([]client.Object, 0, len(policies)+4)
			for _, policy := range policies {
				objects = append(objects, policy)
			}
			for _, name := range []string{"removed", "retained", "foreign", "unowned"} {
				account := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{
					Name: name, Namespace: sa.Namespace(), OwnerReferences: sa.OwnerReferences(),
				}}
				switch name {
				case "foreign":
					account.OwnerReferences = foreignEnv.OwnerReferences()
				case "unowned":
					account.OwnerReferences = nil
				}
				objects = append(objects, account)
			}
			c := hostTestClient(t, objects...)
			r := Reconciler{Client: c}
			retainedAccount := sa.ServiceAccountByName("retained")
			retainedAccount.ExternalAllowlist = []allowlist.Host{{Host: testHostVG}}
			desired := &uniontypes.TeamServiceAccounts{
				UnionEnv:        sa.UnionEnv,
				ServiceAccounts: []uniontypes.ServiceAccount{retainedAccount},
			}
			for range 2 {
				var err error
				if all {
					err = r.CleanupAllResources(ctx, desired)
				} else {
					err = r.PruneServiceAccountAuthzPolicies(ctx, desired)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			for _, policy := range policies {
				keep := policy != removed && (policy != retained || !all)
				err := c.Get(ctx, client.ObjectKeyFromObject(policy), &istiosecurity.AuthorizationPolicy{})
				if keep && err != nil {
					t.Errorf("deleted retained policy %s: %v", policy.Name, err)
				}
				if !keep && !apierrors.IsNotFound(err) {
					t.Errorf("did not delete owned policy %s: %v", policy.Name, err)
				}
			}
		})
	}
}

func TestAuthorizationPolicyCleanupHandlesMissingAccountInSpec(t *testing.T) {
	ctx := context.Background()
	env := testServiceAccount().UnionEnv
	policy := cleanupTestPolicy(t, "missing", env)
	r := Reconciler{Client: hostTestClient(t, policy)}
	desired := &uniontypes.TeamServiceAccounts{
		UnionEnv: env, ServiceAccounts: []uniontypes.ServiceAccount{env.ServiceAccountByName("missing")},
	}
	if err := r.CleanupAllResources(ctx, desired); err != nil {
		t.Fatal(err)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(policy), &istiosecurity.AuthorizationPolicy{}); !apierrors.IsNotFound(err) {
		t.Fatalf("policy for declared missing account was not deleted: %v", err)
	}
}

func TestInternalHostCleanupDoesNotDeleteForeignPolicies(t *testing.T) {
	ctx := context.Background()
	env := testServiceAccount().UnionEnv
	owned := cleanupTestPolicy(t, "shared-name", env)
	owned.Labels["host-type"] = hostTypeLabelInternal
	foreign := owned.DeepCopy()
	foreign.Name += "-foreign"
	foreign.Labels["project"] = "other-project"
	unowned := owned.DeepCopy()
	unowned.Name += "-unowned"
	delete(unowned.Labels, managedByLabel)
	account := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{
		Name: "shared-name", Namespace: env.Namespace(), OwnerReferences: env.OwnerReferences(),
	}}
	r := Reconciler{Client: hostTestClient(t, owned, foreign, unowned, account)}
	err := r.cleanupInternalHosts(ctx, []uniontypes.TeamServiceAccounts{{
		UnionEnv: env, ServiceAccounts: []uniontypes.ServiceAccount{env.ServiceAccountByName("shared-name")},
	}})
	if err != nil {
		t.Fatal(err)
	}

	if err := r.Get(ctx, client.ObjectKeyFromObject(owned), &istiosecurity.AuthorizationPolicy{}); !apierrors.IsNotFound(err) {
		t.Fatalf("owned obsolete policy was not deleted: %v", err)
	}
	for _, policy := range []*istiosecurity.AuthorizationPolicy{foreign, unowned} {
		if err := r.Get(ctx, client.ObjectKeyFromObject(policy), &istiosecurity.AuthorizationPolicy{}); err != nil {
			t.Fatalf("foreign or unowned policy was deleted: %v", err)
		}
	}
}

func TestInternalHostCleanupSkipsConflictingUTSA(t *testing.T) {
	ctx := context.Background()
	env := testServiceAccount().UnionEnv
	policy := cleanupTestPolicy(t, "shared-name", env)
	policy.Labels["host-type"] = hostTypeLabelInternal
	account := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{
		Name: "shared-name", Namespace: env.Namespace(), OwnerReferences: env.OwnerReferences(),
	}}
	contender := *env
	contender.UTSAOwnerReference = &uniontypes.UTSAOwnerReference{UID: "contender"}
	r := Reconciler{Client: hostTestClient(t, policy, account)}
	if err := r.cleanupInternalHosts(ctx, []uniontypes.TeamServiceAccounts{{
		UnionEnv: &contender, ServiceAccounts: []uniontypes.ServiceAccount{contender.ServiceAccountByName(account.Name)},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(policy), &istiosecurity.AuthorizationPolicy{}); err != nil {
		t.Fatalf("conflicting UTSA deleted the owner's policy: %v", err)
	}
}

func TestRemoveExternalHostKeepsUnmanagedResources(t *testing.T) {
	ctx := context.Background()
	owned := newHTTPSServiceEntry(allowlist.Host{Host: testHostVG})
	unmanaged := owned.DeepCopy()
	unmanaged.Name += "-foreign-owner"
	delete(unmanaged.Labels, managedByLabel)
	r := Reconciler{Client: hostTestClient(t, owned, unmanaged)}

	if err := r.removeExternalHost(ctx, testHostVG); err != nil {
		t.Fatal(err)
	}

	if err := r.Get(ctx, client.ObjectKeyFromObject(owned), &istionetworking.ServiceEntry{}); !apierrors.IsNotFound(err) {
		t.Fatalf("managed ServiceEntry was not deleted: %v", err)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(unmanaged), &istionetworking.ServiceEntry{}); err != nil {
		t.Fatalf("unmanaged ServiceEntry was deleted: %v", err)
	}
}

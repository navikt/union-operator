package istio

import (
	"context"
	"testing"

	uniontypes "github.com/navikt/union-operator/internal/types"
	istiosecurity "istio.io/client-go/pkg/apis/security/v1beta1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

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
			desired := &uniontypes.TeamServiceAccounts{
				UnionEnv: sa.UnionEnv,
				ServiceAccounts: []uniontypes.ServiceAccount{
					sa.ServiceAccountByName("retained"),
				},
			}
			for range 2 {
				var err error
				if all {
					err = r.CleanupAllResources(ctx, desired)
				} else {
					err = r.CleanupRemovedServiceAccountAuthzPolicies(ctx, desired)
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

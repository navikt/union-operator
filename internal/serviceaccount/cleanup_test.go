package serviceaccount

import (
	"context"
	"testing"

	uniontypes "github.com/navikt/union-operator/internal/types"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func cleanupTestEnv(uid types.UID) *uniontypes.UnionEnv {
	return &uniontypes.UnionEnv{
		Project: "project", Domain: "domain", GCPProjectName: "gcp-project",
		UTSAOwnerReference: &uniontypes.UTSAOwnerReference{
			APIVersion: "data.nav.no/v1alpha1",
			Kind:       uniontypes.UTSAKind,
			Name:       "same-utsa-name",
			UID:        uid,
		},
	}
}

func cleanupTestResources(env *uniontypes.UnionEnv, name string) []client.Object {
	sa := env.ServiceAccountByName(name)
	metadata := func(name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{
			Name: name, Namespace: env.Namespace(),
			OwnerReferences: env.OwnerReferences(),
			Labels: map[string]string{
				UnionProjectLabel: env.Project, UnionDomainLabel: env.Domain,
			},
		}
	}
	return []client.Object{
		&corev1.ServiceAccount{ObjectMeta: metadata(name)},
		&uniontypes.IAMServiceAccount{ObjectMeta: metadata(sa.GoogleServiceAccountName())},
		&uniontypes.IAMPolicyMember{ObjectMeta: metadata(name + "-workload-identity-user")},
		&uniontypes.IAMPolicyMember{ObjectMeta: metadata(name + "-union-data-bucket-object-admin")},
		&uniontypes.IAMPolicyMember{ObjectMeta: metadata(name + "-union-data-bucket-viewer")},
		&uniontypes.IAMPolicyMember{ObjectMeta: metadata(name + "-union-fast-registration-bucket-viewer")},
	}
}

func TestCleanupScopesEveryResourceToOwnerUID(t *testing.T) {
	for _, all := range []bool{false, true} {
		name := "removed-accounts"
		if all {
			name = "deleted-utsa"
		}
		t.Run(name, func(t *testing.T) {
			env := cleanupTestEnv("owner-uid")
			removed := cleanupTestResources(env, "removed")
			retained := cleanupTestResources(env, "retained")
			foreign := cleanupTestResources(cleanupTestEnv("other-uid"), "foreign")
			unowned := cleanupTestResources(env, "unowned")
			for _, obj := range unowned {
				obj.SetOwnerReferences(nil)
			}
			// IAM resources must not depend on the Kubernetes account still existing.
			orphaned := cleanupTestResources(env, "orphaned")[1:]
			// An owned account does not authorize deleting foreign-owned IAM resources.
			removed[2].SetOwnerReferences(cleanupTestEnv("other-uid").OwnerReferences())
			scheme := runtime.NewScheme()
			if err := corev1.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			if err := uniontypes.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			objects := make([]client.Object, 0, len(removed)+len(retained)+len(foreign)+len(unowned)+len(orphaned))
			for _, group := range [][]client.Object{removed, retained, foreign, unowned, orphaned} {
				objects = append(objects, group...)
			}
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
			r := Reconciler{Client: c}
			for range 2 {
				var err error
				if all {
					err = r.CleanupAllResources(context.Background(), env)
				} else {
					err = r.CleanupRemovedServiceAccounts(context.Background(), env,
						[]uniontypes.ServiceAccount{env.ServiceAccountByName("retained")})
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			for _, obj := range objects {
				keep := !env.Owns(obj)
				if !all {
					for _, current := range retained {
						if current == obj {
							keep = true
						}
					}
				}
				err := c.Get(context.Background(), client.ObjectKeyFromObject(obj), obj)
				if keep && err != nil {
					t.Errorf("deleted retained %T %s: %v", obj, obj.GetName(), err)
				}
				if !keep && !apierrors.IsNotFound(err) {
					t.Errorf("did not delete owned %T %s: %v", obj, obj.GetName(), err)
				}
			}
		})
	}
}

func TestCleanupRejectsMissingOwnerUID(t *testing.T) {
	r := Reconciler{}
	if err := r.CleanupAllResources(context.Background(), cleanupTestEnv("")); err == nil {
		t.Fatal("expected an error rather than cleanup without an owner UID")
	}
}

package serviceaccount

import (
	"context"
	"errors"
	"reflect"
	"testing"

	uniontypes "github.com/navikt/union-operator/internal/types"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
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

func ownershipTestClient(t *testing.T, objects ...client.Object) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, uniontypes.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
}

func assertNoIAMResources(t *testing.T, c client.Client) {
	t.Helper()
	for _, list := range []client.ObjectList{&uniontypes.IAMServiceAccountList{}, &uniontypes.IAMPolicyMemberList{}} {
		if err := c.List(context.Background(), list); err != nil {
			t.Fatal(err)
		}
		items, err := meta.ExtractList(list)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) != 0 {
			t.Fatalf("created IAM resources before reserving ServiceAccount: %T", list)
		}
	}
}

func TestReconcileRejectsServiceAccountTakeover(t *testing.T) {
	for _, ownership := range []string{"foreign", "unowned", "deleting"} {
		t.Run(ownership, func(t *testing.T) {
			env := cleanupTestEnv("owner")
			account := cleanupTestResources(cleanupTestEnv("other"), "shared")[0]
			switch ownership {
			case "unowned":
				account.SetOwnerReferences(nil)
			case "deleting":
				account.SetOwnerReferences(env.OwnerReferences())
				account.SetDeletionTimestamp(new(metav1.Now()))
				account.SetFinalizers([]string{"test-finalizer"})
			}
			c := ownershipTestClient(t, account)
			before := &corev1.ServiceAccount{}
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(account), before); err != nil {
				t.Fatal(err)
			}
			r := Reconciler{Client: c}
			err := r.CreateOrUpdateServiceAccounts(context.Background(), env,
				[]uniontypes.ServiceAccount{env.ServiceAccountByName("shared")})
			if err == nil {
				t.Fatal("expected reservation to fail")
			}
			if ownership != "deleting" {
				var conflict *OwnershipConflictError
				if !errors.As(err, &conflict) {
					t.Fatalf("expected ownership conflict, got %v", err)
				}
			}
			after := &corev1.ServiceAccount{}
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(account), after); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, after) {
				t.Fatal("modified an account without a valid reservation")
			}
			assertNoIAMResources(t, c)
		})
	}
}

func TestReconcileRejectsIAMResourceTakeover(t *testing.T) {
	for _, index := range []int{1, 2} {
		env := cleanupTestEnv("owner")
		foreign := cleanupTestResources(cleanupTestEnv("other"), "shared")[index]
		t.Run(reflect.TypeOf(foreign).String(), func(t *testing.T) {
			c := ownershipTestClient(t, foreign)
			before := foreign.DeepCopyObject()
			r := Reconciler{Client: c}
			err := r.CreateOrUpdateServiceAccounts(context.Background(), env,
				[]uniontypes.ServiceAccount{env.ServiceAccountByName("shared")})
			var conflict *OwnershipConflictError
			if !errors.As(err, &conflict) {
				t.Fatalf("expected ownership conflict, got %v", err)
			}
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(foreign), foreign); err != nil {
				t.Fatal(err)
			}
			// The fake API assigns a resourceVersion when storing the fixture.
			before.(client.Object).SetResourceVersion(foreign.GetResourceVersion())
			if !reflect.DeepEqual(before, foreign) {
				t.Fatal("modified a foreign IAM resource")
			}
			members := &uniontypes.IAMPolicyMemberList{}
			if err := c.List(context.Background(), members); err != nil {
				t.Fatal(err)
			}
			for _, member := range members.Items {
				if env.Owns(&member) {
					t.Fatal("created IAM grants after an ownership conflict")
				}
			}
		})
	}
}

func TestServiceAccountReservationRejectsConcurrentCreate(t *testing.T) {
	ctx := context.Background()
	env := cleanupTestEnv("contender")
	winner := cleanupTestResources(cleanupTestEnv("winner"), "shared")[0]
	base := ownershipTestClient(t)
	r := Reconciler{Client: interceptor.NewClient(base, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*corev1.ServiceAccount); ok {
				if err := c.Create(ctx, winner); err != nil {
					return err
				}
			}
			return c.Create(ctx, obj, opts...)
		},
	})}
	accounts := []uniontypes.ServiceAccount{env.ServiceAccountByName("shared")}
	if err := r.CreateOrUpdateServiceAccounts(ctx, env, accounts); !apierrors.IsAlreadyExists(err) {
		t.Fatalf("expected concurrent reservation failure, got %v", err)
	}
	assertNoIAMResources(t, base)
	var conflict *OwnershipConflictError
	if err := r.CreateOrUpdateServiceAccounts(ctx, env, accounts); !errors.As(err, &conflict) {
		t.Fatalf("expected ownership conflict on retry, got %v", err)
	}
	assertNoIAMResources(t, base)
}

func TestServiceAccountReservationIsIdempotentAndNamespaceScoped(t *testing.T) {
	ctx := context.Background()
	c := ownershipTestClient(t)
	r := Reconciler{Client: c, FastRegistrationBucket: "registration"}
	first := cleanupTestEnv("first")
	second := cleanupTestEnv("second")
	second.Domain = "other-domain"
	for _, env := range []*uniontypes.UnionEnv{first, first, second, second} {
		if err := r.CreateOrUpdateServiceAccounts(ctx, env,
			[]uniontypes.ServiceAccount{env.ServiceAccountByName("shared")}); err != nil {
			t.Fatal(err)
		}
		for _, resource := range cleanupTestResources(env, "shared") {
			if err := c.Get(ctx, client.ObjectKeyFromObject(resource), resource); err != nil {
				t.Fatal(err)
			}
			if !env.Owns(resource) {
				t.Fatalf("%T has incorrect owner", resource)
			}
		}
	}
}

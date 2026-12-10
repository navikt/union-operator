package controller

import (
	"context"
	"testing"

	datanavnov1 "github.com/navikt/union-operator/api/v1alpha1"
	"github.com/navikt/union-operator/internal/adapter"
	uniontypes "github.com/navikt/union-operator/internal/types"
	istionetworking "istio.io/client-go/pkg/apis/networking/v1beta1"
	istiosecurity "istio.io/client-go/pkg/apis/security/v1beta1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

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

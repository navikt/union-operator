/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	datanavnov1 "github.com/navikt/union-operator/api/v1alpha1"
	"github.com/navikt/union-operator/internal/istio"
	"github.com/navikt/union-operator/internal/persist"
	"github.com/navikt/union-operator/internal/serviceaccount"
	uniontypes "github.com/navikt/union-operator/internal/types"
)

const (
	unionFinalizer = "data.nav.no/finalizer"
)

// UnionTeamServiceAccountsReconciler reconciles a UnionTeamServiceAccounts object
type UnionTeamServiceAccountsReconciler struct {
	client.Client
	Scheme      *runtime.Scheme
	OnpremHosts uniontypes.OnpremHostMap
	UnionConfig *uniontypes.UnionDataplaneConfig
	Persister   persist.AllowlistPersister
}

// +kubebuilder:rbac:groups=data.nav.no,resources=unionteamserviceaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=data.nav.no,resources=unionteamserviceaccounts/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=data.nav.no,resources=unionteamserviceaccounts/finalizers,verbs=update
// +kubebuilder:rbac:groups=core,resources=serviceaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=iam.cnrm.cloud.google.com,resources=iamserviceaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=iam.cnrm.cloud.google.com,resources=iampolicymembers,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.istio.io,resources=sidecars,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.istio.io,resources=serviceentries,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.istio.io,resources=virtualservices,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=security.istio.io,resources=authorizationpolicies,verbs=get;list;watch;create;update;patch;delete

// Reconcile moves the current state of the cluster closer to the desired state
// by managing ServiceAccounts, IAMServiceAccounts, and IAMPolicyMembers.
// It uses a finalizer to ensure cross-namespace resources are cleaned up on deletion.

func (r *UnionTeamServiceAccountsReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	istioReconciler := istio.Reconciler{
		Client:      r.Client,
		OnpremHosts: r.OnpremHosts,
	}

	saReconciler := serviceaccount.Reconciler{
		Client:                 r.Client,
		FastRegistrationBucket: r.UnionConfig.FastRegistrationBucket,
		DataBucket:             r.UnionConfig.DataBucket,
	}

	utsa := &datanavnov1.UnionTeamServiceAccounts{}
	err := r.Get(ctx, req.NamespacedName, utsa)
	if err != nil {
		if apierrors.IsNotFound(err) {
			log.Info("UnionTeamServiceAccounts resource not found, ignoring since object must be deleted")
			return ctrl.Result{}, nil
		}
		log.Error(err, "Failed to get UnionTeamServiceAccounts")
		return ctrl.Result{}, err
	}

	// The API server strips TypeMeta on Get responses, so utsa.APIVersion and
	// utsa.Kind are always empty. Derive the GVK from the scheme instead.
	gvks, _, err := r.Scheme.ObjectKinds(utsa)
	if err != nil || len(gvks) == 0 {
		log.Error(err, "Failed to determine GVK for UnionTeamServiceAccounts")
		return ctrl.Result{}, err
	}

	unionEnv := &uniontypes.UnionEnv{
		Project:             utsa.Spec.Project,
		Domain:              utsa.Spec.Domain,
		Environment:         r.UnionConfig.Environment,
		GCPProjectName:      r.UnionConfig.GCPProjectName,
		PlatformEnvironment: r.UnionConfig.PlatformEnvironment,
		UTSAOwnerReference: &uniontypes.UTSAOwnerReference{
			APIVersion: gvks[0].GroupVersion().String(),
			Kind:       gvks[0].Kind,
			Name:       utsa.Name,
			UID:        utsa.UID,
		},
	}

	serviceAccounts := make([]uniontypes.ServiceAccount, 0, len(utsa.Spec.ServiceAccounts))
	for _, sa := range utsa.Spec.ServiceAccounts {
		serviceAccounts = append(serviceAccounts, unionEnv.ServiceAccount(sa))
	}

	// Handle deletion: clean up all cross-namespace resources before allowing CR removal.
	if !utsa.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(utsa, unionFinalizer) {
			log.Info("Running finalizer cleanup", "project", utsa.Spec.Project, "domain", utsa.Spec.Domain)

			if err := istioReconciler.CleanupAllResources(ctx, utsa); err != nil {
				log.Error(err, "Failed to run finalizer cleanup")
				return ctrl.Result{}, err
			}

			controllerutil.RemoveFinalizer(utsa, unionFinalizer)
			if err := r.Update(ctx, utsa); err != nil {
				log.Error(err, "Failed to remove finalizer")
				return ctrl.Result{}, err
			}
			log.Info("Finalizer cleanup completed")
		}
		return ctrl.Result{}, nil
	}

	// Add finalizer if not present.
	if !controllerutil.ContainsFinalizer(utsa, unionFinalizer) {
		log.Info("Adding finalizer")
		controllerutil.AddFinalizer(utsa, unionFinalizer)
		if err := r.Update(ctx, utsa); err != nil {
			log.Error(err, "Failed to add finalizer")
			return ctrl.Result{}, err
		}
	}

	// Normal reconciliation.
	if err := r.Persister.PersistAllowlist(ctx, utsa); err != nil {
		log.Error(err, "Failed to persist allow list")
		return ctrl.Result{}, err
	}
	if err := saReconciler.CreateOrUpdateServiceAccounts(ctx, unionEnv, serviceAccounts); err != nil {
		return ctrl.Result{}, err
	}
	if err := saReconciler.CleanupRemovedServiceAccounts(ctx, unionEnv, serviceAccounts); err != nil {
		return ctrl.Result{}, err
	}
	if err := istioReconciler.EnsureExternalHosts(ctx, serviceAccounts); err != nil {
		return ctrl.Result{}, err
	}
	if err := istioReconciler.EnsureCloudSQLHosts(ctx, serviceAccounts); err != nil {
		return ctrl.Result{}, err
	}
	if err := istioReconciler.EnsureAuthorizationPolicies(ctx, serviceAccounts); err != nil {
		return ctrl.Result{}, err
	}
	if err := istioReconciler.CleanupRemovedServiceAccountAuthzPolicies(ctx, utsa); err != nil {
		return ctrl.Result{}, err
	}
	if err := istioReconciler.CleanupUnusedHosts(ctx); err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{}, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *UnionTeamServiceAccountsReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&datanavnov1.UnionTeamServiceAccounts{}).
		Named("unionteamserviceaccounts").
		Complete(r)
}

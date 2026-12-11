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
	"errors"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	datanavnov1 "github.com/navikt/union-operator/api/v1alpha1"
	"github.com/navikt/union-operator/internal/adapter"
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

	desired := adapter.FromV1Alpha1(utsa, r.UnionConfig.GCPProjectName)

	// Handle deletion: clean up all cross-namespace resources before allowing CR removal.
	if !utsa.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(utsa, unionFinalizer) {
			log.Info("Running finalizer cleanup", "project", utsa.Spec.Project, "domain", utsa.Spec.Domain)

			if err := istioReconciler.CleanupAllResources(ctx, desired); err != nil {
				log.Error(err, "Failed to run finalizer cleanup")
				return ctrl.Result{}, err
			}
			saReconciler := serviceaccount.Reconciler{Client: r.Client}
			if err := saReconciler.CleanupAllResources(ctx, desired.UnionEnv); err != nil {
				log.Error(err, "Failed to clean up owned service account resources")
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

	err = r.reconcileDesiredState(ctx, desired)
	return ctrl.Result{}, errors.Join(err, r.updateOwnershipConflictStatus(ctx, utsa, err))
}

func (r *UnionTeamServiceAccountsReconciler) updateOwnershipConflictStatus(
	ctx context.Context,
	utsa *datanavnov1.UnionTeamServiceAccounts,
	reconcileErr error,
) error {
	var conflict *serviceaccount.OwnershipConflictError
	hasConflict := errors.As(reconcileErr, &conflict)
	if !hasConflict && (reconcileErr != nil || meta.FindStatusCondition(utsa.Status.Conditions, "Degraded") == nil) {
		return nil
	}
	condition := metav1.Condition{
		Type: "Degraded", Status: metav1.ConditionFalse,
		Reason: "Reconciled", Message: "Resource reconciliation completed without ownership conflicts",
		ObservedGeneration: utsa.Generation,
	}
	if hasConflict {
		condition.Status = metav1.ConditionTrue
		condition.Reason = "ResourceOwnershipConflict"
		condition.Message = conflict.Error()
	}
	patch := client.MergeFromWithOptions(utsa.DeepCopy(), client.MergeFromWithOptimisticLock{})
	if !meta.SetStatusCondition(&utsa.Status.Conditions, condition) {
		return nil
	}
	return r.Status().Patch(ctx, utsa, patch)
}

func (r *UnionTeamServiceAccountsReconciler) reconcileDesiredState(ctx context.Context, desired *uniontypes.TeamServiceAccounts) error {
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

	if err := r.Persister.PersistAllowlist(ctx, desired); err != nil {
		log.Error(err, "Failed to persist allow list")
		return err
	}
	// Removed accounts still carry the ownership needed to scope policy cleanup.
	if err := istioReconciler.CleanupRemovedServiceAccountAuthzPolicies(ctx, desired); err != nil {
		return err
	}
	if err := saReconciler.CreateOrUpdateServiceAccounts(ctx, desired.UnionEnv, desired.ServiceAccounts); err != nil {
		return err
	}
	if err := istioReconciler.EnsureExternalHosts(ctx, desired.ServiceAccounts); err != nil {
		return err
	}
	if err := istioReconciler.EnsureCloudSQLHosts(ctx, desired.ServiceAccounts); err != nil {
		return err
	}
	if err := istioReconciler.EnsureAuthorizationPolicies(ctx, desired.ServiceAccounts); err != nil {
		return err
	}
	teams, err := r.listDesiredStates(ctx)
	if err != nil {
		return err
	}
	return istioReconciler.CleanupUnusedHosts(ctx, teams)
}

func (r *UnionTeamServiceAccountsReconciler) listDesiredStates(ctx context.Context) ([]uniontypes.TeamServiceAccounts, error) {
	var utsas datanavnov1.UnionTeamServiceAccountsList
	if err := r.List(ctx, &utsas); err != nil {
		return nil, err
	}
	teams := make([]uniontypes.TeamServiceAccounts, 0, len(utsas.Items))
	for _, item := range utsas.Items {
		teams = append(teams, *adapter.FromV1Alpha1(&item, r.UnionConfig.GCPProjectName))
	}
	return teams, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *UnionTeamServiceAccountsReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&datanavnov1.UnionTeamServiceAccounts{}).
		Named("unionteamserviceaccounts").
		Complete(r)
}

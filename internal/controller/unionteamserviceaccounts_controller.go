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
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	datanavnov1 "github.com/navikt/union-operator/api/v1alpha1"
	datanavnov2 "github.com/navikt/union-operator/api/v1alpha2"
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
	APIReader   client.Reader
	UseV1Alpha2 bool
	OnpremHosts uniontypes.OnpremHostMap
	UnionConfig *uniontypes.UnionDataplaneConfig
	Persister   persist.AllowlistPersister
}

// +kubebuilder:rbac:groups=data.nav.no,resources=unionteamserviceaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=data.nav.no,resources=unionteamserviceaccounts/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=data.nav.no,resources=unionteamserviceaccounts/finalizers,verbs=update
// +kubebuilder:rbac:groups=core,resources=serviceaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=services,verbs=get;list;watch
// +kubebuilder:rbac:groups=iam.cnrm.cloud.google.com,resources=iamserviceaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=iam.cnrm.cloud.google.com,resources=iampolicymembers,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.istio.io,resources=sidecars,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.istio.io,resources=serviceentries,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.istio.io,resources=virtualservices,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.istio.io,resources=gateways;destinationrules,verbs=get;list;watch;create;update;patch;delete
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

	utsa, conditions, adapt := r.watchedUTSA()
	err := r.reader().Get(ctx, req.NamespacedName, utsa)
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
		Project:        utsa.Spec.Project,
		Domain:         utsa.Spec.Domain,
		Environment:    r.UnionConfig.Environment,
		GCPProjectName: r.UnionConfig.GCPProjectName,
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
	if !utsa.GetDeletionTimestamp().IsZero() {
		if controllerutil.ContainsFinalizer(utsa, unionFinalizer) {
			var desired *uniontypes.TeamServiceAccounts
			if alpha2, ok := utsa.(*datanavnov2.UnionTeamServiceAccounts); ok {
				desired = adapter.V1Alpha2Identity(alpha2, r.UnionConfig.GCPProjectName)
				if err := r.reconcileExternalTLS(ctx, desired); err != nil {
					return ctrl.Result{}, err
				}
			} else {
				desired, err = adapt()
				if err != nil {
					return ctrl.Result{}, err
				}
			}
			log.Info("Running finalizer cleanup", "project", desired.Project, "domain", desired.Domain)

			if err := istioReconciler.CleanupAllResources(ctx, desired); err != nil {
				log.Error(err, "Failed to run finalizer cleanup")
				return ctrl.Result{}, err
			}
			saReconciler := serviceaccount.Reconciler{Client: r.Client}
			if err := saReconciler.CleanupAllResources(ctx, desired.UnionEnv); err != nil {
				log.Error(err, "Failed to clean up owned service account resources")
				return ctrl.Result{}, err
			}

			if err := r.patchFinalizer(ctx, utsa, false); err != nil {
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
		if err := r.patchFinalizer(ctx, utsa, true); err != nil {
			log.Error(err, "Failed to add finalizer")
			return ctrl.Result{}, err
		}
	}

	desired, err := adapt()
	if err == nil {
		err = r.reconcileDesiredState(ctx, desired)
	}
	if r.UseV1Alpha2 {
		if desired == nil {
			desired = adapter.V1Alpha2Identity(utsa.(*datanavnov2.UnionTeamServiceAccounts), r.UnionConfig.GCPProjectName)
		}
		err = errors.Join(err, r.reconcileExternalTLS(ctx, desired))
	}
	return ctrl.Result{}, errors.Join(err, r.updateOwnershipConflictStatus(ctx, utsa, conditions, err))
}

func (r *UnionTeamServiceAccountsReconciler) watchedUTSA() (client.Object, *[]metav1.Condition, func() (*uniontypes.TeamServiceAccounts, error)) {
	if r.UseV1Alpha2 {
		obj := &datanavnov2.UnionTeamServiceAccounts{}
		return obj, &obj.Status.Conditions, func() (*uniontypes.TeamServiceAccounts, error) {
			return adapter.FromV1Alpha2(obj, r.UnionConfig.GCPProjectName, r.OnpremHosts)
		}
	}
	obj := &datanavnov1.UnionTeamServiceAccounts{}
	return obj, &obj.Status.Conditions, func() (*uniontypes.TeamServiceAccounts, error) {
		return adapter.FromV1Alpha1(obj, r.UnionConfig.GCPProjectName), nil
	}
}

func (r *UnionTeamServiceAccountsReconciler) patchFinalizer(ctx context.Context, obj client.Object, add bool) error {
	patch := client.MergeFromWithOptions(obj.DeepCopyObject().(client.Object), client.MergeFromWithOptimisticLock{})
	if add {
		controllerutil.AddFinalizer(obj, unionFinalizer)
	} else {
		controllerutil.RemoveFinalizer(obj, unionFinalizer)
	}
	return r.Patch(ctx, obj, patch)
}

func (r *UnionTeamServiceAccountsReconciler) updateOwnershipConflictStatus(
	ctx context.Context,
	utsa client.Object,
	conditions *[]metav1.Condition,
	reconcileErr error,
) error {
	var conflict *serviceaccount.OwnershipConflictError
	hasConflict := errors.As(reconcileErr, &conflict)
	var destinationErr *istio.ExternalTLSDestinationError
	invalidDestination := errors.As(reconcileErr, &destinationErr)
	if !hasConflict && !invalidDestination && (reconcileErr != nil || meta.FindStatusCondition(*conditions, "Degraded") == nil) {
		return nil
	}
	condition := metav1.Condition{
		Type: "Degraded", Status: metav1.ConditionFalse,
		Reason: "Reconciled", Message: "Resource reconciliation completed",
		ObservedGeneration: utsa.GetGeneration(),
	}
	if hasConflict {
		condition.Status = metav1.ConditionTrue
		condition.Reason = "ResourceOwnershipConflict"
		condition.Message = conflict.Error()
	} else if invalidDestination {
		condition.Status = metav1.ConditionTrue
		condition.Reason = "InvalidExternalTLSDestination"
		condition.Message = destinationErr.Error()
	}
	patch := client.MergeFromWithOptions(utsa.DeepCopyObject().(client.Object), client.MergeFromWithOptimisticLock{})
	if !meta.SetStatusCondition(conditions, condition) {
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
	if r.UseV1Alpha2 {
		var utsas datanavnov2.UnionTeamServiceAccountsList
		if err := r.reader().List(ctx, &utsas); err != nil {
			return nil, err
		}
		teams := make([]uniontypes.TeamServiceAccounts, 0, len(utsas.Items))
		for i := range utsas.Items {
			item := &utsas.Items[i]
			if !item.DeletionTimestamp.IsZero() {
				continue
			}
			desired, err := adapter.FromV1Alpha2(item, r.UnionConfig.GCPProjectName, r.OnpremHosts)
			if err != nil {
				return nil, fmt.Errorf("read desired routes for %s: %w", client.ObjectKeyFromObject(item), err)
			}
			teams = append(teams, *desired)
		}
		return teams, nil
	}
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

func (r *UnionTeamServiceAccountsReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *UnionTeamServiceAccountsReconciler) reconcileExternalTLS(ctx context.Context, current *uniontypes.TeamServiceAccounts) error {
	var list datanavnov2.UnionTeamServiceAccountsList
	if err := r.reader().List(ctx, &list); err != nil {
		return err
	}
	var accounts []uniontypes.ServiceAccount
	for i := range list.Items {
		item := &list.Items[i]
		if !item.DeletionTimestamp.IsZero() {
			continue
		}
		desired, err := adapter.V1Alpha2Routes(item, r.UnionConfig.GCPProjectName, r.OnpremHosts)
		if err != nil {
			if desired == nil {
				return fmt.Errorf("read desired routes for %s: %w", client.ObjectKeyFromObject(item), err)
			}
			logf.FromContext(ctx).Error(err, "Could not interpret external TLS destinations", "resource", client.ObjectKeyFromObject(item))
		}
		accounts = append(accounts, desired.ServiceAccounts...)
	}
	reconciler := istio.Reconciler{Client: r.Client, OnpremHosts: r.OnpremHosts}
	return reconciler.ReconcileExternalTLS(ctx, r.reader(), accounts, current.OwnerUID())
}

// SetupWithManager sets up the controller with the Manager.
func (r *UnionTeamServiceAccountsReconciler) SetupWithManager(mgr ctrl.Manager) error {
	obj, _, _ := r.watchedUTSA()
	controller := ctrl.NewControllerManagedBy(mgr).For(obj).Named("unionteamserviceaccounts")
	if r.UseV1Alpha2 {
		controller.Owns(&corev1.ServiceAccount{})
		controller.Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(r.externalGatewayRequests),
			builder.WithPredicates(predicate.NewPredicateFuncs(func(obj client.Object) bool {
				return obj.GetNamespace() == istio.EgressNamespace && obj.GetName() == istio.ExternalGatewayServiceName
			})))
	}
	return controller.Complete(r)
}

func (r *UnionTeamServiceAccountsReconciler) externalGatewayRequests(ctx context.Context, _ client.Object) []reconcile.Request {
	var list datanavnov2.UnionTeamServiceAccountsList
	if err := r.reader().List(ctx, &list); err != nil {
		logf.FromContext(ctx).Error(err, "Could not enqueue resources after external gateway Service changed")
		return nil
	}
	requests := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
	}
	return requests
}

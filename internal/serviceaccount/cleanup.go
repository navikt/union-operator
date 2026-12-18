package serviceaccount

import (
	"context"
	"errors"
	"fmt"

	uniontypes "github.com/navikt/union-operator/internal/types"
	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

func (r *Reconciler) CleanupAllResources(ctx context.Context, unionEnv *uniontypes.UnionEnv) error {
	return r.cleanupRemovedServiceAccounts(ctx, unionEnv, nil)
}

func (r *Reconciler) CleanupRemovedServiceAccounts(
	ctx context.Context,
	unionEnv *uniontypes.UnionEnv,
	serviceAccounts []uniontypes.ServiceAccount,
) error {
	return r.cleanupRemovedServiceAccounts(ctx, unionEnv, serviceAccounts)
}

func (r *Reconciler) cleanupRemovedServiceAccounts(
	ctx context.Context,
	unionEnv *uniontypes.UnionEnv,
	serviceAccounts []uniontypes.ServiceAccount,
) error {
	if unionEnv.OwnerUID() == "" {
		return fmt.Errorf("could not clean up service account resources without a UTSA UID")
	}

	accounts := make(map[string]struct{}, len(serviceAccounts))
	iamAccounts := make(map[string]struct{}, len(serviceAccounts))
	policyMembers := make(map[string]struct{}, 4*len(serviceAccounts))
	for _, sa := range serviceAccounts {
		accounts[sa.Name] = struct{}{}
		iamAccounts[sa.GoogleServiceAccountName()] = struct{}{}
		for _, suffix := range []string{
			"workload-identity-user",
			"union-data-bucket-object-admin",
			"union-data-bucket-viewer",
			"union-fast-registration-bucket-viewer",
		} {
			policyMembers[sa.Name+"-"+suffix] = struct{}{}
		}
	}

	// List IAM resources independently so they are cleaned up even if the
	// Kubernetes ServiceAccount has already been deleted.
	for _, resources := range []struct {
		list client.ObjectList
		keep map[string]struct{}
	}{
		{&uniontypes.IAMPolicyMemberList{}, policyMembers},
		{&uniontypes.IAMServiceAccountList{}, iamAccounts},
		{&v1.ServiceAccountList{}, accounts},
	} {
		if err := r.cleanupOwnedResources(ctx, unionEnv, resources.list, resources.keep); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) cleanupOwnedResources(
	ctx context.Context,
	unionEnv *uniontypes.UnionEnv,
	list client.ObjectList,
	keep map[string]struct{},
) error {
	if err := r.List(ctx, list, client.InNamespace(unionEnv.Namespace())); err != nil {
		return err
	}
	items, err := meta.ExtractList(list)
	if err != nil {
		return err
	}

	var errs []error
	for _, item := range items {
		obj, ok := item.(client.Object)
		if !ok {
			return fmt.Errorf("could not clean up resource of type %T", item)
		}
		if !unionEnv.Owns(obj) {
			continue
		}
		if _, retained := keep[obj.GetName()]; retained {
			continue
		}
		if err := r.Delete(ctx, obj, client.Preconditions{
			UID:             new(obj.GetUID()),
			ResourceVersion: new(obj.GetResourceVersion()),
		}); err != nil {
			if !apierrors.IsNotFound(err) {
				errs = append(errs, err)
			}
			continue
		}
		logf.FromContext(ctx).Info("Deleted removed service account resource",
			"resourceType", fmt.Sprintf("%T", obj),
			"name", obj.GetName(), "namespace", obj.GetNamespace(),
			"utsaUID", unionEnv.OwnerUID())
	}
	return errors.Join(errs...)
}

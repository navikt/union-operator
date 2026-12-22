package adapter

import (
	uniontypes "github.com/navikt/union-operator/internal/types"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func newTeamServiceAccounts(meta metav1.ObjectMeta, project, domain, gcpProject, apiVersion string) *uniontypes.TeamServiceAccounts {
	return &uniontypes.TeamServiceAccounts{
		ObjectMeta: *meta.DeepCopy(),
		UnionEnv: &uniontypes.UnionEnv{
			Project:        project,
			Domain:         domain,
			GCPProjectName: gcpProject,
			UTSAOwnerReference: &uniontypes.UTSAOwnerReference{
				APIVersion: apiVersion,
				Kind:       uniontypes.UTSAKind,
				Name:       meta.Name,
				UID:        meta.UID,
			},
		},
	}
}

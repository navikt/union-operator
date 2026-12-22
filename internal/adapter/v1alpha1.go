package adapter

import (
	"slices"

	datanavnov1 "github.com/navikt/union-operator/api/v1alpha1"
	"github.com/navikt/union-operator/internal/allowlist"
	uniontypes "github.com/navikt/union-operator/internal/types"
)

func FromV1Alpha1(utsa *datanavnov1.UnionTeamServiceAccounts, gcpProject string) *uniontypes.TeamServiceAccounts {
	result := newTeamServiceAccounts(utsa.ObjectMeta, utsa.Spec.Project, utsa.Spec.Domain, gcpProject, datanavnov1.GroupVersion.String())
	if utsa.Spec.ServiceAccounts != nil {
		result.ServiceAccounts = make([]uniontypes.ServiceAccount, 0, len(utsa.Spec.ServiceAccounts))
	}
	for _, sa := range utsa.Spec.ServiceAccounts {
		account := result.ServiceAccount(allowlist.ServiceAccount{
			Name:              sa.Name,
			ExternalAllowlist: hostsFromV1Alpha1(sa.ExternalAllowlist),
			InternalAllowlist: hostsFromV1Alpha1(sa.InternalAllowlist),
		})
		account.CloudSQL = slices.Clone(sa.CloudSQL)
		result.ServiceAccounts = append(result.ServiceAccounts, account)
	}
	return result
}

func hostsFromV1Alpha1(hosts []datanavnov1.Host) []allowlist.Host {
	if hosts == nil {
		return nil
	}
	result := make([]allowlist.Host, 0, len(hosts))
	for _, host := range hosts {
		result = append(result, allowlist.Host{Host: host.Host, Paths: slices.Clone(host.Paths)})
	}
	return result
}

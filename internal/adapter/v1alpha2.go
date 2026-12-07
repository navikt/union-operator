package adapter

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	datanavnov1alpha2 "github.com/navikt/union-operator/api/v1alpha2"
	"github.com/navikt/union-operator/internal/allowlist"
	uniontypes "github.com/navikt/union-operator/internal/types"
	"k8s.io/apimachinery/pkg/util/validation"
)

func FromV1Alpha2(utsa *datanavnov1alpha2.UnionTeamServiceAccounts, gcpProject string, hostmap uniontypes.OnpremHostMap) (*uniontypes.TeamServiceAccounts, error) {
	result := newTeamServiceAccounts(utsa.ObjectMeta, utsa.Spec.Project, utsa.Spec.Domain, gcpProject, datanavnov1alpha2.GroupVersion.String())
	if utsa.Spec.ServiceAccounts != nil {
		result.ServiceAccounts = make([]uniontypes.ServiceAccount, 0, len(utsa.Spec.ServiceAccounts))
	}
	for _, sa := range utsa.Spec.ServiceAccounts {
		account := result.ServiceAccount(allowlist.ServiceAccount{Name: sa.Name})
		for _, host := range sa.Allowlist {
			if err := validateHostname(host.Host); err != nil {
				return nil, fmt.Errorf("service account %q: %w", sa.Name, err)
			}
			entry := allowlist.Host{Host: host.Host, Paths: slices.Clone(host.Paths)}
			if _, internal := hostmap[host.Host]; internal {
				account.InternalAllowlist = append(account.InternalAllowlist, entry)
			} else {
				account.ExternalAllowlist = append(account.ExternalAllowlist, entry)
			}
		}
		result.ServiceAccounts = append(result.ServiceAccounts, account)
	}
	return result, nil
}

func validateHostname(host string) error {
	if host == "login.microsoftonline.com" || strings.HasSuffix(host, ".googleapis.com") {
		return fmt.Errorf("host %q is not handled by this configuration", host)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return fmt.Errorf("host %q is an IP address; v1alpha2 only supports hostnames", host)
	}
	if errs := validation.IsDNS1123Subdomain(host); len(errs) != 0 { // Check hostname against kubernetes DNS naming rules
		return fmt.Errorf("invalid hostname %q: %s", host, strings.Join(errs, "; "))
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) > 63 {
			return fmt.Errorf("invalid hostname %q: DNS labels must not exceed 63 characters", host)
		}
	}
	return nil
}

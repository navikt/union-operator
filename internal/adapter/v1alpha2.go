package adapter

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	datanavnov1 "github.com/navikt/union-operator/api/v1alpha1"
	datanavnov1alpha2 "github.com/navikt/union-operator/api/v1alpha2"
	"github.com/navikt/union-operator/internal/allowlist"
	uniontypes "github.com/navikt/union-operator/internal/types"
	"k8s.io/apimachinery/pkg/util/validation"
)

const protocolTCP = "tcp"

func FromV1Alpha2(utsa *datanavnov1alpha2.UnionTeamServiceAccounts, gcpProject string, hostmap uniontypes.OnpremHostMap) (*uniontypes.TeamServiceAccounts, error) {
	result, err := V1Alpha2Routes(utsa, gcpProject, hostmap)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// V1Alpha2Routes preserves recognized routes when an unrelated rule is invalid.
// It's used for TLS revocation and must not drive legacy cleanup on error.
func V1Alpha2Routes(utsa *datanavnov1alpha2.UnionTeamServiceAccounts, gcpProject string, hostmap uniontypes.OnpremHostMap) (*uniontypes.TeamServiceAccounts, error) {
	legacy, native, err := datanavnov1.SplitAllowlist(utsa)
	if err != nil {
		return nil, err
	}
	result := V1Alpha2Identity(utsa, gcpProject)
	var errs []error
	for i := range result.ServiceAccounts {
		account := &result.ServiceAccounts[i]
		account.InternalAllowlist = hostsFromV1Alpha1(legacy[i].InternalAllowlist)
		account.ExternalAllowlist = hostsFromV1Alpha1(legacy[i].ExternalAllowlist)
		account.CloudSQL = slices.Clone(legacy[i].CloudSQL)
		for _, host := range native[i] {
			if err := addV1Alpha2Destination(account, host, hostmap); err != nil {
				errs = append(errs, fmt.Errorf("service account %q: %w", account.Name, err))
			}
		}
	}
	return result, errors.Join(errs...)
}

// V1Alpha2Identity supplies the ownership needed for deletion even if routing
// configuration can no longer be interpreted.
func V1Alpha2Identity(utsa *datanavnov1alpha2.UnionTeamServiceAccounts, gcpProject string) *uniontypes.TeamServiceAccounts {
	result := newTeamServiceAccounts(utsa.ObjectMeta, utsa.Spec.Project, utsa.Spec.Domain, gcpProject, datanavnov1alpha2.GroupVersion.String())
	if utsa.Spec.ServiceAccounts != nil {
		result.ServiceAccounts = make([]uniontypes.ServiceAccount, 0, len(utsa.Spec.ServiceAccounts))
	}
	for _, sa := range utsa.Spec.ServiceAccounts {
		result.ServiceAccounts = append(result.ServiceAccounts, result.ServiceAccount(allowlist.ServiceAccount{Name: sa.Name}))
	}
	return result
}

func addV1Alpha2Destination(account *uniontypes.ServiceAccount, host datanavnov1alpha2.Host, hostmap uniontypes.OnpremHostMap) error {
	if host.IP != "" {
		ip, err := netip.ParseAddr(host.IP)
		if err != nil || ip.Zone() != "" || !ip.Unmap().IsGlobalUnicast() {
			return fmt.Errorf("TCP destination requires a unicast IP address without a zone")
		}
		if host.Host != "" || host.Protocol != protocolTCP || len(host.Paths) != 0 {
			return fmt.Errorf("IP destinations require TCP without a hostname or paths")
		}
		ports, err := explicitTCPPorts(host.Ports)
		if err != nil {
			return err
		}
		account.TCPDestinations = append(account.TCPDestinations, uniontypes.TCPDestination{IP: ip.Unmap(), Ports: ports})
		return nil
	}
	if err := validateHostname(host.Host); err != nil {
		return err
	}

	managed, internal := hostmap[host.Host]
	managedTCP := internal && strings.EqualFold(managed.Protocol, "TCP")
	if len(host.Ports) != 0 || (!internal && host.Protocol == protocolTCP) {
		if internal || host.Protocol != protocolTCP || len(host.Paths) != 0 || len(host.Ports) == 0 {
			return fmt.Errorf("external TLS requires an unmanaged hostname and explicit TCP ports without paths")
		}
		ports, err := explicitTCPPorts(host.Ports)
		if err != nil {
			return err
		}
		account.TLSDestinations = append(account.TLSDestinations, uniontypes.TLSDestination{Host: host.Host, Ports: ports})
		return nil
	}
	switch host.Protocol {
	case "":
	case "http":
		if managedTCP {
			return fmt.Errorf("HTTP does not match the managed TCP route for %q", host.Host)
		}
	case protocolTCP:
		if !managedTCP {
			return fmt.Errorf("TCP requires a managed TCP route for %q", host.Host)
		}
	default:
		return fmt.Errorf("unsupported protocol %q", host.Protocol)
	}
	if managedTCP && len(host.Paths) != 0 {
		return fmt.Errorf("TCP routes do not support paths for %q", host.Host)
	}

	entry := allowlist.Host{Host: host.Host, Paths: slices.Clone(host.Paths)}
	if internal {
		account.InternalAllowlist = append(account.InternalAllowlist, entry)
	} else {
		account.ExternalAllowlist = append(account.ExternalAllowlist, entry)
	}
	return nil
}

func explicitTCPPorts(ports []int32) ([]int32, error) {
	sorted := slices.Clone(ports)
	slices.Sort(sorted)
	if len(sorted) == 0 {
		return nil, fmt.Errorf("TCP destination requires at least one explicit port")
	}
	for i, port := range sorted {
		if port < 1 || port > 65535 || (i > 0 && port == sorted[i-1]) {
			return nil, fmt.Errorf("TCP destination requires unique ports between 1 and 65535")
		}
	}
	return sorted, nil
}

func validateHostname(host string) error {
	if host == "login.microsoftonline.com" || strings.HasSuffix(host, ".googleapis.com") {
		return fmt.Errorf("host %q is not handled by this configuration", host)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return fmt.Errorf("host %q is an IP address; use the ip field", host)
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

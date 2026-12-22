package v1alpha1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"

	alpha2 "github.com/navikt/union-operator/api/v1alpha2"
	apivalidation "k8s.io/apimachinery/pkg/api/validation"
	"sigs.k8s.io/controller-runtime/pkg/conversion"
)

const (
	RoutingAnnotation          = "data.nav.no/v1alpha1-routing"
	RequiresV1Alpha2Annotation = "data.nav.no/requires-v1alpha2"
	internalRoute              = "i"
	externalRoute              = "e"
	cloudSQLRoute              = "c"
	cloudSQLPort               = 3307
)

// routingHints records the original bucket for each occurrence of a flattened
// rule. Keying on the rule rather than its index permits unrelated spec edits.
type routingHints map[string]string

var _ conversion.Convertible = (*UnionTeamServiceAccounts)(nil)

func (src *UnionTeamServiceAccounts) ConvertTo(hub conversion.Hub) error {
	dst, ok := hub.(*alpha2.UnionTeamServiceAccounts)
	if !ok {
		return fmt.Errorf("unsupported conversion hub %T", hub)
	}
	dst.ObjectMeta = *src.ObjectMeta.DeepCopy()
	delete(dst.Annotations, RoutingAnnotation)
	delete(dst.Annotations, RequiresV1Alpha2Annotation)
	dst.Spec = alpha2.UnionTeamServiceAccountsSpec{Project: src.Spec.Project, Domain: src.Spec.Domain}
	dst.Status = alpha2.UnionTeamServiceAccountsStatus{Conditions: slices.Clone(src.Status.Conditions)}

	hints := make(routingHints)
	if src.Spec.ServiceAccounts != nil {
		dst.Spec.ServiceAccounts = make([]alpha2.UnionServiceAccount, 0, len(src.Spec.ServiceAccounts))
	}
	for _, account := range src.Spec.ServiceAccounts {
		out := alpha2.UnionServiceAccount{Name: account.Name}
		for _, host := range account.InternalAllowlist {
			hints.add(&out, alpha2.Host{Host: host.Host, Paths: slices.Clone(host.Paths)}, internalRoute)
		}
		for _, host := range account.ExternalAllowlist {
			hints.add(&out, alpha2.Host{Host: host.Host, Paths: slices.Clone(host.Paths)}, externalRoute)
		}
		for _, instance := range account.CloudSQL {
			hints.add(&out, alpha2.Host{IP: instance.IP, Protocol: "tcp", Ports: []int32{cloudSQLPort}}, cloudSQLRoute)
		}
		dst.Spec.ServiceAccounts = append(dst.Spec.ServiceAccounts, out)
	}
	if len(hints) == 0 {
		return nil
	}
	data, err := json.Marshal(hints)
	if err != nil {
		return fmt.Errorf("encode v1alpha1 routing hints: %w", err)
	}
	if dst.Annotations == nil {
		dst.Annotations = make(map[string]string)
	}
	dst.Annotations[RoutingAnnotation] = string(data)
	if err := apivalidation.ValidateAnnotationsSize(dst.Annotations); err != nil {
		return fmt.Errorf("store v1alpha1 routing hints: %w", err)
	}
	return nil
}

func (dst *UnionTeamServiceAccounts) ConvertFrom(hub conversion.Hub) error {
	src, ok := hub.(*alpha2.UnionTeamServiceAccounts)
	if !ok {
		return fmt.Errorf("unsupported conversion hub %T", hub)
	}
	dst.ObjectMeta = *src.ObjectMeta.DeepCopy()
	delete(dst.Annotations, RoutingAnnotation)
	dst.Spec = UnionTeamServiceAccountsSpec{Project: src.Spec.Project, Domain: src.Spec.Domain}
	dst.Status = UnionTeamServiceAccountsStatus{Conditions: slices.Clone(src.Status.Conditions)}

	legacy, _, err := splitAllowlist(src, false)
	dst.Spec.ServiceAccounts = legacy
	return err
}

// SplitAllowlist groups converted legacy routes and native rules by service
// account, preserving the order of src.Spec.ServiceAccounts in both results.
func SplitAllowlist(src *alpha2.UnionTeamServiceAccounts) ([]UnionServiceAccount, [][]alpha2.Host, error) {
	return splitAllowlist(src, true)
}

func splitAllowlist(src *alpha2.UnionTeamServiceAccounts, includeNative bool) ([]UnionServiceAccount, [][]alpha2.Host, error) {
	hints, err := readRoutingHints(src)
	if err != nil {
		return nil, nil, err
	}
	var legacy []UnionServiceAccount
	var native [][]alpha2.Host
	if src.Spec.ServiceAccounts != nil {
		legacy = make([]UnionServiceAccount, 0, len(src.Spec.ServiceAccounts))
		if includeNative {
			native = make([][]alpha2.Host, len(src.Spec.ServiceAccounts))
		}
	}
	for i, account := range src.Spec.ServiceAccounts {
		out := UnionServiceAccount{Name: account.Name}
		for _, rule := range account.Allowlist {
			route := hints.take(ruleKey(account.Name, rule))
			if route == "" && includeNative {
				native[i] = append(native[i], rule)
			}
			if err := projectRoute(&out, rule, route); err != nil {
				return nil, nil, fmt.Errorf("service account %q: %w", account.Name, err)
			}
		}
		legacy = append(legacy, out)
	}
	return legacy, native, nil
}

// CompatibilityAnnotations derives reserved annotations for a v1alpha2 write.
// Only the stored object's conversion hints can establish legacy routing.
func CompatibilityAnnotations(old, next *alpha2.UnionTeamServiceAccounts) (map[string]string, error) {
	var hints routingHints
	if old != nil {
		stored, err := readRoutingHints(old)
		if err != nil {
			return nil, err
		}
		hints, _, err = retainRoutingHints(old.Spec, stored)
		if err != nil {
			return nil, err
		}
	}
	retained, requiresV1Alpha2, err := retainRoutingHints(next.Spec, hints)
	if err != nil {
		return nil, err
	}
	annotations := make(map[string]string, 2)
	if requiresV1Alpha2 {
		annotations[RequiresV1Alpha2Annotation] = "true"
	}
	if len(retained) > 0 {
		data, err := json.Marshal(retained)
		if err != nil {
			return nil, fmt.Errorf("encode v1alpha1 routing hints: %w", err)
		}
		annotations[RoutingAnnotation] = string(data)
	}
	return annotations, nil
}

func readRoutingHints(src *alpha2.UnionTeamServiceAccounts) (routingHints, error) {
	var hints routingHints
	if data, ok := src.Annotations[RoutingAnnotation]; ok {
		if err := json.Unmarshal([]byte(data), &hints); err != nil {
			return nil, fmt.Errorf("decode v1alpha1 routing hints: %w", err)
		}
	}
	return hints, nil
}

func retainRoutingHints(spec alpha2.UnionTeamServiceAccountsSpec, hints routingHints) (routingHints, bool, error) {
	retained := make(routingHints)
	var requiresV1Alpha2 bool
	for _, account := range spec.ServiceAccounts {
		for _, rule := range account.Allowlist {
			key := ruleKey(account.Name, rule)
			route := hints.take(key)
			if route == "" {
				requiresV1Alpha2 = true
				continue
			}
			if err := validateRoute(rule, route); err != nil {
				return nil, false, fmt.Errorf("service account %q: %w", account.Name, err)
			}
			retained[key] += route
		}
	}
	return retained, requiresV1Alpha2, nil
}

func (h routingHints) add(account *alpha2.UnionServiceAccount, rule alpha2.Host, route string) {
	key := ruleKey(account.Name, rule)
	h[key] += route
	account.Allowlist = append(account.Allowlist, rule)
}

func (h routingHints) take(key string) string {
	routes := h[key]
	if routes == "" {
		return ""
	}
	h[key] = routes[1:]
	return routes[:1]
}

func ruleKey(account string, rule alpha2.Host) string {
	// Quote the fields so their boundaries remain unique even when paths contain whitespace.
	fields := fmt.Appendf(nil, "%q %q %q %q %q %v", account, rule.Host, rule.IP, rule.Protocol, rule.Paths, rule.Ports)
	hash := sha256.Sum256(fields)
	return hex.EncodeToString(hash[:16])
}

func projectRoute(account *UnionServiceAccount, rule alpha2.Host, route string) error {
	if err := validateRoute(rule, route); err != nil {
		return err
	}
	switch route {
	case internalRoute, externalRoute:
		host := Host{Host: rule.Host, Paths: slices.Clone(rule.Paths)}
		if route == internalRoute {
			account.InternalAllowlist = append(account.InternalAllowlist, host)
		} else {
			account.ExternalAllowlist = append(account.ExternalAllowlist, host)
		}
	case cloudSQLRoute:
		account.CloudSQL = append(account.CloudSQL, CloudSQLInstance{IP: rule.IP})
	}
	return nil
}

func validateRoute(rule alpha2.Host, route string) error {
	switch route {
	case internalRoute, externalRoute:
		if rule.IP != "" || rule.Protocol != "" || len(rule.Ports) != 0 {
			return fmt.Errorf("invalid hostname routing hint")
		}
	case cloudSQLRoute:
		if rule.Host != "" || rule.Protocol != "tcp" || !slices.Equal(rule.Ports, []int32{cloudSQLPort}) || len(rule.Paths) != 0 {
			return fmt.Errorf("invalid Cloud SQL routing hint")
		}
	case "":
	default:
		return fmt.Errorf("unknown v1alpha1 routing hint")
	}
	return nil
}

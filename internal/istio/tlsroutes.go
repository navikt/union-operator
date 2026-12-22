package istio

import (
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	uniontypes "github.com/navikt/union-operator/internal/types"
	networking "istio.io/api/networking/v1beta1"
	security "istio.io/api/security/v1beta1"
	istiotype "istio.io/api/type/v1beta1"
	istionetworking "istio.io/client-go/pkg/apis/networking/v1beta1"
	istiosecurity "istio.io/client-go/pkg/apis/security/v1beta1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const externalTLSGatewayName = externalGatewayName + "-tls"
const externalRouteSuffix = ".union-egress.invalid"
const (
	externalTLSLabel         = "data.nav.no/external-tls"
	externalTLSValue         = "true"
	externalTunnelPort       = 443
	externalTunnelName       = "tls-443"
	externalTunnelTargetPort = 10443
)

const ExternalGatewayServiceName = externalGatewayName

type tlsRouteKey struct {
	host string
	port int32
}

func (key tlsRouteKey) name() string {
	hash := sha256.Sum256(fmt.Appendf(nil, "%s:%d", key.host, key.port))
	return fmt.Sprintf("tls-%x", hash[:16])
}

// BuildExternalTLSResources builds hostname TLS and IP TCP routes over mTLS to
// the external gateway. It does not modify the gateway Service or apply resources.
func BuildExternalTLSResources(accounts []uniontypes.ServiceAccount, gatewayService *corev1.Service) ([]client.Object, error) {
	portsByHost := make(map[string]map[int32]struct{})
	legacy := legacyRouteIndex(accounts)
	ipByHost := make(map[string]netip.Addr)
	var policies []client.Object
	for _, sa := range accounts {
		seen := make(map[tlsRouteKey]bool)
		add := func(host, destination string, ports []int32) error {
			for _, port := range ports {
				key := tlsRouteKey{host: host, port: port}
				if seen[key] {
					continue
				}
				seen[key] = true
				target, err := externalTLSTargetPort(gatewayService, port)
				if err != nil {
					return fmt.Errorf("destination %q: %w", destination, err)
				}
				if portsByHost[host] == nil {
					portsByHost[host] = make(map[int32]struct{})
				}
				portsByHost[host][port] = struct{}{}
				policies = append(policies, newExternalTLSPolicy(sa, key, destination, target))
			}
			return nil
		}
		for _, dest := range sa.TLSDestinations {
			if err := legacy.checkHost(dest.Host); err != nil {
				return nil, err
			}
			if err := add(dest.Host, dest.Host, dest.Ports); err != nil {
				return nil, err
			}
		}
		for _, dest := range sa.TCPDestinations {
			host, err := legacy.checkIP(dest)
			if err != nil {
				return nil, err
			}
			ip := dest.IP.Unmap()
			ipByHost[host] = ip
			if err := add(host, ip.String(), dest.Ports); err != nil {
				return nil, err
			}
		}
	}
	if len(portsByHost) == 0 {
		return nil, nil
	}

	gateway := &istionetworking.Gateway{
		ObjectMeta: externalTLSMetadata(externalTLSGatewayName),
		Spec:       networking.Gateway{Selector: externalTLSGatewaySelector()},
	}
	toGateway := &istionetworking.DestinationRule{
		ObjectMeta: externalTLSMetadata("external-tls-tcp-to-gateway"),
		Spec:       networking.DestinationRule{Host: externalGatewayHost},
	}
	bundle := []client.Object{gateway, toGateway}
	for _, host := range slices.Sorted(maps.Keys(portsByHost)) {
		destination := tlsRouteKey{host: host}
		ip := ipByHost[host]
		meta := externalTLSMetadata(destination.readableName(ip, ""))
		meta.Labels["host"] = hostLabelValue(host)
		meta.Annotations = hostAnnotations(host, "")
		entry := &istionetworking.ServiceEntry{
			ObjectMeta: *meta.DeepCopy(),
			Spec: networking.ServiceEntry{
				Hosts: []string{host}, Location: networking.ServiceEntry_MESH_EXTERNAL,
				Resolution: networking.ServiceEntry_DNS,
			},
		}
		var subnet string
		if ip.IsValid() {
			subnet = netip.PrefixFrom(ip, ip.BitLen()).String()
			entry.Spec.Addresses = []string{subnet}
			entry.Spec.Endpoints = []*networking.WorkloadEntry{{Address: ip.String()}}
			entry.Spec.Resolution = networking.ServiceEntry_STATIC
		}
		virtual := &istionetworking.VirtualService{
			ObjectMeta: *meta.DeepCopy(),
			Spec:       networking.VirtualService{Hosts: []string{host}, Gateways: []string{meshGatewayName}},
		}
		virtual.Name = destination.readableName(ip, "mesh")
		fromGateway := &istionetworking.DestinationRule{
			ObjectMeta: meta,
			Spec: networking.DestinationRule{
				Host: host, ExportTo: []string{"."},
				TrafficPolicy: &networking.TrafficPolicy{Tls: &networking.ClientTLSSettings{Mode: networking.ClientTLSSettings_DISABLE}},
			},
		}
		fromGateway.Name = destination.readableName(ip, "from-gateway")
		for _, port := range slices.Sorted(maps.Keys(portsByHost[host])) {
			key := tlsRouteKey{host: host, port: port}
			addExternalTLSRoute(key, key.readableName(ip, ""), subnet, gateway, toGateway, entry, virtual)
			bundle = append(bundle, newTunnelGatewayRoute(key, key.readableName(ip, "gateway")))
		}
		bundle = append(bundle, entry, virtual, fromGateway)
	}
	return append(policies, bundle...), nil
}

type legacyRoutes struct {
	hosts map[string]bool
}

func legacyRouteIndex(accounts []uniontypes.ServiceAccount) legacyRoutes {
	index := legacyRoutes{hosts: make(map[string]bool)}
	for _, sa := range accounts {
		for _, host := range sa.ExternalAllowlist {
			index.hosts[host.Host] = true
		}
		for _, host := range sa.InternalAllowlist {
			index.hosts[host.Host] = true
		}
	}
	return index
}

func (r legacyRoutes) checkHost(host string) error {
	if strings.HasSuffix(host, externalRouteSuffix) {
		return fmt.Errorf("TLS destination %q uses the reserved gateway routing suffix", host)
	}
	if r.hosts[host] {
		return fmt.Errorf("TLS destination %q is also configured on a non-TLS route", host)
	}
	return nil
}

func (r legacyRoutes) checkIP(dest uniontypes.TCPDestination) (string, error) {
	ip := dest.IP.Unmap()
	if ip.Zone() != "" || !ip.IsGlobalUnicast() || len(dest.Ports) == 0 {
		return "", fmt.Errorf("TCP destination requires a unicast IP address without a zone and at least one port")
	}
	hash := sha256.Sum256(ip.AsSlice())
	host := fmt.Sprintf("ip-%x%s", hash[:16], externalRouteSuffix)
	if r.hosts[host] {
		return "", fmt.Errorf("TCP destination %q conflicts with reserved hostname %q", ip, host)
	}
	return host, nil
}

func externalTLSTargetPort(service *corev1.Service, destinationPort int32) (int32, error) {
	const port = externalTunnelPort
	if destinationPort < 1 || destinationPort > 65535 {
		return 0, fmt.Errorf("port %d is not available for external TLS routing", destinationPort)
	}
	if service == nil || service.Name != externalGatewayName || service.Namespace != EgressNamespace ||
		service.Spec.Selector["app"] != externalGatewayName || service.Spec.Selector["istio"] != istioGatewaySelector {
		return 0, fmt.Errorf("external gateway Service with the expected workload selector is required")
	}
	for _, listener := range service.Spec.Ports {
		if listener.Port != port {
			continue
		}
		target := listener.TargetPort.IntVal
		if listener.Protocol != corev1.ProtocolTCP || listener.Name != externalTunnelName ||
			listener.TargetPort.Type != intstr.Int || target != externalTunnelTargetPort {
			break
		}
		for _, other := range service.Spec.Ports {
			otherTarget := other.TargetPort.IntVal
			if otherTarget == 0 {
				otherTarget = other.Port
			}
			if other.Port != port && (other.TargetPort.Type == intstr.String || otherTarget == target) {
				return 0, fmt.Errorf("TLS port %d must use a dedicated, numeric targetPort", port)
			}
		}
		return target, nil
	}
	return 0, fmt.Errorf("external gateway Service requires %s:%d/TCP with dedicated targetPort %d", externalTunnelName, port, externalTunnelTargetPort)
}

func externalTLSMetadata(name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Name: name, Namespace: EgressNamespace, Labels: map[string]string{
		managedByLabel: managedByValue, externalTLSLabel: externalTLSValue,
	}}
}

func externalTLSGatewaySelector() map[string]string {
	return map[string]string{"app": externalGatewayName, "istio": istioGatewaySelector}
}

// The outer mTLS SNI identifies this host and port without matching legacy host policies.
func (key tlsRouteKey) gatewaySNI() string { return key.name() + externalRouteSuffix }

func (key tlsRouteKey) readableName(ip netip.Addr, role string) string {
	protocol, destination := "tls", key.host
	if ip.IsValid() {
		protocol, destination = "tcp", ip.String()
	}
	destination = destinationNameToken(destination)
	suffix := "-" + strings.TrimPrefix(key.name(), "tls-")[:16]
	if role != "" {
		suffix = "-" + role + suffix
	}
	if key.port != 0 {
		suffix = fmt.Sprintf("-%d%s", key.port, suffix)
	}
	prefix := protocol + "-"
	destination = strings.TrimRight(destination[:min(len(destination), 63-len(prefix)-len(suffix))], "-")
	return prefix + destination + suffix
}

func destinationNameToken(destination string) string {
	return strings.Trim(strings.NewReplacer(".", "-", ":", "-").Replace(destination), "-")
}

func addExternalTLSRoute(key tlsRouteKey, displayName, subnet string, gateway *istionetworking.Gateway, toGateway *istionetworking.DestinationRule,
	entry *istionetworking.ServiceEntry, virtual *istionetworking.VirtualService,
) {
	name, sni, port := key.name(), key.gatewaySNI(), uint32(key.port)
	const listener = externalTunnelPort
	gateway.Spec.Servers = append(gateway.Spec.Servers, &networking.Server{
		Name:  displayName,
		Port:  &networking.Port{Number: listener, Name: name, Protocol: tlsProtocol},
		Hosts: []string{sni},
		Tls:   &networking.ServerTLSSettings{Mode: networking.ServerTLSSettings_ISTIO_MUTUAL},
	})
	toGateway.Spec.Subsets = append(toGateway.Spec.Subsets, &networking.Subset{
		Name: displayName,
		TrafficPolicy: portLevelTrafficPolicy(&networking.TrafficPolicy_PortTrafficPolicy{
			Port: &networking.PortSelector{Number: listener},
			Tls:  &networking.ClientTLSSettings{Mode: networking.ClientTLSSettings_ISTIO_MUTUAL, Sni: sni},
		}),
	})
	protocol := tlsProtocol
	to := []*networking.RouteDestination{tlsDestination(externalGatewayHost, displayName, listener)}
	if subnet == "" {
		virtual.Spec.Tls = append(virtual.Spec.Tls, &networking.TLSRoute{
			Match: []*networking.TLSMatchAttributes{{Gateways: []string{meshGatewayName}, Port: port, SniHosts: []string{key.host}}},
			Route: to,
		})
	} else {
		protocol = tcpProtocol
		virtual.Spec.Tcp = append(virtual.Spec.Tcp, &networking.TCPRoute{
			Match: []*networking.L4MatchAttributes{{Gateways: []string{meshGatewayName}, Port: port, DestinationSubnets: []string{subnet}}},
			Route: to,
		})
	}
	entry.Spec.Ports = append(entry.Spec.Ports, &networking.ServicePort{Number: port, Name: fmt.Sprintf("%s-%d", strings.ToLower(protocol), port), Protocol: protocol})
}

func newTunnelGatewayRoute(key tlsRouteKey, name string) *istionetworking.VirtualService {
	// Istio picks the first TCP route for a matching server. Bind one route to each outer SNI.
	return &istionetworking.VirtualService{
		ObjectMeta: externalTLSMetadata(name),
		Spec: networking.VirtualService{
			Hosts:    []string{key.gatewaySNI()},
			Gateways: []string{externalTLSGatewayName},
			Tcp:      []*networking.TCPRoute{gatewayTCPRoute(key, externalTunnelPort)},
		},
	}
}

func gatewayTCPRoute(key tlsRouteKey, listenerPort int32) *networking.TCPRoute {
	return &networking.TCPRoute{
		Match: []*networking.L4MatchAttributes{{Gateways: []string{externalTLSGatewayName}, Port: uint32(listenerPort)}},
		Route: []*networking.RouteDestination{tlsDestination(key.host, "", uint32(key.port))},
	}
}

func tlsDestination(host, subset string, port uint32) *networking.RouteDestination {
	return &networking.RouteDestination{Destination: &networking.Destination{
		Host: host, Subset: subset, Port: &networking.PortSelector{Number: port},
	}}
}

func newExternalTLSPolicy(sa uniontypes.ServiceAccount, key tlsRouteKey, destination string, targetPort int32) *istiosecurity.AuthorizationPolicy {
	namespace := sa.Namespace()
	principal := fmt.Sprintf("cluster.local/ns/%s/sa/%s", namespace, sa.Name)
	hash := sha256.Sum256(fmt.Appendf(nil, "%s/%s", principal, key.name()))
	id := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(hash[:8]))
	budget := 63 - 2 - len(id)
	// Reserve room for the ServiceAccount when the workload namespace is long.
	namespace = strings.TrimRight(namespace[:min(len(namespace), budget-min(len(sa.Name), budget/2))], "-")
	account := strings.TrimRight(sa.Name[:min(len(sa.Name), budget-len(namespace))], "-")
	meta := externalTLSMetadata(namespace + "-" + account + "-" + id)
	meta.Annotations = map[string]string{"data.nav.no/destination": destination}
	meta.Labels["data.nav.no/destination-port"] = fmt.Sprint(key.port)
	meta.Labels["project"] = sa.Project
	meta.Labels["domain"] = sa.Domain
	meta.Labels["service-account"] = sa.Name
	meta.Labels["host"] = hostLabelValue(key.host)
	meta.Labels["host-type"] = "external-tls"
	return &istiosecurity.AuthorizationPolicy{
		ObjectMeta: meta,
		Spec: security.AuthorizationPolicy{
			Selector: &istiotype.WorkloadSelector{MatchLabels: externalTLSGatewaySelector()},
			Action:   security.AuthorizationPolicy_ALLOW,
			Rules: []*security.Rule{{
				From: []*security.Rule_From{{Source: &security.Source{Principals: []string{principal}}}},
				To:   []*security.Rule_To{{Operation: &security.Operation{Ports: []string{fmt.Sprint(targetPort)}}}},
				When: []*security.Condition{{Key: "connection.sni", Values: []string{key.gatewaySNI()}}},
			}},
		},
	}
}

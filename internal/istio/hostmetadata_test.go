package istio

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	alpha2 "github.com/navikt/union-operator/api/v1alpha2"
	"github.com/navikt/union-operator/internal/adapter"
	"github.com/navikt/union-operator/internal/allowlist"
	uniontypes "github.com/navikt/union-operator/internal/types"
	networking "istio.io/api/networking/v1beta1"
	security "istio.io/api/security/v1beta1"
	istiotype "istio.io/api/type/v1beta1"
	istionetworking "istio.io/client-go/pkg/apis/networking/v1beta1"
	istiosecurity "istio.io/client-go/pkg/apis/security/v1beta1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const longTestHost = "tenant-with-a-deliberately-long-identifier.environment.api.example.com"

func TestExternalTLSPolicyIdentifiesCallerAndRecordsDestination(t *testing.T) {
	sa := testServiceAccount()
	caller := sa.Namespace() + "-" + sa.Name + "-"
	other := sa
	other.Name = "other"
	longAccount := sa
	longAccount.Name = strings.Repeat("a", 48) + "-" + strings.Repeat("b", 14)
	longCaller := longAccount
	env := *longCaller.UnionEnv
	env.Project = strings.Repeat("p", 24) + "-long-project"
	longCaller.UnionEnv = &env
	names := make(map[string]bool)
	for _, tc := range []struct {
		account     uniontypes.ServiceAccount
		key         tlsRouteKey
		destination string
		prefix      string
	}{
		{sa, tlsRouteKey{"api.example.com", 443}, "api.example.com", caller},
		{sa, tlsRouteKey{"api.example.com", 8443}, "api.example.com", caller},
		{other, tlsRouteKey{"api.example.com", 443}, "api.example.com", sa.Namespace() + "-other-"},
		{sa, tlsRouteKey{"synthetic", 3307}, "::1:abcd", caller},
		{sa, tlsRouteKey{longTestHost, 443}, longTestHost, caller},
		{sa, tlsRouteKey{longTestHost + ".other", 443}, longTestHost + ".other", caller},
		{longAccount, tlsRouteKey{"api.example.com", 443}, "api.example.com", sa.Namespace() + "-" + strings.Repeat("a", 26) + "-"},
		{longCaller, tlsRouteKey{"api.example.com", 443}, "api.example.com", strings.Repeat("p", 24) + "-" + strings.Repeat("a", 24) + "-"},
	} {
		policy := newExternalTLSPolicy(tc.account, tc.key, tc.destination, 10443)
		name := policy.Name
		if problems := validation.IsDNS1123Label(name); len(problems) != 0 {
			t.Fatalf("invalid policy name %q: %v", name, problems)
		}
		if !strings.HasPrefix(name, tc.prefix) || len(name) != len(tc.prefix)+13 || names[name] {
			t.Fatalf("expected a distinct policy name with prefix %q and a short ID, got %q", tc.prefix, name)
		}
		names[name] = true
		if policy.Annotations["data.nav.no/destination"] != tc.destination ||
			policy.Labels["data.nav.no/destination-port"] != fmt.Sprint(tc.key.port) ||
			policy.Labels["service-account"] != tc.account.Name {
			t.Fatalf("unexpected policy metadata: labels %v, annotations %v", policy.Labels, policy.Annotations)
		}
	}
}

func TestExternalTLSPolicyUsesCurrentName(t *testing.T) {
	ctx := t.Context()
	sa := testServiceAccount()
	desired := newExternalTLSPolicy(sa, tlsRouteKey{"api.example.com", 443}, "api.example.com", 10443)
	currentName := client.ObjectKeyFromObject(desired)
	old := desired.DeepCopy()
	old.Name = sa.Name + desired.Name[strings.LastIndexByte(desired.Name, '-'):]
	c := hostTestClient(t, old)
	r := Reconciler{Client: c}
	if err := r.syncExternalTLS(ctx, c, []client.Object{desired}); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, currentName, &istiosecurity.AuthorizationPolicy{}); err != nil {
		t.Fatalf("grant must use the current name: %v", err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(old), &istiosecurity.AuthorizationPolicy{}); !apierrors.IsNotFound(err) {
		t.Fatalf("old name must not be reused or left behind: %v", err)
	}
}

func TestExternalTLSSharedRouteOnlyGrantsCurrentOwners(t *testing.T) {
	ctx := t.Context()
	first := testServiceAccount()
	first.TLSDestinations = []uniontypes.TLSDestination{{Host: "tls.example.com", Ports: []int32{443}}}
	second := first
	second.Name = "second"
	env := *first.UnionEnv
	owner := *env.UTSAOwnerReference
	owner.UID = "second-uid"
	env.UTSAOwnerReference = &owner
	second.UnionEnv = &env
	contender := second
	contender.UnionEnv = first.UnionEnv
	contender.TLSDestinations = []uniontypes.TLSDestination{{Host: "not-owned.example.com", Ports: []int32{443}}}
	service := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: externalGatewayName, Namespace: EgressNamespace}, Spec: corev1.ServiceSpec{
		Selector: externalTLSGatewaySelector(),
		Ports:    []corev1.ServicePort{{Name: "tls-443", Port: 443, TargetPort: intstr.FromInt32(10443), Protocol: corev1.ProtocolTCP}},
	}}
	account := func(sa uniontypes.ServiceAccount) *corev1.ServiceAccount {
		return &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{
			Name: sa.Name, Namespace: sa.Namespace(), OwnerReferences: sa.OwnerReferences(),
		}}
	}
	baseline := &istiosecurity.AuthorizationPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-all-egress-gateway", Namespace: EgressNamespace},
		Spec: security.AuthorizationPolicy{
			Selector: &istiotype.WorkloadSelector{MatchLabels: map[string]string{"istio": "egressgateway"}},
		},
	}
	oldGuard := &istiosecurity.AuthorizationPolicy{
		ObjectMeta: externalTLSMetadata(externalTLSGatewayName + "-default-deny"),
		Spec: security.AuthorizationPolicy{
			Selector: &istiotype.WorkloadSelector{MatchLabels: externalTLSGatewaySelector()},
		},
	}
	c := hostTestClient(t, service, account(first), account(second), baseline, oldGuard)
	r := Reconciler{Client: c}
	for _, step := range []struct {
		accounts []uniontypes.ServiceAccount
		grants   []string
	}{
		{[]uniontypes.ServiceAccount{first, second, contender}, []string{first.Name, second.Name}},
		{[]uniontypes.ServiceAccount{second, contender}, []string{second.Name}},
		{[]uniontypes.ServiceAccount{contender}, nil},
	} {
		if err := r.ReconcileExternalTLS(ctx, c, step.accounts, first.OwnerUID()); err != nil {
			t.Fatal(err)
		}
		if err := c.Get(ctx, client.ObjectKeyFromObject(baseline), &istiosecurity.AuthorizationPolicy{}); err != nil {
			t.Fatalf("IaC default-deny policy must remain in place: %v", err)
		}
		var policies istiosecurity.AuthorizationPolicyList
		if err := c.List(ctx, &policies); err != nil {
			t.Fatal(err)
		}
		var granted []string
		for _, policy := range policies.Items {
			if policy.Name == baseline.Name {
				continue
			}
			if policy.Labels["host"] != "tls.example.com" {
				t.Fatalf("granted access for an unowned route: %s", policy.Labels["host"])
			}
			granted = append(granted, policy.Labels["service-account"])
		}
		slices.Sort(granted)
		slices.Sort(step.grants)
		if !slices.Equal(granted, step.grants) {
			t.Fatalf("wrong service account grants: got %v, want %v", granted, step.grants)
		}
		var routes istionetworking.VirtualServiceList
		if err := c.List(ctx, &routes); err != nil {
			t.Fatal(err)
		}
		if (len(step.grants) == 0 && len(routes.Items) != 0) || (len(step.grants) > 0 && len(routes.Items) != 2) {
			t.Fatalf("unexpected shared route count %d for %v", len(routes.Items), step.grants)
		}
	}
}

func TestV1Alpha2ExternalTLSRoutes(t *testing.T) {
	const hostname = "tls.example.com"
	desired, err := adapter.FromV1Alpha2(&alpha2.UnionTeamServiceAccounts{
		Spec: alpha2.UnionTeamServiceAccountsSpec{
			Project: "project", Domain: "dev",
			ServiceAccounts: []alpha2.UnionServiceAccount{
				{Name: "worker", Allowlist: []alpha2.Host{{Host: hostname, Protocol: "tcp", Ports: []int32{8443, 443}}}},
				{Name: "reader", Allowlist: []alpha2.Host{{Host: hostname, Protocol: "tcp", Ports: []int32{443}}}},
			},
		},
	}, "gcp-project", nil)
	if err != nil {
		t.Fatal(err)
	}
	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: externalGatewayName, Namespace: EgressNamespace},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{"app": externalGatewayName, "istio": "egressgateway"},
			Ports: []corev1.ServicePort{
				{Name: "http2", Port: 80, TargetPort: intstr.FromInt32(8080), Protocol: corev1.ProtocolTCP},
				{Name: "tls-443", Port: 443, TargetPort: intstr.FromInt32(10443), Protocol: corev1.ProtocolTCP},
			},
		},
	}
	objects, err := BuildExternalTLSResources(desired.ServiceAccounts, service)
	if err != nil {
		t.Fatal(err)
	}
	var gateway *istionetworking.Gateway
	var virtual *istionetworking.VirtualService
	var toGateway *istionetworking.DestinationRule
	policies := make(map[string][]string)
	upstreams := make(map[string]*networking.Destination)
	for _, object := range objects {
		switch obj := object.(type) {
		case *istionetworking.Gateway:
			gateway = obj
		case *istionetworking.VirtualService:
			if slices.Equal(obj.Spec.Gateways, []string{meshGatewayName}) {
				virtual = obj
			} else {
				upstreams[obj.Spec.Hosts[0]] = obj.Spec.Tcp[0].Route[0].Destination
			}
		case *istionetworking.DestinationRule:
			if obj.Spec.Host == externalGatewayHost {
				toGateway = obj
			} else if obj.Spec.Host != hostname || obj.Spec.GetTrafficPolicy().GetTls().GetMode() != networking.ClientTLSSettings_DISABLE {
				t.Fatalf("gateway must forward client TLS without originating TLS: %v", obj)
			}
		case *istionetworking.ServiceEntry:
			if len(obj.Spec.Ports) != 2 || obj.Spec.Ports[0].Protocol != "TLS" || obj.Spec.Ports[1].Protocol != "TLS" {
				t.Fatalf("expected TLS service ports: %v", &obj.Spec)
			}
			assertReadableServiceEntryName(t, obj.Name, "tls-tls-example-com-")
		case *istiosecurity.AuthorizationPolicy:
			if obj.Spec.GetSelector().GetMatchLabels()["app"] != externalGatewayName {
				t.Fatalf("policy must be scoped to the external gateway: %v", &obj.Spec)
			}
			rule := obj.Spec.Rules[0]
			if rule.When[0].Key != testSNICondition {
				t.Fatalf("policy must match SNI: %v", rule)
			}
			key := rule.When[0].Values[0] + ":" + rule.To[0].Operation.Ports[0]
			policies[key] = append(policies[key], rule.From[0].Source.Principals[0])
		}
	}
	if gateway == nil || virtual == nil || toGateway == nil || len(gateway.Spec.Servers) != 2 ||
		len(virtual.Spec.Tls) != 2 || len(upstreams) != 2 || len(toGateway.Spec.Subsets) != 2 {
		t.Fatalf("expected one two-port route: %v", objects)
	}
	assertExternalTLSRoutes(t, hostname, gateway, virtual, toGateway, policies, upstreams)
	assertReadableVirtualServiceNames(t, objects, []string{"tls-tls-example-com-mesh-", "tls-tls-example-com-443-gateway-", "tls-tls-example-com-8443-gateway-"})
	service.Spec.Ports = service.Spec.Ports[:1]
	if objects, err := BuildExternalTLSResources(desired.ServiceAccounts, service); err == nil || objects != nil {
		t.Fatalf("unconfigured port must reject the entire resource set: %v, %v", objects, err)
	}
}

func assertExternalTLSRoutes(
	t *testing.T,
	hostname string,
	gateway *istionetworking.Gateway,
	virtual *istionetworking.VirtualService,
	toGateway *istionetworking.DestinationRule,
	policies map[string][]string,
	upstreams map[string]*networking.Destination,
) {
	t.Helper()
	for i, want := range []struct {
		port       uint32
		principals []string
	}{
		{443, []string{"cluster.local/ns/project-dev/sa/worker", "cluster.local/ns/project-dev/sa/reader"}},
		{8443, []string{"cluster.local/ns/project-dev/sa/worker"}},
	} {
		server, subset := gateway.Spec.Servers[i], toGateway.Spec.Subsets[i]
		meshMatch, to := virtual.Spec.Tls[i].Match[0], virtual.Spec.Tls[i].Route[0].Destination
		outerTLS := subset.TrafficPolicy.PortLevelSettings[0].Tls
		from := upstreams[outerTLS.Sni]
		if meshMatch.Port != want.port || meshMatch.SniHosts[0] != hostname || to.Host != externalGatewayHost ||
			to.Subset != subset.Name || to.Port.Number != 443 || from.GetHost() != hostname || from.GetPort().GetNumber() != want.port {
			t.Fatalf("route on %d does not match client SNI and forward to the requested port", want.port)
		}
		if server.Tls.Mode != networking.ServerTLSSettings_ISTIO_MUTUAL ||
			outerTLS.Mode != networking.ClientTLSSettings_ISTIO_MUTUAL || outerTLS.Sni != server.Hosts[0] || outerTLS.Sni == hostname {
			t.Fatalf("gateway and sidecar mTLS settings disagree on port %d", want.port)
		}
		got := policies[outerTLS.Sni+":10443"]
		if !slices.Equal(got, want.principals) {
			t.Fatalf("port %d allowed %v, want %v", want.port, got, want.principals)
		}
	}
}

func TestSharedExternalListenerKeepsRoutesSeparateBySNI(t *testing.T) {
	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: externalGatewayName, Namespace: EgressNamespace},
		Spec: corev1.ServiceSpec{
			Selector: externalTLSGatewaySelector(),
			Ports: []corev1.ServicePort{
				{Name: "tls-443", Port: 443, TargetPort: intstr.FromInt32(10443), Protocol: corev1.ProtocolTCP},
			},
		},
	}
	desired, err := adapter.FromV1Alpha2(&alpha2.UnionTeamServiceAccounts{
		Spec: alpha2.UnionTeamServiceAccountsSpec{
			Project: "project", Domain: "dev",
			ServiceAccounts: []alpha2.UnionServiceAccount{{Name: "worker", Allowlist: []alpha2.Host{
				{Host: "example.com", Protocol: "tcp", Ports: []int32{443, 8443}},
				{IP: "192.0.2.10", Protocol: "tcp", Ports: []int32{3307}},
			}}},
		},
	}, "gcp-project", nil)
	if err != nil {
		t.Fatal(err)
	}
	objects, err := BuildExternalTLSResources(desired.ServiceAccounts, service)
	if err != nil {
		t.Fatal(err)
	}
	expected := map[uint32]string{443: "example.com", 8443: "example.com", 3307: ""}
	routes := make(map[string]uint32)
	subsets := make(map[string]string)
	meshSubsets := make(map[string]bool)
	var gateway *istionetworking.Gateway
	for _, object := range objects {
		switch obj := object.(type) {
		case *istionetworking.Gateway:
			gateway = obj
		case *istionetworking.DestinationRule:
			if obj.Spec.Host == externalGatewayHost {
				if obj.Name != "external-tls-tcp-to-gateway" {
					t.Fatalf("unexpected shared TCP/TLS DestinationRule name: %q", obj.Name)
				}
				for _, subset := range obj.Spec.Subsets {
					subsets[subset.TrafficPolicy.PortLevelSettings[0].Tls.Sni] = subset.Name
				}
			}
		case *istionetworking.VirtualService:
			if slices.Equal(obj.Spec.Gateways, []string{meshGatewayName}) {
				for _, tls := range obj.Spec.Tls {
					if tls.Route[0].Destination.Port.Number != 443 {
						t.Fatal("mesh TLS traffic must use the shared gateway port")
					}
					meshSubsets[tls.Route[0].Destination.Subset] = true
				}
				for _, tcp := range obj.Spec.Tcp {
					if tcp.Route[0].Destination.Port.Number != 443 {
						t.Fatal("mesh TCP traffic must use the shared gateway port")
					}
					meshSubsets[tcp.Route[0].Destination.Subset] = true
				}
				continue
			}
			if len(obj.Spec.Hosts) != 1 || len(obj.Spec.Tcp) != 1 || obj.Spec.Tcp[0].Match[0].Port != 443 {
				t.Fatalf("expected exactly one gateway TCP route bound to a single SNI: %v", &obj.Spec)
			}
			destination := obj.Spec.Tcp[0].Route[0].Destination
			wantHost, ok := expected[destination.Port.Number]
			if !ok || (wantHost != "" && wantHost != destination.Host) {
				t.Fatalf("unexpected upstream destination: %v", destination)
			}
			delete(expected, destination.Port.Number)
			routes[obj.Spec.Hosts[0]] = destination.Port.Number
		}
	}
	if gateway == nil || len(gateway.Spec.Servers) != 3 || len(routes) != 3 || len(expected) != 0 {
		t.Fatalf("expected three independent SNI routes: routes=%v missing=%v", routes, expected)
	}
	assertSharedServerNames(t, gateway, routes, subsets, meshSubsets)
	assertUpstreamDestinationRuleNames(t, objects, "tls-example-com-from-gateway-", "tcp-192-0-2-10-from-gateway-")
}

func assertSharedServerNames(t *testing.T, gateway *istionetworking.Gateway, routes map[string]uint32, subsets map[string]string, meshSubsets map[string]bool) {
	t.Helper()
	wantNames := map[uint32]string{
		443: "tls-example-com-443-", 8443: "tls-example-com-8443-", 3307: "tcp-192-0-2-10-3307-",
	}
	for _, server := range gateway.Spec.Servers {
		if len(server.Hosts) != 1 || routes[server.Hosts[0]] == 0 || server.Port.Number != 443 ||
			server.Tls.Mode != networking.ServerTLSSettings_ISTIO_MUTUAL {
			t.Fatalf("invalid shared gateway server: %v", server)
		}
		sni := server.Hosts[0]
		if !strings.HasPrefix(server.Name, wantNames[routes[sni]]) || subsets[sni] != server.Name || !meshSubsets[server.Name] {
			t.Fatalf("Gateway server, DestinationRule subset, and mesh route disagree on readable name %q for %q", server.Name, sni)
		}
		if sni != server.Port.Name+externalRouteSuffix || len(validation.IsDNS1123Label(server.Name)) != 0 {
			t.Fatalf("expected a DNS-safe server name with unchanged port name and SNI: %v", server)
		}
	}
}

func TestV1Alpha2ProgramsExistingEgressRoutes(t *testing.T) {
	ctx := context.Background()
	const (
		internalHost = "internal.example.com"
		externalHost = "external.example.com"
	)
	hostmap := uniontypes.OnpremHostMap{internalHost: {Protocol: "TCP"}}
	desired, err := adapter.FromV1Alpha2(&alpha2.UnionTeamServiceAccounts{
		Spec: alpha2.UnionTeamServiceAccountsSpec{
			Project: "project", Domain: "dev",
			ServiceAccounts: []alpha2.UnionServiceAccount{{Name: "worker", Allowlist: []alpha2.Host{
				{Host: externalHost, Protocol: "http", Paths: []string{"/api/*"}},
				{Host: internalHost, Protocol: "tcp"},
			}}},
		},
	}, "gcp-project", hostmap)
	if err != nil {
		t.Fatal(err)
	}

	c := hostTestClient(t)
	r := Reconciler{Client: c, OnpremHosts: hostmap}
	for _, ensure := range []func(context.Context, []uniontypes.ServiceAccount) error{
		r.EnsureExternalHosts, r.EnsureAuthorizationPolicies,
	} {
		if err := ensure(ctx, desired.ServiceAccounts); err != nil {
			t.Fatal(err)
		}
	}
	assertHostResourceCount(t, c, externalHost, 1)
	for _, tt := range []struct {
		host     string
		hostType string
		path     string
	}{
		{externalHost, hostTypeLabelExternal, "/api/*"},
		{internalHost, hostTypeLabelInternal, ""},
	} {
		policies := &istiosecurity.AuthorizationPolicyList{}
		if err := c.List(ctx, policies, inEgressNamespace(), matchingHostLabel(tt.host)); err != nil {
			t.Fatal(err)
		}
		if len(policies.Items) != 1 || policies.Items[0].Labels["host-type"] != tt.hostType {
			t.Fatalf("unexpected authorization policy for %q: %v", tt.host, policies.Items)
		}
		rule := policies.Items[0].Spec.Rules[0]
		if tt.path != "" {
			if len(rule.To) != 1 || len(rule.To[0].Operation.Paths) != 1 || rule.To[0].Operation.Paths[0] != tt.path {
				t.Fatalf("lost HTTP path restriction for %q: %v", tt.host, rule)
			}
		} else if len(rule.When) != 1 || rule.When[0].Key != testSNICondition || len(rule.When[0].Values) != 1 || rule.When[0].Values[0] != tt.host {
			t.Fatalf("lost TCP SNI restriction for %q: %v", tt.host, rule)
		}
	}
}

func TestV1Alpha2IPRoutesMatchExactAddressAndPort(t *testing.T) {
	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: externalGatewayName, Namespace: EgressNamespace},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{"app": externalGatewayName, "istio": "egressgateway"},
			Ports:    []corev1.ServicePort{{Name: "tls-443", Port: 443, TargetPort: intstr.FromInt32(10443), Protocol: corev1.ProtocolTCP}},
		},
	}
	want := map[string]string{"192.0.2.10/32": "192.0.2.10", "2001:db8::10/128": "2001:db8::10"}
	namePrefixes := map[string]string{"192.0.2.10": "tcp-192-0-2-10-", "2001:db8::10": "tcp-2001-db8--10-"}
	desired, err := adapter.FromV1Alpha2(&alpha2.UnionTeamServiceAccounts{
		Spec: alpha2.UnionTeamServiceAccountsSpec{
			Project: "project", Domain: "dev",
			ServiceAccounts: []alpha2.UnionServiceAccount{{Name: "worker", Allowlist: []alpha2.Host{
				{IP: "192.0.2.10", Protocol: "tcp", Ports: []int32{3307}},
				{IP: "2001:0db8::10", Protocol: "tcp", Ports: []int32{3307}},
			}}},
		},
	}, "gcp-project", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(desired.ServiceAccounts[0].CloudSQL) != 0 {
		t.Fatal("IP routes must not use the legacy Cloud SQL gateway")
	}
	objects, err := BuildExternalTLSResources(desired.ServiceAccounts, service)
	if err != nil {
		t.Fatal(err)
	}
	entries := make(map[string]string)
	policies := make(map[string]bool)
	subsets := make(map[string]string)
	var routes []*istionetworking.VirtualService
	upstreams := make(map[string]*networking.Destination)
	for _, object := range objects {
		switch obj := object.(type) {
		case *istionetworking.ServiceEntry:
			spec := &obj.Spec
			if len(spec.Addresses) != 1 || len(spec.Endpoints) != 1 || spec.Endpoints[0].Address != want[spec.Addresses[0]] ||
				len(spec.Ports) != 1 || spec.Ports[0].Protocol != "TCP" || spec.Resolution != networking.ServiceEntry_STATIC {
				t.Fatalf("expected an exact static TCP endpoint: %v", spec)
			}
			assertReadableServiceEntryName(t, obj.Name, namePrefixes[spec.Endpoints[0].Address])
			entries[spec.Hosts[0]] = spec.Addresses[0]
		case *istionetworking.DestinationRule:
			if obj.Spec.Host == externalGatewayHost {
				for _, subset := range obj.Spec.Subsets {
					tls := subset.TrafficPolicy.PortLevelSettings[0].Tls
					if tls.Mode != networking.ClientTLSSettings_ISTIO_MUTUAL {
						t.Fatal("IP route to gateway must use mTLS")
					}
					subsets[subset.Name] = tls.Sni
				}
			} else if obj.Spec.GetTrafficPolicy().GetTls().GetMode() != networking.ClientTLSSettings_DISABLE {
				t.Fatal("gateway must not originate TLS to the target IP")
			}
		case *istionetworking.VirtualService:
			if slices.Equal(obj.Spec.Gateways, []string{meshGatewayName}) {
				routes = append(routes, obj)
			} else {
				upstreams[obj.Spec.Hosts[0]] = obj.Spec.Tcp[0].Route[0].Destination
			}
		case *istiosecurity.AuthorizationPolicy:
			rule := obj.Spec.Rules[0]
			if !slices.Equal(rule.From[0].Source.Principals, []string{"cluster.local/ns/project-dev/sa/worker"}) ||
				!slices.Equal(rule.To[0].Operation.Ports, []string{"10443"}) || rule.When[0].Key != testSNICondition ||
				obj.Spec.GetSelector().GetMatchLabels()["app"] != externalGatewayName {
				t.Fatalf("unexpected IP route authorization: %v", &obj.Spec)
			}
			policies[rule.When[0].Values[0]] = true
		}
	}
	if len(entries) != len(want) || len(routes) != len(want) || len(policies) != len(want) {
		t.Fatalf("expected separate routes and policies for both IPs: %v", objects)
	}
	assertExactIPRoutes(t, routes, entries, subsets, policies, upstreams)
	assertReadableVirtualServiceNames(t, objects, []string{
		"tcp-192-0-2-10-mesh-", "tcp-192-0-2-10-3307-gateway-",
		"tcp-2001-db8--10-mesh-", "tcp-2001-db8--10-3307-gateway-",
	})
	assertUpstreamDestinationRuleNames(t, objects, "tcp-192-0-2-10-from-gateway-", "tcp-2001-db8--10-from-gateway-")
	service.Spec.Ports = nil
	if objects, err := BuildExternalTLSResources(desired.ServiceAccounts, service); err == nil || objects != nil {
		t.Fatalf("an IP route must not use an unconfigured gateway port: %v, %v", objects, err)
	}
}

func assertReadableServiceEntryName(t *testing.T, name, prefix string) {
	t.Helper()
	if !strings.HasPrefix(name, prefix) || len(name) != len(prefix)+16 || len(validation.IsDNS1123Label(name)) != 0 {
		t.Errorf("expected a DNS-safe ServiceEntry name with prefix %q and a short ID, got %q", prefix, name)
	}
}

func assertUpstreamDestinationRuleNames(t *testing.T, objects []client.Object, prefixes ...string) {
	t.Helper()
	var names []string
	for _, obj := range objects {
		if rule, ok := obj.(*istionetworking.DestinationRule); ok && rule.Spec.Host != externalGatewayHost {
			names = append(names, rule.Name)
		}
	}
	if len(names) != len(prefixes) {
		t.Fatalf("unexpected upstream DestinationRule names: %v", names)
	}
	for _, prefix := range prefixes {
		if !slices.ContainsFunc(names, func(name string) bool {
			return strings.HasPrefix(name, prefix) && len(name) == len(prefix)+16 && len(validation.IsDNS1123Label(name)) == 0
		}) {
			t.Errorf("expected a DNS-safe DestinationRule name with prefix %q and a short ID, got %v", prefix, names)
		}
	}
}

func assertReadableVirtualServiceNames(t *testing.T, objects []client.Object, prefixes []string) {
	t.Helper()
	var names []string
	for _, object := range objects {
		if vs, ok := object.(*istionetworking.VirtualService); ok {
			if problems := validation.IsDNS1123Label(vs.Name); len(problems) != 0 {
				t.Fatalf("invalid VirtualService name %q: %v", vs.Name, problems)
			}
			names = append(names, vs.Name)
		}
	}
	if len(names) != len(prefixes) {
		t.Fatalf("expected one VirtualService per prefix, got %v", names)
	}
	for _, prefix := range prefixes {
		if !slices.ContainsFunc(names, func(name string) bool { return strings.HasPrefix(name, prefix) }) {
			t.Errorf("no VirtualService with prefix %q in %v", prefix, names)
		}
	}
}

func assertExactIPRoutes(
	t *testing.T, routes []*istionetworking.VirtualService, entries, subsets map[string]string, policies map[string]bool,
	upstreams map[string]*networking.Destination,
) {
	t.Helper()
	for _, route := range routes {
		if len(route.Spec.Tls) != 0 || len(route.Spec.Tcp) != 1 {
			t.Fatalf("IP routing must use TCP on both hops: %v", &route.Spec)
		}
		mesh := route.Spec.Tcp[0]
		to := mesh.Route[0].Destination
		from := upstreams[subsets[to.Subset]]
		match := mesh.Match[0]
		if entries[from.GetHost()] == "" || !slices.Equal(match.DestinationSubnets, []string{entries[from.GetHost()]}) ||
			!slices.Equal(match.Gateways, []string{meshGatewayName}) || match.Port != 3307 || from.GetPort().GetNumber() != 3307 ||
			to.Host != externalGatewayHost || to.Port.Number != 443 || !policies[subsets[to.Subset]] {
			t.Fatalf("route does not bind an exact IP and port to its mTLS grant: %v", &route.Spec)
		}
	}
}

func TestHostResourceMetadataAndRouting(t *testing.T) {
	for _, value := range []string{"api.example.com", strings.Repeat("a", 51) + ".example.com", longTestHost} {
		t.Run(value, func(t *testing.T) {
			host := allowlist.Host{Host: value, Paths: []string{"/api/*"}}
			se := newHTTPSServiceEntry(host)
			vs := newVirtualServiceForExternalHost(&host)
			to := newExternalHostDestinationRuleToGateway(host)
			from := newExternalHostDestinationRuleFromGateway(host)
			ap, err := newAuthorizationPolicy(testServiceAccount(), &authPolicyData{Host: value, HostName: value, Paths: host.Paths}, value, httpsProtocol, hostTypeLabelExternal)
			if err != nil {
				t.Fatal(err)
			}
			for _, obj := range []client.Object{se, vs, to, from, ap} {
				if errs := validation.IsDNS1123Subdomain(obj.GetName()); len(errs) != 0 {
					t.Fatalf("invalid name %q: %v", obj.GetName(), errs)
				}
				for key, label := range obj.GetLabels() {
					if errs := validation.IsValidLabelValue(label); len(errs) != 0 {
						t.Fatalf("invalid %s label %q: %v", key, label, errs)
					}
				}
				if obj.GetLabels()["host"] != host.LabelValue() {
					t.Fatalf("incorrect host label on %q", obj.GetName())
				}
				if len(value) > 63 {
					if obj.GetAnnotations()[hostAnnotation] != value {
						t.Fatalf("full hostname missing on %q", obj.GetName())
					}
				} else if len(obj.GetAnnotations()) != 0 {
					t.Fatalf("changed short-host annotations on %q", obj.GetName())
				}
			}
			if len(value) <= 63 {
				legacyName := strings.ReplaceAll(value, ".", "-")
				if se.Name != legacyName || vs.Name != legacyName || to.Name != legacyName+"-to-gateway" || from.Name != legacyName+"-from-gateway" {
					t.Fatal("changed short-host resource names")
				}
			}
			if se.Spec.Hosts[0] != value || vs.Spec.Hosts[0] != value || from.Spec.Host != value || vs.Spec.Http[1].Route[0].Destination.Host != value {
				t.Fatal("replaced a routing hostname with an identifier")
			}
			if to.Spec.Subsets[0].Name != host.Name() || vs.Spec.Http[0].Route[0].Destination.Subset != to.Spec.Subsets[0].Name {
				t.Fatal("subset names do not agree")
			}
			if errs := validation.IsDNS1123Label(to.Spec.Subsets[0].Name); len(errs) != 0 {
				t.Fatalf("invalid subset name: %v", errs)
			}
			if to.Spec.Subsets[0].TrafficPolicy.PortLevelSettings[0].Tls.Sni != value || from.Spec.TrafficPolicy.PortLevelSettings[0].Tls.Sni != value {
				t.Fatal("replaced the TLS SNI hostname")
			}
			operation := ap.Spec.Rules[0].To[0].Operation
			if operation.Hosts[0] != value || operation.Paths[0] != "/api/*" || ap.Labels["parent-host"] != host.LabelValue() {
				t.Fatal("incorrect authorization policy host, paths or parent label")
			}
		})
	}
}

func hostTestClient(t *testing.T, objects ...client.Object) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{istionetworking.AddToScheme, istiosecurity.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
}

func assertHostResourceCount(t *testing.T, c client.Client, host string, want int) {
	t.Helper()
	for _, list := range []client.ObjectList{&istionetworking.ServiceEntryList{}, &istionetworking.VirtualServiceList{}, &istionetworking.DestinationRuleList{}, &istiosecurity.AuthorizationPolicyList{}} {
		if err := c.List(context.Background(), list, inEgressNamespace(), matchingHostLabel(host)); err != nil {
			t.Fatal(err)
		}
		count := 0
		switch list := list.(type) {
		case *istionetworking.ServiceEntryList:
			count = len(list.Items)
		case *istionetworking.VirtualServiceList:
			count = len(list.Items)
		case *istionetworking.DestinationRuleList:
			count = len(list.Items)
		case *istiosecurity.AuthorizationPolicyList:
			count = len(list.Items)
		}
		expected := want
		if _, ok := list.(*istionetworking.DestinationRuleList); ok {
			expected *= 2
		}
		if count != expected {
			t.Fatalf("%T for %q: got %d, want %d", list, host, count, expected)
		}
	}
}

func TestLongExternalHostLookupAndCleanup(t *testing.T) {
	ctx := context.Background()
	sa := testServiceAccount()
	sa.ExternalAllowlist = []allowlist.Host{{Host: "api.example.com"}, {Host: longTestHost}}
	utsa := uniontypes.TeamServiceAccounts{
		ObjectMeta:      metav1.ObjectMeta{Name: "host-test", Namespace: "default"},
		UnionEnv:        sa.UnionEnv,
		ServiceAccounts: []uniontypes.ServiceAccount{sa},
	}
	c := hostTestClient(t)
	r := Reconciler{Client: c}
	for range 2 {
		if err := r.EnsureExternalHosts(ctx, []uniontypes.ServiceAccount{sa}); err != nil {
			t.Fatal(err)
		}
		if err := r.EnsureAuthorizationPolicies(ctx, []uniontypes.ServiceAccount{sa}); err != nil {
			t.Fatal(err)
		}
	}
	assertHostResourceCount(t, c, longTestHost, 1)
	assertHostResourceCount(t, c, "api.example.com", 1)

	// A second UTSA still using the long host must keep the shared resources alive.
	shared := uniontypes.TeamServiceAccounts{
		UnionEnv: &uniontypes.UnionEnv{
			Project: "other-project", Domain: sa.Domain,
			UTSAOwnerReference: &uniontypes.UTSAOwnerReference{UID: "shared-utsa-uid"},
		},
		ServiceAccounts: []uniontypes.ServiceAccount{{
			ServiceAccount: allowlist.ServiceAccount{Name: sa.Name, ExternalAllowlist: []allowlist.Host{{Host: longTestHost}}},
		}},
	}
	shared.Name = "shared-host-test"
	utsa.ServiceAccounts[0].ExternalAllowlist = []allowlist.Host{{Host: "api.example.com"}}
	if err := r.CleanupUnusedHosts(ctx, []uniontypes.TeamServiceAccounts{utsa, shared}); err != nil {
		t.Fatal(err)
	}
	assertHostResourceCount(t, c, longTestHost, 1)
	for range 2 {
		if err := r.CleanupUnusedHosts(ctx, []uniontypes.TeamServiceAccounts{utsa}); err != nil {
			t.Fatal(err)
		}
	}
	assertHostResourceCount(t, c, longTestHost, 0)
	assertHostResourceCount(t, c, "api.example.com", 1)
	gateway := &istionetworking.Gateway{}
	if err := c.Get(ctx, types.NamespacedName{Name: externalGatewayName, Namespace: EgressNamespace}, gateway); err != nil {
		t.Fatal(err)
	}
	if hosts := gateway.Spec.Servers[0].Hosts; len(hosts) != 1 || hosts[0] != "api.example.com" {
		t.Fatalf("incorrect remaining gateway hosts: %v", hosts)
	}
}

func TestLongInternalParentHostCleanup(t *testing.T) {
	ctx := context.Background()
	sa := testServiceAccount()
	sa.InternalAllowlist = []allowlist.Host{{Host: longTestHost}, {Host: "api.example.com"}}
	account := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{
		Name: sa.Name, Namespace: sa.Namespace(), OwnerReferences: sa.OwnerReferences(),
	}}
	r := Reconciler{Client: hostTestClient(t, account), OnpremHosts: uniontypes.OnpremHostMap{
		longTestHost:      {Protocol: tcpProtocol, VIP: []string{"192.0.2.10"}},
		"api.example.com": {Protocol: httpsProtocol},
	}}
	for range 2 {
		if err := r.EnsureAuthorizationPolicies(ctx, []uniontypes.ServiceAccount{sa}); err != nil {
			t.Fatal(err)
		}
	}
	list := &istiosecurity.AuthorizationPolicyList{}
	if err := r.List(ctx, list, inEgressNamespace()); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 3 {
		t.Fatalf("expected host, VIP and short-host policies; got %d", len(list.Items))
	}
	for _, policy := range list.Items {
		if policy.Labels["parent-host"] == hostLabelValue(longTestHost) && policy.Annotations[parentHostAnnotation] != longTestHost {
			t.Fatal("missing long parent-host annotation")
		}
	}
	utsas := []uniontypes.TeamServiceAccounts{{
		UnionEnv: sa.UnionEnv, ServiceAccounts: []uniontypes.ServiceAccount{sa},
	}}
	if err := r.cleanupInternalHosts(ctx, utsas); err != nil {
		t.Fatal(err)
	}
	for _, policy := range list.Items {
		if err := r.Get(ctx, client.ObjectKeyFromObject(policy), &istiosecurity.AuthorizationPolicy{}); err != nil {
			t.Fatalf("deleted an internal host still in use: %v", err)
		}
	}
	utsas[0].ServiceAccounts[0].InternalAllowlist = []allowlist.Host{{Host: "api.example.com"}}
	for range 2 {
		if err := r.cleanupInternalHosts(ctx, utsas); err != nil {
			t.Fatal(err)
		}
	}
	for _, policy := range list.Items {
		err := r.Get(ctx, client.ObjectKeyFromObject(policy), &istiosecurity.AuthorizationPolicy{})
		if policy.Labels["parent-host"] == hostLabelValue(longTestHost) {
			if !apierrors.IsNotFound(err) {
				t.Fatalf("long-host or VIP policy was not removed: %v", err)
			}
		} else if err != nil {
			t.Fatalf("short-host policy was removed: %v", err)
		}
	}
}

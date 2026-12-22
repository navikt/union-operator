package adapter

import (
	"reflect"
	"strings"
	"testing"
	"time"

	datanavnov1 "github.com/navikt/union-operator/api/v1alpha1"
	datanavnov1alpha2 "github.com/navikt/union-operator/api/v1alpha2"
	"github.com/navikt/union-operator/internal/allowlist"
	uniontypes "github.com/navikt/union-operator/internal/types"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const changedPath = "/changed"

func TestFromV1Alpha1PreservesLegacyConfiguration(t *testing.T) {
	source := &datanavnov1.UnionTeamServiceAccounts{
		ObjectMeta: metav1.ObjectMeta{
			Name: "legacy", Namespace: "default", UID: "legacy-uid",
			Annotations:       map[string]string{"data.nav.no/github.sha": "commit"},
			CreationTimestamp: metav1.NewTime(time.Unix(100, 0)),
		},
		Spec: datanavnov1.UnionTeamServiceAccountsSpec{
			Project: "project", Domain: "dev",
			ServiceAccounts: []datanavnov1.UnionServiceAccount{{
				Name:              "worker",
				InternalAllowlist: []datanavnov1.Host{{Host: "internal.example.com", Paths: []string{"/internal/*"}}},
				ExternalAllowlist: []datanavnov1.Host{{Host: "external.example.com", Paths: []string{"/external/*"}}},
				CloudSQL:          []datanavnov1.CloudSQLInstance{{IP: "192.0.2.10"}},
			}},
		},
	}
	before := source.DeepCopy()
	result := FromV1Alpha1(source, "gcp-project")
	if !reflect.DeepEqual(result.ObjectMeta, source.ObjectMeta) {
		t.Fatal("source metadata was not preserved")
	}
	if result.UnionEnv.Namespace() != "project-dev" || result.GCPProjectName != "gcp-project" {
		t.Fatal("environment was not preserved")
	}
	if len(result.ServiceAccounts) != 1 {
		t.Fatalf("expected one service account, got %d", len(result.ServiceAccounts))
	}
	account := result.ServiceAccounts[0]
	want := allowlist.ServiceAccount{
		Name:              "worker",
		InternalAllowlist: []allowlist.Host{{Host: "internal.example.com", Paths: []string{"/internal/*"}}},
		ExternalAllowlist: []allowlist.Host{{Host: "external.example.com", Paths: []string{"/external/*"}}},
	}
	if !reflect.DeepEqual(account.ServiceAccount, want) || !reflect.DeepEqual(account.CloudSQL, source.Spec.ServiceAccounts[0].CloudSQL) {
		t.Fatalf("legacy configuration changed: %#v", account)
	}
	owner := account.OwnerReferences()[0]
	if owner.APIVersion != "data.nav.no/v1alpha1" || owner.Kind != uniontypes.UTSAKind || owner.Name != source.Name || owner.UID != source.UID {
		t.Fatalf("incorrect owner reference without TypeMeta: %#v", owner)
	}
	result.Annotations["data.nav.no/github.sha"] = "changed"
	account.InternalAllowlist[0].Paths[0] = changedPath
	account.ExternalAllowlist[0].Host = "changed.example.com"
	account.CloudSQL[0].IP = "192.0.2.20"
	if !reflect.DeepEqual(source, before) {
		t.Fatal("modifying the runtime model mutated the API object")
	}
}

func TestFromV1Alpha2ClassifiesFlatAllowlist(t *testing.T) {
	source := flatUTSA(
		datanavnov1alpha2.Host{Host: "internal.example.com", Paths: []string{"/internal/*"}},
		datanavnov1alpha2.Host{Host: "external.example.com", Paths: []string{"/external/*"}},
	)
	before := source.DeepCopy()
	result, err := FromV1Alpha2(source, "gcp-project", uniontypes.OnpremHostMap{
		"internal.example.com": {Protocol: "https", VIP: []string{"192.0.2.10"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.ServiceAccounts) != 1 {
		t.Fatalf("expected one service account, got %d", len(result.ServiceAccounts))
	}
	account := result.ServiceAccounts[0]
	want := allowlist.ServiceAccount{
		Name:              "worker",
		InternalAllowlist: []allowlist.Host{{Host: "internal.example.com", Paths: []string{"/internal/*"}}},
		ExternalAllowlist: []allowlist.Host{{Host: "external.example.com", Paths: []string{"/external/*"}}},
	}
	if !reflect.DeepEqual(account.ServiceAccount, want) {
		t.Fatalf("incorrect classification or lost paths: %#v", account.ServiceAccount)
	}
	if account.CloudSQL != nil {
		t.Fatal("v1alpha2 populated legacy Cloud SQL configuration")
	}
	if account.UTSAOwnerReference.APIVersion != "data.nav.no/v1alpha2" || account.UTSAOwnerReference.UID != source.UID {
		t.Fatal("incorrect source version or UID")
	}
	account.InternalAllowlist[0].Paths[0] = changedPath
	account.ExternalAllowlist[0].Paths[0] = changedPath
	if !reflect.DeepEqual(source, before) {
		t.Fatal("modifying resolved paths mutated the API object")
	}
}

func TestFromV1Alpha2RejectsUnsupportedDestinations(t *testing.T) {
	tests := []struct {
		name string
		host string
		want string
	}{
		{name: "IPv4", host: "192.0.2.10", want: "IP address"},
		{name: "IPv6", host: "2001:db8::1", want: "IP address"},
		{name: "Microsoft login", host: "login.microsoftonline.com", want: "not handled"},
		{name: "Google API", host: "storage.googleapis.com", want: "not handled"},
		{name: "nested Google API", host: "region.storage.googleapis.com", want: "not handled"},
		{name: "scheme", host: "https://example.com", want: "invalid hostname"},
		{name: "port", host: "example.com:3307", want: "invalid hostname"},
		{name: "uppercase", host: "Example.com", want: "invalid hostname"},
		{name: "wildcard", host: "*.example.com", want: "invalid hostname"},
		{name: "empty", host: "", want: "invalid hostname"},
		{name: "long label", host: strings.Repeat("a", 64) + ".example.com", want: "DNS labels"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hostmap := uniontypes.OnpremHostMap{tt.host: {Protocol: "HTTPS"}}
			result, err := FromV1Alpha2(flatUTSA(datanavnov1alpha2.Host{Host: tt.host}), "", hostmap)
			if err == nil || !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), "worker") {
				t.Fatalf("expected contextual %q error, got result=%#v, error=%v", tt.want, result, err)
			}
			if result != nil {
				t.Fatal("returned partial desired state for an unsupported destination")
			}
		})
	}
}

func TestFromV1Alpha2RejectsUnsupportedRoutes(t *testing.T) {
	managed := uniontypes.OnpremHostMap{"internal.example.com": {Protocol: "TCP"}}
	for _, tt := range []struct {
		name string
		host datanavnov1alpha2.Host
		want string
	}{
		{"IP without ports", datanavnov1alpha2.Host{IP: "192.0.2.1", Protocol: "tcp"}, "at least one explicit port"},
		{"duplicate IP ports", datanavnov1alpha2.Host{IP: "192.0.2.1", Protocol: "tcp", Ports: []int32{3307, 3307}}, "unique ports"},
		{"IP and hostname", datanavnov1alpha2.Host{IP: "192.0.2.1", Host: "external.example.com", Protocol: "tcp", Ports: []int32{3307}}, "without a hostname"},
		{"HTTP to IP", datanavnov1alpha2.Host{IP: "192.0.2.1", Protocol: "http"}, "require TCP"},
		{"link-local IP", datanavnov1alpha2.Host{IP: "169.254.1.2", Protocol: "tcp", Ports: []int32{3307}}, "unicast IP"},
		{"TCP with paths", datanavnov1alpha2.Host{Host: "external.example.com", Protocol: "tcp", Ports: []int32{443}, Paths: []string{"/api"}}, "without paths"},
		{"managed host with explicit ports", datanavnov1alpha2.Host{Host: "internal.example.com", Protocol: "tcp", Ports: []int32{443}}, "omit protocol and ports"},
		{"managed host with matching protocol", datanavnov1alpha2.Host{Host: "internal.example.com", Protocol: "tcp"}, "omit protocol and ports"},
		{"unmanaged TCP without ports", datanavnov1alpha2.Host{Host: "external.example.com", Protocol: "tcp"}, "explicit TCP ports"},
		{"HTTP on a TCP route", datanavnov1alpha2.Host{Host: "internal.example.com", Protocol: "http"}, "omit protocol and ports"},
		{"path on a TCP route", datanavnov1alpha2.Host{Host: "internal.example.com", Paths: []string{"/api/*"}}, "do not support paths"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			result, err := FromV1Alpha2(flatUTSA(tt.host), "", managed)
			if result != nil || err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected no desired state and %q error, got result=%#v, error=%v", tt.want, result, err)
			}
		})
	}
}

func TestFromV1Alpha2AcceptsInternalHostmapProtocols(t *testing.T) {
	for _, protocol := range []string{"HTTPS", "https", "HTTP", "TCP", ""} {
		t.Run(protocol, func(t *testing.T) {
			host := datanavnov1alpha2.Host{Host: "internal.example.com"}
			result, err := FromV1Alpha2(flatUTSA(host), "", uniontypes.OnpremHostMap{
				host.Host: {Protocol: protocol},
			})
			if err != nil {
				t.Fatal(err)
			}
			account := result.ServiceAccounts[0]
			want := []allowlist.Host{{Host: host.Host}}
			if !reflect.DeepEqual(account.InternalAllowlist, want) || len(account.ExternalAllowlist) != 0 {
				t.Fatalf("incorrect internal host resolution for protocol %q: %#v", protocol, account)
			}
		})
	}
}

func TestFromV1Alpha2HandlesEmptyAndExternalOnlyAllowlists(t *testing.T) {
	for _, hosts := range [][]datanavnov1alpha2.Host{nil, {{Host: "external.example.com"}}} {
		result, err := FromV1Alpha2(flatUTSA(hosts...), "", nil)
		if err != nil {
			t.Fatal(err)
		}
		account := result.ServiceAccounts[0]
		if len(account.ExternalAllowlist) != len(hosts) || len(account.InternalAllowlist) != 0 {
			t.Fatalf("incorrect empty or external-only resolution: %#v", account)
		}
	}
}

func flatUTSA(hosts ...datanavnov1alpha2.Host) *datanavnov1alpha2.UnionTeamServiceAccounts {
	return &datanavnov1alpha2.UnionTeamServiceAccounts{
		ObjectMeta: metav1.ObjectMeta{Name: "flat", UID: "flat-uid"},
		Spec: datanavnov1alpha2.UnionTeamServiceAccountsSpec{
			Project: "project", Domain: "dev",
			ServiceAccounts: []datanavnov1alpha2.UnionServiceAccount{{Name: "worker", Allowlist: hosts}},
		},
	}
}

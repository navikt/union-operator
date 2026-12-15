package persist

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"cloud.google.com/go/bigquery"
	datanavnov1 "github.com/navikt/union-operator/api/v1alpha1"
	"github.com/navikt/union-operator/internal/adapter"
	uniontypes "github.com/navikt/union-operator/internal/types"
)

func TestExtractAllowlistFromLegacyRuntimeModel(t *testing.T) {
	source := &datanavnov1.UnionTeamServiceAccounts{
		Spec: datanavnov1.UnionTeamServiceAccountsSpec{
			Project: "project", Domain: "dev",
			ServiceAccounts: []datanavnov1.UnionServiceAccount{{
				Name:              "worker",
				InternalAllowlist: []datanavnov1.Host{{Host: "internal.example.com", Paths: []string{"/api/*"}}},
				ExternalAllowlist: []datanavnov1.Host{{Host: "external.example.com"}},
				CloudSQL:          []datanavnov1.CloudSQLInstance{{IP: "192.0.2.10"}},
			}},
		},
	}
	desired := adapter.FromV1Alpha1(source, "")
	base := allowListTableEntry{
		Team: desired.Project, Environment: desired.Domain,
		GithubActor: "actor", GithubRepo: "owner/repo", GithubHash: "commit",
		CreatedTimestamp: bigquery.NullTimestamp{Timestamp: time.Unix(100, 0), Valid: true},
	}
	want := base
	want.ServiceAccount = "worker"
	want.InternalAllowlist = []string{"internal.example.com"}
	want.ExternalAllowlist = []string{"external.example.com"}
	want.CloudSQLAllowlist = []string{"192.0.2.10"}
	p := &Persister{}
	if got := p.extractAllowlistForServiceAccount(base, desired.ServiceAccounts[0]); !reflect.DeepEqual(got, want) {
		t.Fatalf("changed allowlist history entry: got %#v, want %#v", got, want)
	}
}

func TestExtractAllowlistRecordsTLSAndTCPDestinations(t *testing.T) {
	sa := uniontypes.ServiceAccount{
		TLSDestinations: []uniontypes.TLSDestination{{Host: "db.example.com", Ports: []int32{5432, 5433}}},
		TCPDestinations: []uniontypes.TCPDestination{
			{IP: netip.MustParseAddr("10.1.2.3"), Ports: []int32{9000}},
			{IP: netip.MustParseAddr("2001:db8::1"), Ports: []int32{443}},
		},
	}
	got := (&Persister{}).extractAllowlistForServiceAccount(allowListTableEntry{}, sa)

	if want := []string{"db.example.com:5432", "db.example.com:5433", "10.1.2.3:9000", "[2001:db8::1]:443"}; !reflect.DeepEqual(got.ExternalAllowlist, want) {
		t.Errorf("ExternalAllowlist = %v, want %v", got.ExternalAllowlist, want)
	}
}

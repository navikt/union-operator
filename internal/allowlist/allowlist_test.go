package allowlist

import (
	"strings"
	"testing"
)

func TestHostNameIsUnique(t *testing.T) {
	hosts := []string{"my-app.example.com", "my.app-example.com", "my.app.example.com", "my-app-example.com"}
	seen := map[string]string{}
	for _, h := range hosts {
		name := Host{Host: h}.Name()
		if other, ok := seen[name]; ok {
			t.Fatalf("hosts %q and %q share name %q", h, other, name)
		}
		if len(name) > 63 {
			t.Fatalf("name %q for %q exceeds 63 characters", name, h)
		}
		seen[name] = h
	}
}

func TestHostNameKeepsLegacyNameWithoutDashes(t *testing.T) {
	if got := (Host{Host: "api.example.com"}).Name(); got != "api-example-com" {
		t.Fatalf("got %q", got)
	}
}

func TestHostNameFallsBackToHashWhenSuffixTooLong(t *testing.T) {
	h := strings.Repeat("a", 30) + "-" + strings.Repeat("b", 30) + ".no"
	if got := (Host{Host: h}).Name(); !strings.HasPrefix(got, "host-") || len(got) > 63 {
		t.Fatalf("got %q", got)
	}
}

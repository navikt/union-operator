package istio

import (
	"testing"

	"github.com/navikt/union-operator/internal/allowlist"
	istionetworkingmodels "istio.io/api/networking/v1beta1"
)

func TestNewServiceEntryForExternalHost(t *testing.T) {
	host := allowlist.Host{Host: "data.nav.no"}

	se := newHTTPSServiceEntry(host)

	if se.Name != host.Name() {
		t.Errorf("expected name %q, got %q", host.Name(), se.Name)
	}
	if se.Namespace != EgressNamespace {
		t.Errorf("expected namespace %q, got %q", EgressNamespace, se.Namespace)
	}
	if se.Labels["host"] != host.Host {
		t.Errorf("expected label host=%q, got %q", host.Host, se.Labels["host"])
	}
	if se.Labels[managedByLabel] != managedByValue {
		t.Errorf("expected label %q=%q, got %q", managedByLabel, managedByValue, se.Labels[managedByLabel])
	}

	if len(se.Spec.Hosts) != 1 || se.Spec.Hosts[0] != host.Host {
		t.Errorf("expected Hosts=[%q], got %v", host.Host, se.Spec.Hosts)
	}
	if len(se.Spec.Ports) != 2 || se.Spec.Ports[0].Number != httpPort || se.Spec.Ports[1].Number != httpsPort {
		t.Errorf("expected Ports=[%d, %d], got %v", httpPort, httpsPort, se.Spec.Ports)
	}
	if len(se.Spec.ExportTo) != 1 || se.Spec.ExportTo[0] != "*" {
		t.Errorf("expected ExportTo=[*], got %v", se.Spec.ExportTo)
	}
	if se.Spec.Resolution != istionetworkingmodels.ServiceEntry_DNS {
		t.Errorf("expected Resolution=DNS, got %v", se.Spec.Resolution)
	}
}

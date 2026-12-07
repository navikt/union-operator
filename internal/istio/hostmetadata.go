package istio

import "github.com/navikt/union-operator/internal/allowlist"

const (
	hostAnnotation       = "union.nav.no/host"
	parentHostAnnotation = "union.nav.no/parent-host"
)

func hostLabelValue(host string) string {
	return (allowlist.Host{Host: host}).LabelValue()
}

// Only new long-host resources need annotations; preserve short-host metadata.
func hostAnnotations(host, parent string) map[string]string {
	var annotations map[string]string
	if len(host) > 63 {
		annotations = map[string]string{hostAnnotation: host}
	}
	if len(parent) > 63 {
		if annotations == nil {
			annotations = make(map[string]string)
		}
		annotations[parentHostAnnotation] = parent
	}
	return annotations
}

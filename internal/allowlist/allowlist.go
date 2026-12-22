package allowlist

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

type ServiceAccount struct {
	Name              string
	ExternalAllowlist []Host
	InternalAllowlist []Host
}

type Host struct {
	Host  string
	Paths []string
}

// Name keeps the legacy dotted-to-dashed name for hosts without dashes, which
// cannot collide with each other. Hosts with dashes get a hash suffix after a
// double dash, which never appears in the legacy form.
func (h Host) Name() string {
	if len(h.Host) > 63 {
		return "host-" + h.identifier()
	}
	name := strings.ReplaceAll(h.Host, ".", "-")
	if !strings.Contains(h.Host, "-") {
		return name
	}
	suffix := "--" + h.identifier()[:8]
	if len(name)+len(suffix) > 63 {
		return "host-" + h.identifier()
	}
	return name + suffix
}

// LabelValue preserves existing labels and uses a separate namespace for long hosts.
func (h Host) LabelValue() string {
	if len(h.Host) > 63 {
		return "host_" + h.identifier()
	}
	return h.Host
}

func (h Host) identifier() string {
	hash := sha256.Sum256([]byte(h.Host))
	return hex.EncodeToString(hash[:16])
}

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

func (h Host) Name() string {
	if len(h.Host) > 63 {
		return "host-" + h.identifier()
	}
	return strings.ReplaceAll(h.Host, ".", "-")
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

package eventanalysis

import "github.com/endorses/lippycat/internal/pkg/dns"

// validateDNSWire shares the canonical structural validation used by DNS
// question correlation. Unknown RR types retain their opaque representation.
func validateDNSWire(payload []byte) bool { return dns.ValidateWire(payload) }

// Keep the bounded name helper available to the existing decoder-depth tests.
func dnsWireName(payload []byte, start, limit int) (int, bool) {
	return dns.WireNameEnd(payload, start, limit)
}

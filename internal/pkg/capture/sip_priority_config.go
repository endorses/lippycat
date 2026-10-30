package capture

import (
	"fmt"
	"slices"
	"time"
)

// SIPPriorityConfig controls bounded scheduling hints. Hints neither authorize
// packet output nor replace SIP parsing or TCP application reassembly.
type SIPPriorityConfig struct {
	PromotionMaxFlows    int
	PromotionIdleTimeout time.Duration
	PortHints            bool
	PartialPrefixHints   bool
	// CleartextPorts defaults to 5060 when nil. An explicitly empty list disables
	// port matches. TLS port 5061 is not a default cleartext hint.
	CleartextPorts []uint16
}

// Clone detaches the configured port list while preserving nil versus empty.
func (c SIPPriorityConfig) Clone() SIPPriorityConfig {
	c.CleartextPorts = slices.Clone(c.CleartextPorts)
	return c
}

// Resolve validates operational limits and returns an owned effective config.
func (c SIPPriorityConfig) Resolve() (SIPPriorityConfig, error) {
	if c.PromotionMaxFlows < 0 {
		return SIPPriorityConfig{}, fmt.Errorf("SIP promotion maximum flows must be positive")
	}
	if c.PromotionIdleTimeout < 0 {
		return SIPPriorityConfig{}, fmt.Errorf("SIP promotion idle timeout must be positive")
	}
	if c.PromotionMaxFlows == 0 {
		c.PromotionMaxFlows = tcpSIPFlowMaxEntries
	}
	if c.PromotionIdleTimeout == 0 {
		c.PromotionIdleTimeout = tcpSIPFlowIdleTimeout
	}
	if c.CleartextPorts == nil {
		c.CleartextPorts = []uint16{5060}
	} else {
		ports := make([]uint16, 0, len(c.CleartextPorts))
		for _, port := range c.CleartextPorts {
			if port == 0 {
				return SIPPriorityConfig{}, fmt.Errorf("SIP cleartext hint ports must be between 1 and 65535")
			}
			if !slices.Contains(ports, port) {
				ports = append(ports, port)
			}
		}
		c.CleartextPorts = ports
	}
	return c, nil
}

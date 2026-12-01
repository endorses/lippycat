//go:build hunter || all

package hunter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
)

// TLSEventConfig installs completed-hello selection using the existing shared
// analysis retention, connection admission and expiry limits.
type TLSEventConfig struct {
	Ports []uint16
}

func (c *TLSEventConfig) Validate() error {
	if c == nil {
		return nil
	}
	if len(c.Ports) == 0 {
		return fmt.Errorf("TLS event ports must not be empty")
	}
	for _, port := range c.Ports {
		if port == 0 {
			return fmt.Errorf("TLS event ports must be nonzero")
		}
	}
	return nil
}

func normalizeTLSEventConfig(config Config) (Config, error) {
	if config.TLSEvents == nil {
		return config, nil
	}
	if config.ForwardMode != "events" || config.HTTPEvents != nil || config.DNSEvents != nil || config.HTTPPacketProcessorFactory != nil || config.VoIPMode || config.EventFallbackToPackets {
		return config, fmt.Errorf("TLS event selection requires exclusive event forwarding mode")
	}
	owned := *config.TLSEvents
	if err := owned.Validate(); err != nil {
		return config, err
	}
	owned.Ports = slices.Clone(owned.Ports)
	slices.Sort(owned.Ports)
	owned.Ports = slices.Compact(owned.Ports)
	config.TLSEvents = &owned
	return config, nil
}

func (c *TLSEventConfig) parserConfig(selector eventanalysis.TLSMessageSelector) *eventanalysis.TLSConfig {
	return &eventanalysis.TLSConfig{Ports: slices.Clone(c.Ports), Selector: selector}
}

func (h *Hunter) tlsEventAnalysisFingerprint(base string) string {
	if h.config.TLSEvents == nil {
		return base
	}
	encoded, err := json.Marshal(struct {
		TLS                        *TLSEventConfig
		NoFilterPolicy, CaptureBPF string
	}{h.config.TLSEvents, h.config.NoFilterPolicy, h.config.BPFFilter})
	if err != nil {
		panic(fmt.Sprintf("encode TLS event selection configuration: %v", err))
	}
	const revision = "tls-completed-selection-v2"
	digest := sha256.Sum256(append([]byte(base+"\x00"+revision+"\x00"), encoded...))
	return revision + ":" + hex.EncodeToString(digest[:])
}

func tlsEventFilterCatalog(requested []string) []string {
	catalog := concreteCaptureFilterCatalog(requested, false, false, true, false)
	result := catalog[:0]
	for _, kind := range catalog {
		switch kind {
		case "bpf", "ip_address", "tls_sni", "tls_ja3", "tls_ja3s", "tls_ja4":
			result = append(result, kind)
		}
	}
	return result
}

//go:build hunter || all

package hunter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
)

// HTTPEventConfig selects completed HTTP messages in the event runtime. It uses
// the runtime's existing finite per-connection framing envelope and connection
// limit; it does not implement the raw HTTP aggregate retention settings. The
// command keeps event mode unavailable until those settings have event parity.
type HTTPEventConfig struct {
	Ports                                    []uint16
	MaxHeaderBytes, MaxBodySize, MaxSessions int
	Content                                  httpcapture.ContentFilterConfig
}

func normalizeHTTPEventConfig(config Config) (Config, error) {
	if config.HTTPEvents == nil {
		return config, nil
	}
	if config.ForwardMode != "events" || config.HTTPPacketProcessorFactory != nil || config.VoIPMode || config.EventFallbackToPackets {
		return config, fmt.Errorf("HTTP event selection requires exclusive event forwarding mode")
	}
	owned := *config.HTTPEvents
	owned.Ports = slices.Clone(owned.Ports)
	slices.Sort(owned.Ports)
	owned.Ports = slices.Compact(owned.Ports)
	owned.Content.HostPatterns = slices.Clone(owned.Content.HostPatterns)
	owned.Content.URLPatterns = slices.Clone(owned.Content.URLPatterns)
	owned.Content.Methods = slices.Clone(owned.Content.Methods)
	owned.Content.StatusCodes = slices.Clone(owned.Content.StatusCodes)
	owned.Content.UserAgentPatterns = slices.Clone(owned.Content.UserAgentPatterns)
	owned.Content.ContentTypePatterns = slices.Clone(owned.Content.ContentTypePatterns)
	owned.Content.Keywords = slices.Clone(owned.Content.Keywords)
	if owned.MaxSessions <= 0 {
		return config, fmt.Errorf("HTTP event maximum sessions must be positive")
	}
	for _, status := range owned.Content.StatusCodes {
		if !validHTTPEventStatus(status) {
			return config, fmt.Errorf("invalid HTTP event status selector %q", status)
		}
	}
	parser := owned.parserConfig(nil)
	if err := parser.Validate(); err != nil {
		return config, err
	}
	config.HTTPEvents = &owned
	return config, nil
}

func (c *HTTPEventConfig) parserConfig(selector eventanalysis.HTTPMessageSelector) *eventanalysis.HTTPConfig {
	return &eventanalysis.HTTPConfig{Ports: c.Ports, MaxHeaderBytes: c.MaxHeaderBytes, CaptureBody: c.Content.CaptureBody, MaxBodySize: c.MaxBodySize, Selector: selector}
}

func (h *Hunter) eventAnalysisFingerprint(base string) string {
	if h.config.HTTPEvents == nil {
		return base
	}
	// This concrete struct contains no interfaces or functions. A failed encoding
	// is a programming error, not a reason to reuse an unrelated session identity.
	encoded, err := json.Marshal(struct {
		HTTP                       *HTTPEventConfig
		NoFilterPolicy, CaptureBPF string
	}{h.config.HTTPEvents, h.config.NoFilterPolicy, h.config.BPFFilter})
	if err != nil {
		panic(fmt.Sprintf("encode HTTP event selection configuration: %v", err))
	}
	digest := sha256.Sum256(append([]byte(base+"\x00http-completed-selection-v1\x00"), encoded...))
	return "http-completed-selection-v1:" + hex.EncodeToString(digest[:])
}

func validHTTPEventStatus(text string) bool {
	text = strings.TrimSpace(text)
	code := func(value string) (int, bool) {
		if len(value) != 3 || strings.ContainsFunc(value, func(r rune) bool { return r < '0' || r > '9' }) {
			return 0, false
		}
		n, err := strconv.Atoi(value)
		return n, err == nil && n >= 100 && n <= 599
	}
	if _, ok := code(text); ok {
		return true
	}
	if len(text) == 3 && text[0] >= '1' && text[0] <= '5' && strings.EqualFold(text[1:], "xx") {
		return true
	}
	if len(text) == 7 && text[3] == '-' {
		a, okA := code(text[:3])
		b, okB := code(text[4:])
		return okA && okB && a <= b
	}
	return false
}

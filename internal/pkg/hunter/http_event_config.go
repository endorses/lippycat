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

// HTTPEventConfig selects completed HTTP messages with configured framing,
// preview, session and aggregate analysis-retention bounds. Zero aggregate bytes
// preserves the legacy internal profile; commands supply an explicit bound.
type HTTPEventConfig struct {
	Ports                                    []uint16
	MaxHeaderBytes, MaxBodySize, MaxSessions int
	MaxRetainedBytes                         uint64 `json:",omitempty"`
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
	if err := owned.Validate(); err != nil {
		return config, err
	}
	config.HTTPEvents = &owned
	return config, nil
}

// Validate checks the typed selection profile before any capture or store opens.
func (c *HTTPEventConfig) Validate() error {
	if c == nil {
		return nil
	}
	if err := c.Content.Validate(); err != nil {
		return err
	}
	if c.MaxSessions <= 0 {
		return fmt.Errorf("HTTP event maximum sessions must be positive")
	}
	for _, status := range c.Content.StatusCodes {
		if !validHTTPEventStatus(status) {
			return fmt.Errorf("invalid HTTP event status selector %q", status)
		}
	}
	return c.parserConfig(nil).Validate()
}

func (c *HTTPEventConfig) parserConfig(selector eventanalysis.HTTPMessageSelector) *eventanalysis.HTTPConfig {
	return &eventanalysis.HTTPConfig{Ports: c.Ports, MaxHeaderBytes: c.MaxHeaderBytes, CaptureBody: c.Content.CaptureBody, MaxBodySize: c.MaxBodySize, MaxRetainedBytes: c.MaxRetainedBytes, Selector: selector}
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
	const revision = "http-completed-selection-v2"
	digest := sha256.Sum256(append([]byte(base+"\x00"+revision+"\x00"), encoded...))
	return revision + ":" + hex.EncodeToString(digest[:])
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

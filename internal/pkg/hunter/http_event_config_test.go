//go:build hunter || all

package hunter

import (
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/stretchr/testify/require"
)

func httpEventConfigFixture() *HTTPEventConfig {
	return &HTTPEventConfig{Ports: []uint16{18080}, MaxHeaderBytes: 4096, MaxBodySize: 64, MaxSessions: 4, MaxRetainedBytes: 64 << 20, Content: httpcapture.ContentFilterConfig{Methods: []string{"GET"}}}
}

func TestHTTPEventConfigOwnsLocalPolicyAndBindsSession(t *testing.T) {
	original := Config{HunterID: "http-edge", ProcessorAddr: "processor:55555", ForwardMode: "events", HTTPEvents: httpEventConfigFixture()}
	h, err := New(eventFixtureConfig(t, original))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	require.NotNil(t, h.httpEventSelector)
	require.True(t, h.hasConcreteHTTPSelection())
	before := h.eventSessionPolicy("session").AnalysisFingerprint
	require.NotEqual(t, eventconfig.Default().Fingerprint(), before)
	original.HTTPEvents.Ports[0] = 28080
	original.HTTPEvents.Content.Methods[0] = "POST"
	original.HTTPEvents.MaxSessions++
	require.Equal(t, before, h.eventSessionPolicy("session").AnalysisFingerprint, "caller mutations cannot rewrite current or retained policy")
	changed, err := New(eventFixtureConfig(t, original))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, changed.Close()) })
	require.NotEqual(t, before, changed.eventSessionPolicy("session").AnalysisFingerprint)
	generic := &Hunter{config: Config{}}
	require.Equal(t, eventconfig.Default().Fingerprint(), generic.eventSessionPolicy("session").AnalysisFingerprint, "generic spool identity stays compatible")
}

func TestHTTPEventConfigRejectsUnsupportedCombinationsBeforeCapture(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"packet mode", func(c *Config) { c.ForwardMode = "packets" }},
		{"fallback", func(c *Config) { c.EventFallbackToPackets = true }},
		{"voip", func(c *Config) { c.VoIPMode = true }},
		{"zero sessions", func(c *Config) { c.HTTPEvents.MaxSessions = 0 }},
		{"zero port", func(c *Config) { c.HTTPEvents.Ports = []uint16{0} }},
		{"header over envelope", func(c *Config) { c.HTTPEvents.MaxHeaderBytes = 2 << 20 }},
		{"invalid host selector", func(c *Config) { c.HTTPEvents.Content.HostPatterns = []string{"https://private.test"} }},
		{"invalid URL selector", func(c *Config) { c.HTTPEvents.Content.URLPatterns = []string{"/private%zz"} }},
		{"invalid keyword selector", func(c *Config) { c.HTTPEvents.Content.Keywords = []string{"private\x00value"} }},
		{"invalid status", func(c *Config) { c.HTTPEvents.Content.StatusCodes = []string{"oops"} }},
		{"mixed invalid status", func(c *Config) { c.HTTPEvents.Content.StatusCodes = []string{"2xx", "700"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Config{HunterID: "http-edge", ProcessorAddr: "processor:55555", ForwardMode: "events", HTTPEvents: httpEventConfigFixture()}
			tc.change(&c)
			h, err := New(eventFixtureConfig(t, c))
			require.Error(t, err)
			require.Nil(t, h)
		})
	}
	for _, status := range []string{"100", "599", "2xx", "4XX", "200-299", " 404 "} {
		require.True(t, validHTTPEventStatus(status), status)
	}
	for _, status := range []string{"", "99", "600", "200-199", "2x", "2xy", "20a"} {
		require.False(t, validHTTPEventStatus(status), status)
	}
}

func TestHTTPEventLegacyUnboundedFingerprintCompatibility(t *testing.T) {
	profile := httpEventConfigFixture()
	profile.MaxRetainedBytes = 0
	h, err := New(eventFixtureConfig(t, Config{HunterID: "http-edge", ProcessorAddr: "processor:55555", ForwardMode: "events", HTTPEvents: profile}))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	// The committed pre-ledger profile shape had no aggregate-byte field. Its
	// pending internal-profile records keep their binding when the bound is absent.
	legacy := `{"HTTP":{"Ports":[18080],"MaxHeaderBytes":4096,"MaxBodySize":64,"MaxSessions":4,"Content":{"HostPatterns":null,"URLPatterns":null,"Methods":["GET"],"StatusCodes":null,"UserAgentPatterns":null,"ContentTypePatterns":null,"CaptureBody":false,"Keywords":null}},"NoFilterPolicy":"deny","CaptureBPF":""}`
	sum := sha256.Sum256(append([]byte(eventconfig.Default().Fingerprint()+"\x00http-completed-selection-v1\x00"), []byte(legacy)...))
	require.Equal(t, fmt.Sprintf("http-completed-selection-v1:%x", sum), h.eventSessionPolicy("session").AnalysisFingerprint)
}

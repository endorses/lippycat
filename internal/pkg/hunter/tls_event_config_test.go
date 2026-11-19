//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/stretchr/testify/require"
)

func tlsEventHunterConfig() Config {
	return Config{HunterID: "tls-edge", ProcessorAddr: "processor:55555", ForwardMode: "events", TLSEvents: &TLSEventConfig{Ports: []uint16{18443}}}
}
func TestTLSEventConfigOwnsProfileAndFingerprint(t *testing.T) {
	original := tlsEventHunterConfig()
	original.TLSEvents.Ports = []uint16{18444, 18443, 18443}
	h, err := New(eventFixtureConfig(t, original))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	require.NotNil(t, h.tlsEventSelector)
	require.Equal(t, []uint16{18443, 18444}, h.config.TLSEvents.Ports)
	before := h.eventSessionPolicy("session").AnalysisFingerprint
	original.TLSEvents.Ports[0] = 443
	require.Equal(t, before, h.eventSessionPolicy("session").AnalysisFingerprint)
	require.NotEqual(t, eventconfig.Default().Fingerprint(), before, "legacy generic custody cannot be relabeled as completed TLS selection")
	for _, change := range []func(*Config){
		func(c *Config) { c.TLSEvents.Ports = []uint16{28443} },
		func(c *Config) { c.NoFilterPolicy = "allow" },
		func(c *Config) { c.BPFFilter = "tcp port 18443" },
	} {
		cfg := tlsEventHunterConfig()
		change(&cfg)
		require.NotEqual(t, (&Hunter{config: tlsEventHunterConfig()}).tlsEventAnalysisFingerprint("base"), (&Hunter{config: cfg}).tlsEventAnalysisFingerprint("base"))
	}
	require.Equal(t, "base", (&Hunter{}).tlsEventAnalysisFingerprint("base"))
}
func TestTLSEventConfigRejectsIncompatibleProfilesAndProcessors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"packets", func(c *Config) { c.ForwardMode = "packets" }},
		{"fallback", func(c *Config) { c.EventFallbackToPackets = true }},
		{"voip", func(c *Config) { c.VoIPMode = true }},
		{"HTTP", func(c *Config) { c.HTTPEvents = httpEventConfigFixture() }},
		{"DNS", func(c *Config) { c.DNSEvents = dnsEventConfigFixture() }},
		{"native", func(c *Config) { c.HTTPPacketProcessorFactory = concreteHTTPFactory }},
		{"emptyports", func(c *Config) { c.TLSEvents.Ports = nil }},
		{"zeroport", func(c *Config) { c.TLSEvents.Ports = []uint16{0} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tlsEventHunterConfig()
			tc.change(&cfg)
			h, err := New(eventFixtureConfig(t, cfg))
			require.Error(t, err)
			require.Nil(t, h)
		})
	}
	cfg := tlsEventHunterConfig()
	cfg.SupportedFilterTypes = []string{"bpf", "ip_address", "tls_sni", "tls_ja3", "tls_ja3s", "tls_ja4", "radius_username", "dns_domain", "email_subject"}
	h, err := New(eventFixtureConfig(t, cfg))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	h.applicationFilter = af
	radius, err := h.finalizeFilterCapabilities()
	require.NoError(t, err)
	require.False(t, radius)
	require.Equal(t, []string{"bpf", "ip_address", "tls_sni", "tls_ja3", "tls_ja3s", "tls_ja4"}, h.config.SupportedFilterTypes)
	h.SetPacketProcessor(catalogPacketProcessor{})
	_, err = h.finalizeFilterCapabilities()
	require.ErrorContains(t, err, "completed-message analysis path")
}

//go:build hunter || all

package hunter

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/stretchr/testify/require"
)

func dnsEventConfigFixture() *DNSEventConfig { return &DNSEventConfig{Ports: []uint16{18053}} }
func dnsEventHunterConfig() Config {
	return Config{HunterID: "dns-edge", ProcessorAddr: "processor:55555", ForwardMode: "events", DNSEvents: dnsEventConfigFixture(), SupportedFilterTypes: []string{"bpf", "ip_address", "dns_domain"}}
}
func TestDNSEventConfigOwnsPortsAndBindsPolicyFingerprint(t *testing.T) {
	original := dnsEventHunterConfig()
	original.DNSEvents.Ports = []uint16{18054, 18053, 18053}
	h, err := New(eventFixtureConfig(t, original))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	require.NotNil(t, h.dnsEventSelector)
	require.Equal(t, []uint16{18053, 18054}, h.config.DNSEvents.Ports)
	require.Equal(t, h.config.DNSEvents.Ports, h.config.EventAnalysis.EffectiveDNS().Ports)
	before := h.eventSessionPolicy("session").AnalysisFingerprint
	original.DNSEvents.Ports[0] = 53
	original.DNSEvents.UDPOnly = true
	require.Equal(t, before, h.eventSessionPolicy("session").AnalysisFingerprint)
	for _, change := range []func(*Config){func(c *Config) { c.DNSEvents.Ports = []uint16{28053} }, func(c *Config) { c.DNSEvents.UDPOnly = true }, func(c *Config) { c.DNSEvents.MaxSessions = 1 }, func(c *Config) { c.NoFilterPolicy = "allow" }, func(c *Config) { c.BPFFilter = "udp port 18053" }} {
		cfg := dnsEventHunterConfig()
		change(&cfg)
		other, err := New(eventFixtureConfig(t, cfg))
		require.NoError(t, err)
		require.NotEqual(t, (&Hunter{config: Config{DNSEvents: dnsEventConfigFixture(), NoFilterPolicy: "deny"}}).dnsEventAnalysisFingerprint("base"), other.dnsEventAnalysisFingerprint("base"))
		require.NoError(t, other.Close())
	}
}
func TestDNSEventConfigRejectsIncompatibleModesAndPolicyPorts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"packets", func(c *Config) { c.ForwardMode = "packets" }}, {"fallback", func(c *Config) { c.EventFallbackToPackets = true }}, {"voip", func(c *Config) { c.VoIPMode = true }}, {"HTTP events", func(c *Config) { c.HTTPEvents = httpEventConfigFixture() }}, {"HTTP raw", func(c *Config) { c.HTTPPacketProcessorFactory = concreteHTTPFactory }}, {"emptyports", func(c *Config) { c.DNSEvents.Ports = nil }}, {"zeroport", func(c *Config) { c.DNSEvents.Ports = []uint16{0} }}, {"negative sessions", func(c *Config) { c.DNSEvents.MaxSessions = -1 }}, {"policy mismatch", func(c *Config) { policy := eventconfig.Default(); c.EventAnalysis = &policy }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := dnsEventHunterConfig()
			tc.change(&c)
			h, err := New(eventFixtureConfig(t, c))
			require.Error(t, err)
			require.Nil(t, h)
		})
	}
	c := dnsEventHunterConfig()
	policy := eventconfig.Default()
	dns := policy.EffectiveDNS()
	dns.Ports = []uint16{18053, 18053}
	policy.DNS = &dns
	c.EventAnalysis = &policy
	h, err := New(eventFixtureConfig(t, c))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	require.Equal(t, []uint16{18053}, h.config.EventAnalysis.EffectiveDNS().Ports)
	require.Equal(t, 0, h.config.DNSEvents.MaxSessions, "zero inherits the existing runtime connection bound")
	policy.DNS.Ports[0] = 53
	require.Equal(t, []uint16{18053}, h.config.EventAnalysis.EffectiveDNS().Ports)
}
func TestDNSEventConcreteCatalogAndCustomProcessorFence(t *testing.T) {
	cfg := dnsEventHunterConfig()
	cfg.SupportedFilterTypes = append(cfg.SupportedFilterTypes, "http_host", "tls_sni", "radius_username", "email_subject")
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
	require.Equal(t, []string{"bpf", "ip_address", "dns_domain"}, h.config.SupportedFilterTypes)
	h.SetPacketProcessor(catalogPacketProcessor{})
	_, err = h.finalizeFilterCapabilities()
	require.ErrorContains(t, err, "completed-message analysis path")
}

func TestDNSEventRetentionValidationProjectionAndLegacyFingerprint(t *testing.T) {
	legacy := &Hunter{config: Config{DNSEvents: dnsEventConfigFixture(), NoFilterPolicy: "deny"}}
	// UDP-only custody retains the exact pre-budget encoding and semantics.
	legacy.config.DNSEvents.UDPOnly = true
	encoded := `{"DNS":{"Ports":[18053],"UDPOnly":true,"MaxSessions":0},"NoFilterPolicy":"deny","CaptureBPF":""}`
	sum := sha256.Sum256([]byte("base\x00dns-completed-selection-v1\x00" + encoded))
	require.Equal(t, "dns-completed-selection-v1:"+hex.EncodeToString(sum[:]), legacy.dnsEventAnalysisFingerprint("base"))
	cfg := dnsEventHunterConfig()
	cfg.DNSEvents.UDPOnly = true
	cfg.DNSEvents.MaxRetainedBytes = 1
	_, err := New(eventFixtureConfig(t, cfg))
	require.ErrorContains(t, err, "below minimum")
	cfg.DNSEvents.MaxRetainedBytes = 64 << 20
	h, err := New(eventFixtureConfig(t, cfg))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	require.Equal(t, uint64(64<<20), h.config.DNSEvents.parserConfig(nil).MaxRetainedBytes)
	require.NotEqual(t, legacy.dnsEventAnalysisFingerprint("base"), h.dnsEventAnalysisFingerprint("base"))
	cfg.DNSEvents.MaxRetainedBytes = 1
	require.Equal(t, uint64(64<<20), h.config.DNSEvents.MaxRetainedBytes)
}

func TestEventDNSFingerprintSeparatesOnlyLiveRetention(t *testing.T) {
	for _, notices := range []bool{false, true} {
		policy := eventconfig.Default()
		cfg := policy.EffectiveDNS()
		if notices {
			cfg.DetectTunneling = true
		} else {
			limits := dns.DefaultCorrelationConfig()
			cfg.QueryCorrelation = &limits
		}
		policy.DNS = &cfg
		h := &Hunter{config: Config{EventAnalysis: &policy}}
		require.Equal(t, "native-live-network-expiry-v1:native-live-dns-expiry-v1:"+policy.Fingerprint(), h.eventSessionPolicy("session").AnalysisFingerprint)
		h.config.OfflineFiles = []string{"recording.pcap"}
		require.Equal(t, eventconfig.ReplayActivityRevision+":"+policy.Fingerprint(), h.eventSessionPolicy("session").AnalysisFingerprint)
		h.config.DNSEvents = dnsEventConfigFixture()
		require.Equal(t, h.dnsEventAnalysisFingerprint(eventconfig.ReplayActivityRevision+":"+policy.Fingerprint()), h.eventSessionPolicy("session").AnalysisFingerprint)
	}
}

package protocolcatalog

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCatalog(t *testing.T) {
	t.Parallel()

	want := map[string][]string{
		"generic": nil,
		"radius":  {"bpf", "ip_address", "radius_username", "radius_mac", "radius_attribute", "radius_compound"},
		"dns":     {"bpf", "ip_address", "dns_domain"},
		"email":   {"bpf", "ip_address", "email_address", "email_subject"},
		"http":    {"bpf", "ip_address", "http_host", "http_path"},
		"tls":     {"bpf", "ip_address", "tls_sni", "tls_ja3", "tls_ja3s", "tls_ja4"},
		"voip":    nil,
	}
	for name, filterTypes := range want {
		spec, ok := Lookup(name)
		require.True(t, ok, name)
		assert.Equal(t, name, spec.Name)
		assert.Equal(t, AnalyzerKind(name), spec.Analyzer)
		assert.Equal(t, filterTypes, spec.SupportedFilterTypes)
		assert.True(t, spec.Hunter.IncludeDiskBuffer, name)
	}
}

func TestLookupReturnsIndependentFilterTypes(t *testing.T) {
	t.Parallel()

	first := MustLookup("dns")
	first.SupportedFilterTypes[0] = "changed"
	second := MustLookup("dns")
	assert.Equal(t, "bpf", second.SupportedFilterTypes[0])
}

func TestVoIPHunterPolicyIsPartOfRegistration(t *testing.T) {
	t.Parallel()

	voip := MustLookup("voip")
	assert.Equal(t, HunterSpec{
		VoIPMode:            true,
		EnableVoIPFilter:    true,
		UseGPUConfig:        true,
		IncludeFilterPolicy: true,
		IncludeDiskBuffer:   true,
	}, voip.Hunter)

	for _, name := range []string{"dns", "email", "http", "tls"} {
		assert.Equal(t, HunterSpec{IncludeDiskBuffer: true}, MustLookup(name).Hunter, name)
	}

	assert.Equal(t, HunterSpec{
		UseGPUConfig:        true,
		IncludeDiskBuffer:   true,
		IncludeFilterPolicy: true,
	}, MustLookup("generic").Hunter)
}

func TestRADIUSHunterPolicy(t *testing.T) {
	spec := MustLookup("radius")
	assert.False(t, spec.Hunter.VoIPMode)
	assert.False(t, spec.Hunter.EnableVoIPFilter)
	assert.False(t, spec.Hunter.UseGPUConfig)
	assert.True(t, spec.Hunter.IncludeDiskBuffer)
	assert.True(t, spec.Hunter.IncludeFilterPolicy)
}

//go:build cli || hunter || tap || tui || all

package tls

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseClientHelloPopulatesJA3AndJA4(t *testing.T) {
	payload := clientHelloFixture(t)

	metadata := NewParser().ParsePayload(payload)

	require.NotNil(t, metadata)
	assert.Equal(t, VersionTLS12, int(metadata.VersionRaw), "JA3 must use ClientHello legacy_version")
	assert.Equal(t, []uint16{0x0a0a, VersionTLS13, VersionTLS12}, metadata.SupportedVersions)
	assert.Equal(t, "771,4865-4866,0-10-11-13-16-43,29-23,0", metadata.JA3String)
	assert.Equal(t, "8b85ec5fe3da506907f3cac65cd06803", metadata.JA3Fingerprint)
	assert.Equal(t, "t13d0206h1_62ed6f6ca7ad_fb71836bce29", metadata.JA4Fingerprint)
	assert.Equal(t, metadata.JA4Fingerprint, metadata.JA4String)

	filter := NewContentFilter(ContentFilterConfig{JA4Fingerprints: []string{metadata.JA4Fingerprint}})
	assert.True(t, filter.Match(metadata), "the sniff TLS filter must match a parser-produced JA4")
}

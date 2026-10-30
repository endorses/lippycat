//go:build processor || tap || all

package processor

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/auth"
	"github.com/stretchr/testify/require"
)

func TestProcessorSecurityRejectsBeforePersistentStateAndOutputs(t *testing.T) {
	for _, tc := range []struct {
		name, production string
		config           Config
		want             string
	}{
		{"mixed-case plaintext", " TrUe ", Config{}, "requires TLS to be enabled"},
		{"invalid production", "sensitive-invalid", Config{}, "PRODUCTION must be true or false"},
		{"production TLS without mTLS", "TRUE", Config{TLSEnabled: true}, "requires TLSClientAuth=true"},
		{"API key preserves existing production mTLS rule", "true", Config{TLSEnabled: true, AuthConfig: &auth.Config{Enabled: true}}, "requires TLSClientAuth=true"},
		{"TLS missing pair", "", Config{TLSEnabled: true}, "certificate or key file not specified"},
		{"TLS invalid certificate", "", Config{TLSEnabled: true, TLSCertFile: "/missing/cert", TLSKeyFile: "/missing/key"}, "load server certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LIPPYCAT_PRODUCTION", tc.production)
			root := filepath.Join(t.TempDir(), "must-not-exist")
			config := tc.config
			config.ProcessorID = "security-test"
			config.ListenAddr = "127.0.0.1:0"
			config.FilterFile = filepath.Join(root, "filters", "policy.yaml")
			config.WriteFile = filepath.Join(root, "unified.pcap")
			config.PcapWriterConfig = &PcapWriterConfig{Enabled: true, OutputDir: filepath.Join(root, "calls")}
			config.TLSKeylogConfig = &TLSKeylogWriterConfig{OutputDir: filepath.Join(root, "keys")}
			p, err := New(config)
			require.Nil(t, p)
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), "sensitive-invalid")
			_, statErr := os.Stat(root)
			require.ErrorIs(t, statErr, os.ErrNotExist)
		})
	}
}

func TestProcessorSecurityValidatesMutualTLSCredentialsEarly(t *testing.T) {
	cert, key, ca, cleanup := createTestCerts(t)
	defer cleanup()
	config := Config{TLSEnabled: true, TLSClientAuth: true, TLSCertFile: cert, TLSKeyFile: key, TLSCAFile: ca}
	t.Setenv("LIPPYCAT_PRODUCTION", " TrUe ")
	credentials, err := validateProcessorSecurityConfig(config)
	require.NoError(t, err)
	require.NotNil(t, credentials)
	config.TLSCAFile = "/missing/ca"
	_, err = validateProcessorSecurityConfig(config)
	require.ErrorContains(t, err, "read CA certificate")
	config.TLSCAFile = ""
	_, err = validateProcessorSecurityConfig(config)
	require.ErrorContains(t, err, "CA file not specified")
	t.Setenv("LIPPYCAT_PRODUCTION", " FaLsE ")
	credentials, err = validateProcessorSecurityConfig(Config{})
	require.NoError(t, err)
	require.Nil(t, credentials)
}

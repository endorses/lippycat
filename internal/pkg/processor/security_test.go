//go:build processor || tap || all

package processor

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/auth"
	"github.com/endorses/lippycat/internal/pkg/failover"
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

func TestProcessorSecurityValidatesActiveUpstreamBeforeStores(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	cert, key, _, cleanup := createTestCerts(t)
	defer cleanup()
	for _, structured := range []bool{false, true} {
		root := filepath.Join(t.TempDir(), "must-not-exist")
		// Keep this early TLS-failure fixture outside reliable custody so its
		// malformed trust roots remain the configuration error under test.
		config := Config{
			ProcessorID: "upstream-security", ListenAddr: "127.0.0.1:0",
			TLSEnabled: true, TLSCertFile: cert, TLSKeyFile: key,
			TLSCAFile:           filepath.Join(root, "missing-upstream-roots.pem"),
			FilterFile:          filepath.Join(root, "filters", "policy.yaml"),
			WriteFile:           filepath.Join(root, "output.pcap"),
			UpstreamForwardMode: "events", UpstreamEventSpoolDirectory: filepath.Join(root, "events"),
			UpstreamEventDeliveryProfile: "memory_only",
		}
		if structured {
			config.UpstreamProcessors = []failover.Endpoint{{Address: "127.0.0.1:55555"}}
		} else {
			config.UpstreamAddr = "127.0.0.1:55555"
		}
		p, err := New(config)
		require.Nil(t, p)
		require.ErrorContains(t, err, "processor upstream TLS configuration")
		_, err = os.Stat(root)
		require.ErrorIs(t, err, os.ErrNotExist)
	}
	// A CA file unused by a server without client authentication does not become
	// mandatory solely because the processor supports optional upstream routing.
	_, err := validateProcessorSecurityConfig(Config{TLSEnabled: true, TLSCertFile: cert, TLSKeyFile: key, TLSCAFile: "/missing/unused-client-roots"})
	require.NoError(t, err)
}

func TestProcessorSecurityRejectsPlaintextUpstreamSNIWithoutStoreEffects(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	root := filepath.Join(t.TempDir(), "must-not-exist")
	// This fixture must reach transport validation without claiming reliable
	// event custody or creating any upstream store.
	config := Config{
		ProcessorID: "upstream-sni-security", ListenAddr: "127.0.0.1:0",
		UpstreamProcessors:  []failover.Endpoint{{Address: "127.0.0.1:55555", TLSServerName: "processor.example"}},
		UpstreamForwardMode: "events", UpstreamEventSpoolDirectory: filepath.Join(root, "upstream-events"),
		UpstreamEventDeliveryProfile: "memory_only",
		FilterFile:                   filepath.Join(root, "filters", "policy.yaml"),
		WriteFile:                    filepath.Join(root, "output.pcap"),
		PcapWriterConfig:             &PcapWriterConfig{Enabled: true, OutputDir: filepath.Join(root, "calls")},
		TLSKeylogConfig:              &TLSKeylogWriterConfig{OutputDir: filepath.Join(root, "keys")},
	}
	p, err := New(config)
	require.Nil(t, p)
	require.EqualError(t, err, "tls_server_name requires TLS")
	_, err = os.Stat(root)
	require.ErrorIs(t, err, os.ErrNotExist)
	config.UpstreamProcessors = nil
	_, err = validateProcessorSecurityConfig(config)
	require.NoError(t, err, "inactive upstream does not add a transport requirement")
}

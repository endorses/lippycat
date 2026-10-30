//go:build hunter || all

package hunter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/stretchr/testify/require"
)

func TestNewValidatesSecurityBeforePersistentState(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, tc := range []struct {
		name   string
		config Config
		want   string
	}{
		{"missing trust", Config{TLSEnabled: true, TLSCAFile: "/missing/trust.pem"}, "read CA"},
		{"missing key", Config{TLSEnabled: true, TLSCertFile: "cert.pem"}, "both cert_file and key_file"},
		{"missing cert", Config{TLSEnabled: true, TLSKeyFile: "key.pem"}, "both cert_file and key_file"},
		{"missing pair", Config{TLSEnabled: true, TLSCertFile: "/missing/cert.pem", TLSKeyFile: "/missing/key.pem"}, "load client certificate"},
		{"plaintext key", Config{APIKey: "secret"}, "API key requires TLS"},
		{"reliable TLS", Config{Packets: packetforwarding.Config{DeliveryProfile: "reliable"}}, "verified mutual TLS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "persistent")
			config := tc.config
			config.HunterID, config.ProcessorAddr = "edge", "processor:55555"
			config.FilterPolicy = filterpolicy.Config{Mode: "shared", Domain: "shared", AuthorityID: "authority", TrustedCertFile: "authority.pem", StateFile: filepath.Join(root, "policy")}
			config.Packets.Spool.Directory = filepath.Join(root, "raw")
			config.EventSpoolDir = filepath.Join(root, "events")
			h, err := New(config)
			require.Nil(t, h)
			require.ErrorContains(t, err, tc.want)
			_, statErr := os.Stat(root)
			require.ErrorIs(t, statErr, os.ErrNotExist)
		})
	}
}

func TestHunterRejectsMalformedProductionBeforePersistentState(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "sensitive-invalid")
	root := filepath.Join(t.TempDir(), "persistent")
	h, err := New(Config{HunterID: "edge", ProcessorAddr: "processor:55555", EventSpoolDir: root})
	require.Nil(t, h)
	require.ErrorContains(t, err, "LIPPYCAT_PRODUCTION must be true or false")
	require.NotContains(t, err.Error(), "sensitive-invalid")
	_, statErr := os.Stat(root)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

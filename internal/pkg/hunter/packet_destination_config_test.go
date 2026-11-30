//go:build hunter || all

package hunter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func packetAccessPreflightConfig(t *testing.T, root string) Config {
	t.Helper()
	_, certificate, key, _ := eventFixtureTLS(t)
	return Config{
		HunterID: "edge", ProcessorAddr: "receiver:55555", ForwardMode: "packets",
		TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key,
		Packets: packetforwarding.Config{DeliveryProfile: "reliable", AckScope: "central", DestinationID: "central", TrustedCert: certificate,
			Spool: packetforwarding.SpoolConfig{Directory: filepath.Join(root, "raw"), Protection: "private"}},
		EventSpoolDir: filepath.Join(root, "events"), DiskBufferDir: filepath.Join(root, "overflow"),
		FilterPolicy: filterpolicy.Config{Mode: "shared", Domain: "shared", AuthorityID: "authority", TrustedCertFile: "not-opened-policy-certificate.pem", StateFile: filepath.Join(root, "policy")},
	}
}

func TestReliablePacketStartupRejectsLegacyDiskOverflow(t *testing.T) {
	for _, source := range []string{"live", "offline"} {
		t.Run(source, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "persistent")
			cfg := packetAccessPreflightConfig(t, root)
			cfg.FilterPolicy = filterpolicy.Config{}
			cfg.DiskBufferEnabled = true
			if source == "offline" {
				input, err := os.Create(filepath.Join(t.TempDir(), "empty.pcap"))
				require.NoError(t, err)
				require.NoError(t, pcapgo.NewWriter(input).WriteFileHeader(65535, layers.LinkTypeEthernet))
				require.NoError(t, input.Close())
				cfg.OfflineFiles = []string{input.Name()}
			}
			spool, err := cfg.Packets.SpoolConfig(cfg.HunterID)
			require.NoError(t, err)
			require.NoError(t, packetspool.Initialize(spool))
			h, err := New(cfg)
			require.Nil(t, h)
			require.EqualError(t, err, "reliable raw packets cannot use legacy destructive disk overflow; preserve/migrate it explicitly")
			require.NoDirExists(t, cfg.DiskBufferDir)
		})
	}
}

func TestExplicitPacketAccessRejectsIneffectiveConfigurationBeforeEffects(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, mode := range []destinationaccess.Mode{destinationaccess.Enabled, destinationaccess.Blocked} {
		for _, invalid := range []string{"best_effort", "events", "fallback", "spool", "processor", "plaintext", "missing_client_pair", "skip_verify", "invalid_intent"} {
			t.Run(string(mode)+"/"+invalid, func(t *testing.T) {
				root := filepath.Join(t.TempDir(), "persistent")
				cfg := packetAccessPreflightConfig(t, root)
				cfg.PacketDestinationAccess = destinationaccess.Intent{Mode: mode, Explicit: true}
				providerCalls := 0
				cfg.CaptureInterfaces = func() []pcaptypes.PcapInterface { providerCalls++; return nil }
				switch invalid {
				case "best_effort":
					cfg.Packets.DeliveryProfile = "best_effort"
				case "events":
					cfg.ForwardMode, cfg.EventDeliveryProfile = "events", "memory_only"
				case "fallback":
					cfg.EventFallbackToPackets = true
				case "spool":
					cfg.Packets.Spool.Directory = ""
				case "processor":
					cfg.ProcessorAddr = ""
				case "plaintext":
					cfg.TLSEnabled = false
					cfg.TLSCertFile, cfg.TLSKeyFile, cfg.TLSCAFile = "", "", ""
				case "missing_client_pair":
					cfg.TLSCertFile, cfg.TLSKeyFile = "", ""
				case "skip_verify":
					cfg.TLSSkipVerify = true
				case "invalid_intent":
					cfg.PacketDestinationAccess.Mode = "invalid"
				}
				h, err := New(cfg)
				require.Nil(t, h)
				require.Error(t, err)
				switch invalid {
				case "plaintext", "missing_client_pair", "skip_verify":
					require.ErrorContains(t, err, "verified mutual TLS")
				case "invalid_intent":
					require.ErrorContains(t, err, "destination access must be enabled or blocked")
				default:
					require.ErrorContains(t, err, "explicit packet destination access requires")
				}
				require.Zero(t, providerCalls)
				require.NoDirExists(t, root, "invalid access must precede policy, raw/event and overflow stores")
			})
		}
	}
}

func TestExplicitPacketAccessPurePreflightAcceptsConfiguredEndpointForms(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, mode := range []destinationaccess.Mode{destinationaccess.Enabled, destinationaccess.Blocked} {
		for _, endpoints := range []bool{false, true} {
			root := filepath.Join(t.TempDir(), "persistent")
			cfg := packetAccessPreflightConfig(t, root)
			cfg.PacketDestinationAccess = destinationaccess.Intent{Mode: mode, Explicit: true}
			if endpoints {
				cfg.ProcessorAddr = ""
				cfg.Processors = []failover.Endpoint{{Address: "receiver:55555"}}
			}
			require.NoError(t, ValidateSecurityConfig(cfg))
			require.NoDirExists(t, root, "pure access preflight must not open any store")
		}
	}
}

func TestOmittedPacketAccessPreservesLegacyBestEffortConstruction(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	providerCalls := 0
	cfg := Config{HunterID: "legacy-edge", ProcessorAddr: "receiver:55555", CaptureInterfaces: func() []pcaptypes.PcapInterface { providerCalls++; return nil }}
	require.NoError(t, ValidateSecurityConfig(cfg))
	h, err := New(cfg)
	require.NoError(t, err)
	require.Zero(t, providerCalls)
	require.Nil(t, h.packetDestinationAccess)
	require.True(t, h.packetDestinationProductionAllowed())
	require.NoError(t, h.Close())
}

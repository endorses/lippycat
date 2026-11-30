//go:build hunter || all

package hunt

import (
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterFilesEventProfilesPreserveExplicitDeliveryAndSources(t *testing.T) {
	for _, profile := range []string{"reliable", "memory-only"} {
		t.Run(profile, func(t *testing.T) {
			v, flags, path := hunterFilesFixture(t)
			previous, previousFlags := *viper.GetViper(), eventPolicyFlags
			t.Cleanup(func() { *viper.GetViper(), eventPolicyFlags = previous, previousFlags })
			*viper.GetViper(), eventPolicyFlags = *v, flags
			require.NoError(t, flags.Set("read-file", path))
			require.NoError(t, flags.Set("forward-mode", "events"))
			require.NoError(t, flags.Set("event-delivery-profile", profile))
			if profile == "reliable" {
				require.NoError(t, flags.Set("event-spool-dir", "unused-event-spool"))
			}
			viper.Set(hunterVoIPUDPOnlySetting.Key, true)
			viper.Set("hunter.processor_addr", "processor.example:55555")
			common, err := resolveHunterCommonConfig(viper.GetViper(), flags)
			require.NoError(t, err)
			require.Equal(t, "events", common.ForwardMode)
			require.Equal(t, "best_effort", common.PacketDeliveryProfile, "event file input must not enable packet custody")
			expected := profile
			if profile == "memory-only" {
				expected = "memory_only"
			}
			require.Equal(t, expected, common.EventDeliveryProfile)
			for _, protocol := range []string{"generic", "dns", "http", "tls", "email", "voip", "radius"} {
				config, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, "udp"), common)
				require.NoError(t, err, protocol)
				require.Equal(t, []string{path}, config.OfflineFiles)
				require.Empty(t, config.Interfaces)
				require.Nil(t, config.Promiscuous)
				require.Zero(t, config.Snaplen)
				require.Equal(t, "events", config.ForwardMode)
				require.Equal(t, expected, config.EventDeliveryProfile)
				require.Equal(t, protocol == "voip", config.VoIPEventUDPOnly)
				require.Equal(t, "best_effort", config.Packets.DeliveryProfile)
			}
		})
	}
}

func TestHunterFilesEventProfilesReachCobraRuntimeWithUnchangedProfile(t *testing.T) {
	for _, protocol := range []string{"generic", "dns", "http", "tls", "email", "voip", "radius"} {
		for _, profile := range []string{"reliable", "memory_only"} {
			t.Run(protocol+"/"+profile, func(t *testing.T) {
				f := newHunterPreflightFixture(t, protocol)
				path := filepath.Join(t.TempDir(), "input.pcap")
				require.NoError(t, os.WriteFile(path, nil, 0600))
				setHunterPreflightLeaf(f.settings, "hunter.offline.files", []string{path, path})
				setHunterPreflightLeaf(f.settings, "hunter.forward_mode", "events")
				setHunterPreflightLeaf(f.settings, "hunter.events.delivery_profile", profile)
				setHunterPreflightLeaf(f.settings, hunterVoIPUDPOnlySetting.Key, true)
				if profile == "reliable" {
					trust, _ := policyfixture.Config(t)
					for key, value := range map[string]any{"hunter.insecure": false, "hunter.tls.ca_file": trust.TrustedCertFile, "hunter.tls.cert_file": trust.TrustedCertFile, "hunter.tls.key_file": trust.SigningKeyFile, "hunter.events.destination_id": "receiver", "hunter.events.trusted_cert": trust.TrustedCertFile} {
						setHunterPreflightLeaf(f.settings, key, value)
					}
				}
				f.load(t)
				f.command.SetArgs(nil)
				require.NoError(t, f.command.Execute())
				require.Equal(t, 1, f.runtimeEntered)
				require.Equal(t, "events", f.effective.ForwardMode)
				require.Equal(t, profile, f.effective.EventDeliveryProfile)
				require.Equal(t, "best_effort", f.effective.Packets.DeliveryProfile)
				require.Equal(t, []string{path, path}, f.effective.OfflineFiles)
				require.Empty(t, f.effective.Interfaces)
				f.assertNoStores(t)
			})
		}
	}
}

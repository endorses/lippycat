//go:build cli || all

package sniff

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestDetectorLimitsRejectBeforeCommandActivation(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	before := detector.GetDefaultIfInitialized()
	for _, key := range []string{"max_flows", "max_cache_entries", "max_sip_ip_pairs"} {
		for _, raw := range []string{"0", "-1", "true", "1.5", "null", "[]", "{}", "'SECRET-invalid'", "'18446744073709551616'"} {
			t.Run(key+"/"+raw, func(t *testing.T) {
				viper.Reset()
				path := filepath.Join(t.TempDir(), "detector.yaml")
				// Other deliberately invalid settings show detector refusal wins before
				// listeners, capture, protocol setup or output can be activated.
				config := "detector:\n  " + key + ": " + raw + "\nhunter:\n  debug_listen: 0.0.0.0:0\ntap:\n  debug_listen: 0.0.0.0:0\nprocessor:\n  debug_listen: 0.0.0.0:0\npcap_buffer_size: SECRET-invalid\n"
				require.NoError(t, os.WriteFile(path, []byte(config), 0600))
				require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
				err := validateLiveCaptureBufferConfig(SniffCmd, nil)
				require.ErrorContains(t, err, "detector."+key)
				require.NotContains(t, err.Error(), "SECRET")
				require.NotContains(t, err.Error(), "debug")
				require.Same(t, before, detector.GetDefaultIfInitialized(), "validation must not initialize detector state")
			})
		}
	}
	for _, env := range []string{"LIPPYCAT_DETECTOR_MAX_FLOWS", "LIPPYCAT_DETECTOR_MAX_CACHE_ENTRIES", "LIPPYCAT_DETECTOR_MAX_SIP_IP_PAIRS"} {
		t.Run(env, func(t *testing.T) {
			viper.Reset()
			t.Setenv(env, "0")
			err := validateLiveCaptureBufferConfig(SniffCmd, nil)
			require.ErrorContains(t, err, "detector.")
			require.Same(t, before, detector.GetDefaultIfInitialized())
		})
	}
}

func TestDetectorLimitsRejectBeforeSniffHandlerSideEffects(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	for name, run := range map[string]func(*cobra.Command, []string) error{
		"general": sniff, "dns": dnsHandler, "tls": tlsHandler,
		"http": httpHandler, "email": emailHandler, "voip": voipHandler,
	} {
		t.Run(name, func(t *testing.T) {
			viper.Reset()
			viper.Set("detector.max_flows", 0)
			// A nil command is safe only when initialization refuses before a
			// handler can inspect flags, change configuration or open output.
			require.ErrorContains(t, run(nil, nil), "detector.max_flows")
			require.False(t, viper.IsSet("sniff.quiet"))
		})
	}
}

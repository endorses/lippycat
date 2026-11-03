//go:build cli || all

package sniff

import (
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIPFragmentLimitsRejectBeforeCommandActivation(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	before := detector.GetDefaultIfInitialized()
	for _, family := range []string{"ipv4_defrag", "ipv6_defrag"} {
		for _, setting := range []struct{ key, raw string }{
			{"max_datagrams", "0"}, {"max_fragments", "null"}, {"max_payload_bytes", "1.5"}, {"max_fragments_per_datagram", "'18446744073709551616'"}, {"stale_age", "'SECRET-invalid'"},
		} {
			t.Run(family+"/"+setting.key, func(t *testing.T) {
				viper.Reset()
				path := filepath.Join(t.TempDir(), "fragments.yaml")
				// Invalid debug binding/output-side settings must remain untouched: the
				// fragment key is diagnosed before command activation or detector creation.
				config := family + ":\n  " + setting.key + ": " + setting.raw + "\nhunter:\n  debug_listen: 0.0.0.0:0\ntap:\n  debug_listen: 0.0.0.0:0\nprocessor:\n  debug_listen: 0.0.0.0:0\n"
				require.NoError(t, os.WriteFile(path, []byte(config), 0600))
				require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
				err := validateLiveCaptureBufferConfig(SniffCmd, nil)
				require.ErrorContains(t, err, family+"."+setting.key)
				require.NotContains(t, err.Error(), "SECRET")
				require.NotContains(t, err.Error(), "debug")
				require.Same(t, before, detector.GetDefaultIfInitialized(), "invalid fragments cannot initialize unrelated detector state")
			})
		}
		t.Run(family+"/environment", func(t *testing.T) {
			viper.Reset()
			t.Setenv("LIPPYCAT_"+strings.ToUpper(family)+"_MAX_DATAGRAMS", "0")
			require.ErrorContains(t, validateLiveCaptureBufferConfig(SniffCmd, nil), family+".max_datagrams")
			require.Same(t, before, detector.GetDefaultIfInitialized())
		})
	}
}

func TestIPFragmentLimitsRejectBeforeSniffHandlerSideEffects(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	before := detector.GetDefaultIfInitialized()
	for name, run := range map[string]func(*cobra.Command, []string) error{"general": sniff, "dns": dnsHandler, "tls": tlsHandler, "http": httpHandler, "email": emailHandler, "voip": voipHandler} {
		for _, family := range []string{"ipv4_defrag", "ipv6_defrag"} {
			t.Run(name+"/"+family, func(t *testing.T) {
				viper.Reset()
				viper.Set(family+".max_datagrams", 0)
				require.ErrorContains(t, run(nil, nil), family+".max_datagrams")
				require.False(t, viper.IsSet("sniff.quiet"))
				require.Same(t, before, detector.GetDefaultIfInitialized())
			})
		}
	}
}

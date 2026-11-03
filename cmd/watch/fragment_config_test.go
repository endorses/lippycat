//go:build tui || all

package watch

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
				err := WatchCmd.PersistentPreRunE(WatchCmd, nil)
				require.ErrorContains(t, err, family+"."+setting.key)
				require.NotContains(t, err.Error(), "SECRET")
				require.NotContains(t, err.Error(), "debug")
				require.Same(t, before, detector.GetDefaultIfInitialized(), "invalid fragments cannot initialize unrelated detector state")
			})
		}
		t.Run(family+"/environment", func(t *testing.T) {
			viper.Reset()
			t.Setenv("LIPPYCAT_"+strings.ToUpper(family)+"_MAX_DATAGRAMS", "0")
			require.ErrorContains(t, WatchCmd.PersistentPreRunE(WatchCmd, nil), family+".max_datagrams")
			require.Same(t, before, detector.GetDefaultIfInitialized())
		})
	}
}

func TestIPFragmentLimitsRejectBeforeWatchFileOrLiveActivation(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	before := detector.GetDefaultIfInitialized()
	for name, command := range map[string]*cobra.Command{"default": WatchCmd, "live": liveCmd, "file": fileCmd} {
		for _, family := range []string{"ipv4_defrag", "ipv6_defrag"} {
			t.Run(name+"/"+family, func(t *testing.T) {
				viper.Reset()
				viper.Set(family+".max_datagrams", 0)
				require.ErrorContains(t, command.PreRunE(command, nil), family+".max_datagrams")
				require.Same(t, before, detector.GetDefaultIfInitialized())
			})
		}
	}
}

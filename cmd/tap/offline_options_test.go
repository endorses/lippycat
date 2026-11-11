//go:build tap || all

package tap

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapCobraPreflightRejectsUnsupportedOfflineRequests(t *testing.T) {
	for _, protocol := range []string{"tap", "dns", "tls", "http", "email", "voip", "radius"} {
		for _, layer := range []string{"configuration", "environment", "flag"} {
			t.Run(protocol+"/"+layer, func(t *testing.T) {
				_, flags := tapOfflineFixture(t)
				detectorBefore := detector.GetDefaultIfInitialized()
				stores := filepath.Join(t.TempDir(), "uncreated")
				viper.Set("tap.events.spool.dir", stores)
				viper.Set("tap.debug_listen", "0.0.0.0:0")
				args := []string{}
				switch layer {
				case "configuration":
					viper.SetConfigType("yaml")
					require.NoError(t, viper.ReadConfig(strings.NewReader("tap:\n  offline:\n    timestamp_sort: true\n")))
				case "environment":
					t.Setenv("LIPPYCAT_TAP_OFFLINE_REPEAT", "0")
				case "flag":
					args = []string{"--timestamp-sort"}
				}
				runtimeEntered := false
				command := &cobra.Command{Use: protocol, SilenceErrors: true, SilenceUsage: true, PersistentPreRunE: TapCmd.PersistentPreRunE, RunE: func(*cobra.Command, []string) error { runtimeEntered = true; return nil }}
				command.PersistentFlags().AddFlagSet(flags)
				command.SetOut(io.Discard)
				command.SetErr(io.Discard)
				command.SetArgs(args)
				err := command.Execute()
				require.Error(t, err)
				if layer == "flag" {
					require.ErrorContains(t, err, "unknown flag")
				} else {
					require.ErrorContains(t, err, "unsupported offline")
				}
				require.False(t, runtimeEntered)
				require.Same(t, detectorBefore, detector.GetDefaultIfInitialized())
				_, err = os.Stat(stores)
				require.ErrorIs(t, err, os.ErrNotExist)
			})
		}
	}
}

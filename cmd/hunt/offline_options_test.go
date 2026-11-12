//go:build hunter || all

package hunt

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHunterCobraPreflightRejectsUnsupportedOfflineRequests(t *testing.T) {
	for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
		for _, layer := range []string{"configuration", "environment", "flag"} {
			t.Run(protocol+"/"+layer, func(t *testing.T) {
				f := newHunterPreflightFixture(t, protocol)
				setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "0.0.0.0:0")
				args := []string{}
				switch layer {
				case "configuration":
					setHunterPreflightLeaf(f.settings, "hunter.offline.repeat", 0)
				case "environment":
					t.Setenv("LIPPYCAT_HUNTER_OFFLINE_ORDER", "timestamp")
				case "flag":
					args = []string{"--timestamp-sort"}
				}
				f.load(t)
				f.command.SetArgs(args)
				err := f.command.Execute()
				require.Error(t, err)
				if layer == "flag" {
					require.ErrorContains(t, err, "unknown flag")
				} else {
					require.ErrorContains(t, err, "unsupported offline")
				}
				require.Zero(t, f.runtimeEntered)
				f.assertNoStores(t)
			})
		}
	}
}

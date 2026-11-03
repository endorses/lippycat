//go:build tui || all

package watch

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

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
				err := WatchCmd.PersistentPreRunE(WatchCmd, nil)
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
			err := WatchCmd.PersistentPreRunE(WatchCmd, nil)
			require.ErrorContains(t, err, "detector.")
			require.Same(t, before, detector.GetDefaultIfInitialized())
		})
	}
}

func TestDetectorLimitsRejectBeforeLocalWatchActivation(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	for name, command := range map[string]*cobra.Command{"default": WatchCmd, "live": liveCmd, "file": fileCmd} {
		t.Run(name, func(t *testing.T) {
			viper.Reset()
			viper.Set("detector.max_flows", 0)
			require.ErrorContains(t, command.PreRunE(command, nil), "detector.max_flows")
		})
	}
}

func TestWatchFileDetectorPreflightDoesNotInitializeSharedState(t *testing.T) {
	const marker = "LIPPYCAT_TEST_WATCH_FILE_DETECTOR_PREFLIGHT"
	if os.Getenv(marker) != "child" {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWatchFileDetectorPreflightDoesNotInitializeSharedState$")
		command.Env = append(os.Environ(), marker+"=child")
		output, err := command.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}
	viper.Reset()
	for _, env := range []string{"LIPPYCAT_DETECTOR_MAX_FLOWS", "LIPPYCAT_DETECTOR_MAX_CACHE_ENTRIES", "LIPPYCAT_DETECTOR_MAX_SIP_IP_PAIRS"} {
		require.NoError(t, os.Unsetenv(env))
	}
	require.Nil(t, detector.GetDefaultIfInitialized())
	viper.Set("detector.max_flows", 11)
	viper.Set("detector.max_cache_entries", 13)
	viper.Set("detector.max_sip_ip_pairs", 17)
	require.NoError(t, fileCmd.PreRunE(fileCmd, nil))
	require.Nil(t, detector.GetDefaultIfInitialized(), "indexed file analysis owns its independent fixed-profile detector")
}

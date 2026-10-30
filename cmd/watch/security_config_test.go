//go:build tui || all

package watch

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestWatchSecurityAppliesBeforeEveryModeAndRemoteSwitching(t *testing.T) {
	previous := *viper.GetViper()
	previousFlags := securityFlags
	t.Cleanup(func() { *viper.GetViper() = previous; securityFlags = previousFlags })
	for _, command := range []*cobra.Command{WatchCmd, liveCmd, fileCmd, remoteCmd} {
		t.Run(command.Name(), func(t *testing.T) {
			viper.Reset()
			securityFlags = pflag.NewFlagSet("security", pflag.ContinueOnError)
			var insecure, skip bool
			cmdutil.RegisterSecurityBoolFlag(securityFlags, &insecure, "insecure", "watch.insecure", "test")
			cmdutil.RegisterSecurityBoolFlag(securityFlags, &skip, "tls-skip-verify", "watch.tls.skip_verify", "test")
			path := filepath.Join(t.TempDir(), "watch.yaml")
			require.NoError(t, os.WriteFile(path, []byte("watch:\n  insecure: true\n  tls:\n    skip_verify: false\n"), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
			t.Setenv("LIPPYCAT_PRODUCTION", "TRUE")
			require.ErrorContains(t, WatchCmd.PersistentPreRunE(command, nil), "does not allow --insecure")
			t.Setenv("LIPPYCAT_PRODUCTION", "SECRET-invalid")
			err := WatchCmd.PersistentPreRunE(command, nil)
			require.ErrorContains(t, err, "LIPPYCAT_PRODUCTION")
			require.NotContains(t, err.Error(), "SECRET")
			t.Setenv("LIPPYCAT_PRODUCTION", "")
			t.Setenv("LIPPYCAT_WATCH_INSECURE", "false")
			t.Setenv("LIPPYCAT_WATCH_TLS_SKIP_VERIFY", "true")
			require.NoError(t, WatchCmd.PersistentPreRunE(command, nil))
			require.True(t, viper.GetBool("watch.tls.enabled"))
			require.True(t, viper.GetBool("watch.tls.skip_verify"))
			require.NoError(t, securityFlags.Set("tls-skip-verify", "false"))
			require.NoError(t, WatchCmd.PersistentPreRunE(command, nil))
			require.False(t, viper.GetBool("watch.tls.skip_verify"), "CLI false wins for TUI remote switching too")
		})
	}
}

func TestWatchSecurityFlagsRejectNumericBooleans(t *testing.T) {
	for _, name := range []string{"insecure", "tls-skip-verify"} {
		flag := WatchCmd.PersistentFlags().Lookup(name)
		original, changed := flag.Value.String(), flag.Changed
		t.Cleanup(func() {
			require.NoError(t, flag.Value.Set(original))
			flag.Changed = changed
		})
		require.Equal(t, "bool", flag.Value.Type())
		require.Equal(t, "true", flag.NoOptDefVal)
		for _, invalid := range []string{"1", "0", "on", "SECRET-invalid"} {
			require.Error(t, flag.Value.Set(invalid))
			require.Equal(t, original, flag.Value.String())
		}
	}
}

//go:build hunter || all

package hunt

import (
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterProtocolResourceEnvironmentPreflight(t *testing.T) {
	for _, tc := range []struct {
		cmd      *cobra.Command
		portFlag string
		leaves   []string
	}{
		{dnsHuntCmd, "dns-port", []string{"ports", "udp_only", "buffer_bytes", "max_sessions"}},
		{tlsHuntCmd, "tls-port", []string{"ports"}},
		{httpHuntCmd, "http-port", []string{"ports", "capture_body", "max_body_size", "max_header_bytes", "buffer_bytes", "max_sessions"}},
	} {
		t.Run(tc.cmd.Name(), func(t *testing.T) {
			installCommonConfigFixture(t)
			viper.AutomaticEnv()
			t.Setenv("LIPPYCAT_PRODUCTION", "false")
			t.Setenv("LIPPYCAT_HUNTER_INSECURE", "true")
			t.Setenv("LIPPYCAT_HUNTER_PROCESSOR_ADDR", "localhost:55555")
			prefix := "hunter." + tc.cmd.Name() + "."
			for _, leaf := range tc.leaves {
				key := strings.ToUpper(prefix + leaf)
				env := "LIPPYCAT_" + strings.ReplaceAll(key, ".", "_")
				t.Setenv(env, "")
				require.NoError(t, os.Unsetenv(env))
				t.Setenv(key, "PRIVATE-invalid")
			}
			// Every hunter also reads DNS analysis ports through a shared alias.
			t.Setenv("EVENTS.DNS.PORTS", "PRIVATE-invalid")
			t.Setenv("HUNTER.DNS.PORTS", "PRIVATE-invalid")
			t.Cleanup(func() {
				if tc.cmd == tlsHuntCmd {
					takeHunterTLSStartup(tc.cmd)
				}
			})
			require.NoError(t, HuntCmd.PersistentPreRunE(tc.cmd, nil))
			loadEventSpoolAgeYAML(t, viper.GetViper(), hunterSettingYAML(prefix+"ports", "null"))
			portEnv := "LIPPYCAT_HUNTER_" + strings.ToUpper(tc.cmd.Name()) + "_PORTS"
			t.Setenv(portEnv, "15554")
			require.NoError(t, HuntCmd.PersistentPreRunE(tc.cmd, nil))
			t.Setenv(portEnv, "PRIVATE-invalid")
			err := HuntCmd.PersistentPreRunE(tc.cmd, nil)
			require.ErrorContains(t, err, prefix+"ports")
			require.NotContains(t, err.Error(), "PRIVATE")
			flag := tc.cmd.Flags().Lookup(tc.portFlag)
			before, changed := flag.Value.String(), flag.Changed
			t.Cleanup(func() {
				require.NoError(t, flag.Value.Set(before))
				flag.Changed = changed
			})
			require.NoError(t, tc.cmd.Flags().Set(tc.portFlag, "15555"))
			require.NoError(t, HuntCmd.PersistentPreRunE(tc.cmd, nil))
		})
	}
}

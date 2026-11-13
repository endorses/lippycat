//go:build tap || all

package tap

import (
	"os"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapVoIPSelectorRejectsBeforeDebugStartup(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	t.Setenv("LIPPYCAT_TAP_VOIP_SIP_USER", "")
	require.NoError(t, os.Unsetenv("LIPPYCAT_TAP_VOIP_SIP_USER"))
	for _, name := range []string{"sip-user", "sipuser"} {
		flag := voipTapCmd.Flags().Lookup(name)
		value, changed := flag.Value.String(), flag.Changed
		t.Cleanup(func() {
			require.NoError(t, flag.Value.Set(value))
			flag.Changed = changed
		})
		require.NoError(t, flag.Value.Set(""))
		flag.Changed = false
	}
	viper.SetConfigType("yaml")
	require.NoError(t, viper.ReadConfig(strings.NewReader("tap:\n  debug_listen: '0.0.0.0:0'\n  voip:\n    sip_user: 'private*invalid'\n")))
	err := TapCmd.PersistentPreRunE(voipTapCmd, nil)
	require.ErrorContains(t, err, "tap.voip.sip_user")
	require.NotContains(t, err.Error(), "private")
	require.NotContains(t, err.Error(), "debug")
}

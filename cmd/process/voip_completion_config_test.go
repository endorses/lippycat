//go:build processor || all

package process

import (
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestProcessSIPDiversionWindowPrecedence(t *testing.T) {
	checkWindow := func(want time.Duration) {
		t.Helper()
		window, err := processSIPDiversionWindow(viper.GetViper())
		require.NoError(t, err)
		require.Equal(t, want, window)
	}
	previousConfig := *viper.GetViper()
	flag := ProcessCmd.Flags().Lookup("sip-diversion-window")
	require.NotNil(t, flag)
	previousValue, previousChanged := flag.Value.String(), flag.Changed
	t.Cleanup(func() {
		*viper.GetViper() = previousConfig
		require.NoError(t, flag.Value.Set(previousValue))
		flag.Changed = previousChanged
	})
	require.NoError(t, flag.Value.Set(flag.DefValue))
	flag.Changed = false
	t.Setenv("LIPPYCAT_PROCESSOR_VOIP_SIP_DIVERSION_WINDOW", "")
	viper.SetConfigType("yaml")
	require.NoError(t, viper.ReadConfig(strings.NewReader("{}")))
	checkWindow(0)

	require.NoError(t, viper.ReadConfig(strings.NewReader("processor:\n  voip:\n    sip_diversion_window: 12s\n")))
	checkWindow(12 * time.Second)

	t.Setenv("LIPPYCAT_PROCESSOR_VOIP_SIP_DIVERSION_WINDOW", "23s")
	checkWindow(23 * time.Second)

	require.NoError(t, flag.Value.Set("0"))
	flag.Changed = true
	checkWindow(0)
	require.NoError(t, flag.Value.Set("34s"))
	checkWindow(34 * time.Second)

	require.NoError(t, flag.Value.Set("-1s"))
	_, err := processSIPDiversionWindow(viper.GetViper())
	require.ErrorContains(t, err, "non-negative")
	flag.Changed = false
	t.Setenv("LIPPYCAT_PROCESSOR_VOIP_SIP_DIVERSION_WINDOW", "invalid")
	_, err = processSIPDiversionWindow(viper.GetViper())
	require.ErrorContains(t, err, "Go duration")
}

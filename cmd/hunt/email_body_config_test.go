//go:build hunter || all

package hunt

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterEmailBodyCaptureOptIn(t *testing.T) {
	setting := hunterconfig.EmailCaptureBodySetting
	t.Setenv(setting.Environment, "")
	require.NoError(t, os.Unsetenv(setting.Environment))
	v := viper.New()
	flags := pflag.NewFlagSet("email", pflag.ContinueOnError)
	var captureBody bool
	cmdutil.RegisterBoolFlag(flags, &captureBody, setting, "", "")
	require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
	resolve := func(want bool) {
		t.Helper()
		got, err := setting.Resolve(v, flags)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	resolve(false)
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  email:\n    capture_body: true\n")))
	resolve(true)
	t.Setenv(setting.Environment, "false")
	resolve(false)
	t.Setenv(setting.Environment, "true")
	resolve(true)
	t.Setenv(setting.Environment, "sensitive-invalid-value")
	_, err := setting.Resolve(v, flags)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "sensitive-invalid-value")
	require.NoError(t, flags.Set(setting.Flag, "false"))
	resolve(false)
	require.Error(t, flags.Set(setting.Flag, "1"))
}

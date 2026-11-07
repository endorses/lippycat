package cmdutil

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestEmailBodySelectionStrictTypesPriorityAndZeroDefault(t *testing.T) {
	for _, prefix := range []string{"email", "tap.email"} {
		t.Run(prefix, func(t *testing.T) {
			v := viper.New()
			flags := pflag.NewFlagSet("body", pflag.ContinueOnError)
			var capture bool
			RegisterBoolFlag(flags, &capture, BoolSetting{Key: prefix + ".capture_body", Flag: "capture-body"}, "", "")
			flags.Int("max-body-size", 65536, "")
			require.NoError(t, v.MergeConfigMap(map[string]any{prefix + ".capture_body": true, prefix + ".max_body_size": 17}))
			config, err := ResolveEmailBody(v, flags, prefix)
			require.NoError(t, err)
			require.True(t, config.Capture)
			require.Equal(t, 17, config.MaxBytes)
			require.NoError(t, flags.Set("capture-body", "false"))
			require.NoError(t, flags.Set("max-body-size", "0"))
			config, err = ResolveEmailBody(v, flags, prefix)
			require.NoError(t, err)
			require.False(t, config.Capture)
			require.Equal(t, 65536, config.MaxBytes)
		})
	}
	for _, yaml := range []string{"capture_body: 1", "capture_body: null", "capture_body: PRIVATE-invalid", "max_body_size: -1", "max_body_size: 1.5", "max_body_size: 2147483648", "max_body_size: null"} {
		v := viper.New()
		v.SetConfigType("yaml")
		require.NoError(t, v.ReadConfig(strings.NewReader("email:\n  "+yaml+"\n")))
		_, err := ResolveEmailBody(v, nil, "email")
		require.Error(t, err)
		require.NotContains(t, err.Error(), "PRIVATE-invalid")
	}
}

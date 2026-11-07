package email

import (
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestConfiguredEmailBodyModesAndStrictLimits(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	for _, protocol := range []string{"smtp", "pop3", "imap", "all"} {
		viper.Reset()
		viper.Set("email.protocol", protocol)
		config, err := ConfiguredBodyCapture()
		require.NoError(t, err)
		require.False(t, config.Capture)
		viper.Set("email.capture_body", true)
		viper.Set("email.max_body_size", 3)
		config, err = ConfiguredBodyCapture()
		if protocol == "smtp" || protocol == "pop3" {
			require.NoError(t, err)
			require.True(t, config.Capture)
			require.Equal(t, 3, config.MaxBytes)
		} else {
			require.ErrorContains(t, err, "IMAP body capture is unsupported")
		}
	}
	for _, tc := range []struct {
		key   string
		value any
	}{{"capture_body", 1}, {"capture_body", "PRIVATE-invalid"}, {"max_body_size", -1}, {"max_body_size", 1.5}} {
		viper.Reset()
		viper.Set("email.protocol", "smtp")
		viper.Set("email."+tc.key, tc.value)
		_, err := ConfiguredBodyCapture()
		require.Error(t, err)
		require.NotContains(t, err.Error(), "PRIVATE")
		require.Error(t, ValidateConfiguredContentFilter())
	}
}

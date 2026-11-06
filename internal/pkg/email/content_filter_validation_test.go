package email

import (
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestEmailContentSelectionRejectsInvalidEntriesWithoutDiscardingThem(t *testing.T) {
	for _, field := range []func([]string) ContentFilterConfig{
		func(p []string) ContentFilterConfig { return ContentFilterConfig{SenderPatterns: p} },
		func(p []string) ContentFilterConfig { return ContentFilterConfig{RecipientPatterns: p} },
		func(p []string) ContentFilterConfig { return ContentFilterConfig{AddressPatterns: p} },
		func(p []string) ContentFilterConfig { return ContentFilterConfig{SubjectPatterns: p} },
		func(p []string) ContentFilterConfig { return ContentFilterConfig{MailboxPatterns: p} },
		func(p []string) ContentFilterConfig { return ContentFilterConfig{CommandPatterns: p} },
		func(p []string) ContentFilterConfig { return ContentFilterConfig{Keywords: p} },
	} {
		require.NoError(t, field(nil).Validate())
		require.NoError(t, field([]string{`literal\?*`}).Validate())
		for _, invalid := range []string{"", " ", "private\x00text", "bad\nvalue", string([]byte{0xff})} {
			config := field([]string{"valid*", invalid})
			require.Error(t, config.Validate(), "invalid entries must not disappear behind a valid alternative")
		}
	}
}

func TestEmailViperContentSelectionKeepsSingleAndFilePatterns(t *testing.T) {
	v := viper.New()
	v.Set("email.sender_pattern", "*@single.test")
	v.Set("email.sender_patterns", []string{"*@file.test", "private\x00text"})
	config := contentFilterConfigFromViper(v)
	require.Equal(t, []string{"*@single.test", "*@file.test", "private\x00text"}, config.SenderPatterns)
	err := config.Validate()
	require.Error(t, err)
	require.NotContains(t, err.Error(), "private")
}

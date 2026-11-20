package email

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestConfiguredReaderResources(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	got, err := ConfiguredReaderResources()
	require.NoError(t, err)
	require.Equal(t, DefaultReaderResourceConfig(), got)
	viper.SetConfigType("yaml")
	require.NoError(t, viper.ReadConfig(strings.NewReader("email:\n  reader:\n    max_sessions: 3\n    max_bytes: 10000\n    max_session_bytes: 2000\n")))
	got, err = ConfiguredReaderResources()
	require.NoError(t, err)
	require.Equal(t, ReaderResourceConfig{MaxSessions: 3, MaxBytes: 10000, MaxSessionBytes: 2000}, got)
	t.Setenv("LIPPYCAT_EMAIL_READER_MAX_SESSIONS", "4")
	t.Setenv("LIPPYCAT_EMAIL_READER_MAX_BYTES", "18446744073709551615")
	t.Setenv("LIPPYCAT_EMAIL_READER_MAX_SESSION_BYTES", "3000")
	got, err = ConfiguredReaderResources()
	require.NoError(t, err)
	require.Equal(t, ReaderResourceConfig{MaxSessions: 4, MaxBytes: ^uint64(0), MaxSessionBytes: 3000}, got)
}

func TestConfiguredReaderResourcesRejectInvalidSelectedValues(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	for _, key := range []string{"max_sessions", "max_bytes", "max_session_bytes"} {
		for _, value := range []string{"0", "-1", "1.5", "true", "null", "[]", "PRIVATE-invalid", "18446744073709551616"} {
			t.Run(key+"/"+value, func(t *testing.T) {
				viper.Reset()
				viper.SetConfigType("yaml")
				require.NoError(t, viper.ReadConfig(strings.NewReader("email:\n  reader:\n    "+key+": "+value+"\n")))
				_, err := ConfiguredReaderResources()
				require.Error(t, err)
				require.NotContains(t, err.Error(), "PRIVATE")
			})
		}
	}
	for _, section := range []string{"email: null", "email:\n  reader: null", "email:\n  reader: []"} {
		viper.Reset()
		path := filepath.Join(t.TempDir(), "selected.yaml")
		require.NoError(t, os.WriteFile(path, []byte(section), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
		_, err := ConfiguredReaderResources()
		require.Error(t, err, section)
	}
}

func TestConfiguredReaderResourcesEnvironmentIsAuthoritative(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	for _, setting := range []struct{ key, env string }{
		{"max_sessions", "LIPPYCAT_EMAIL_READER_MAX_SESSIONS"},
		{"max_bytes", "LIPPYCAT_EMAIL_READER_MAX_BYTES"},
		{"max_session_bytes", "LIPPYCAT_EMAIL_READER_MAX_SESSION_BYTES"},
	} {
		t.Run(setting.key, func(t *testing.T) {
			viper.Reset()
			viper.Set("email.reader."+setting.key, 7)
			for _, value := range []string{"", "0", "-1", "PRIVATE-invalid", "18446744073709551616"} {
				t.Setenv(setting.env, value)
				_, err := ConfiguredReaderResources()
				require.ErrorContains(t, err, "email.reader."+setting.key)
				require.NotContains(t, err.Error(), "PRIVATE")
			}
		})
	}
}

func TestReaderSessionLimitRejectsMalformedAncestorWithByteOverrides(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	t.Setenv("LIPPYCAT_EMAIL_READER_MAX_BYTES", "10000")
	t.Setenv("LIPPYCAT_EMAIL_READER_MAX_SESSION_BYTES", "2000")
	for _, value := range []string{"[]", "PRIVATE-invalid", "null"} {
		viper.Reset()
		path := filepath.Join(t.TempDir(), "selected.yaml")
		require.NoError(t, os.WriteFile(path, []byte("email:\n  reader: "+value+"\n"), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
		_, err := ConfiguredReaderResources()
		require.ErrorContains(t, err, "email.reader.max_sessions")
		require.NotContains(t, err.Error(), "PRIVATE")
	}
	// Explicit values for every setting replace a malformed lower-priority file.
	t.Setenv("LIPPYCAT_EMAIL_READER_MAX_SESSIONS", "3")
	got, err := ConfiguredReaderResources()
	require.NoError(t, err)
	require.Equal(t, ReaderResourceConfig{MaxSessions: 3, MaxBytes: 10000, MaxSessionBytes: 2000}, got)
}

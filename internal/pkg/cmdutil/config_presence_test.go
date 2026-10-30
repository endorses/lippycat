package cmdutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestSelectedFileNullCannotBeMaskedByBoundDefault(t *testing.T) {
	setting := CountSetting{Key: "pcap_buffer_size", Flag: "pcap-buffer-size", Environment: "LIPPYCAT_TEST_SELECTED_PCAP", Default: 16 * 1024 * 1024, Signed: true}
	t.Setenv(setting.Environment, "")
	require.NoError(t, os.Unsetenv(setting.Environment))
	for _, contents := range []string{"pcap_buffer_size: null\ncredential: SENSITIVE\n", "PCAP_BUFFER_SIZE: ~\n", `{"pcap_buffer_size":null}`} {
		v := viper.New()
		flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
		var target int
		RegisterCountFlag(flags, &target, setting, "", "test")
		require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
		path := filepath.Join(t.TempDir(), "selected.yaml")
		writeConfiguration(t, path, contents)
		require.NoError(t, LoadConfigFile(v, path))
		require.Equal(t, setting.Default, v.GetInt(setting.Key), "the bound default otherwise hides the null")
		require.True(t, SelectedConfigExplicitlyNull(v, setting.Key))
		_, err := setting.Resolve(v, flags)
		require.ErrorContains(t, err, setting.Key)
		require.NotContains(t, err.Error(), "SENSITIVE")
		// The selected bytes remain authoritative even if the path is replaced.
		writeConfiguration(t, path, "pcap_buffer_size: 4096\n")
		_, err = setting.Resolve(v, flags)
		require.Error(t, err)
		require.NoError(t, LoadConfigFile(v, path))
		require.False(t, SelectedConfigExplicitlyNull(v, setting.Key))
		value, err := setting.Resolve(v, flags)
		require.NoError(t, err)
		require.Equal(t, 4096, value)
	}
}

func TestSelectedNullAllowsExplicitHigherPrioritySources(t *testing.T) {
	setting := CountSetting{Key: "pcap_buffer_size", Flag: "pcap-buffer-size", Environment: "LIPPYCAT_TEST_SELECTED_PCAP", Default: 16 * 1024 * 1024, Signed: true}
	t.Setenv(setting.Environment, "32768")
	v := viper.New()
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	var target int
	RegisterCountFlag(flags, &target, setting, "", "test")
	require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
	path := filepath.Join(t.TempDir(), "selected.yaml")
	writeConfiguration(t, path, "pcap_buffer_size: null\n")
	require.NoError(t, LoadConfigFile(v, path))
	value, err := setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, 32768, value)
	require.NoError(t, flags.Set(setting.Flag, "0"))
	t.Setenv(setting.Environment, "malformed")
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Zero(t, value, "explicit CLI sentinel overrides both selected null and invalid environment")
}

func TestSelectedPresenceIsOwnerScopedAndReplacedOnReload(t *testing.T) {
	v := viper.New()
	path := filepath.Join(t.TempDir(), "selected.yaml")
	writeConfiguration(t, path, "pcap_buffer_size: null\nhunter: null\n")
	require.NoError(t, LoadConfigFile(v, path))
	require.True(t, SelectedConfigExplicitlyNull(v, "pcap_buffer_size"))
	require.True(t, SelectedConfigExplicitlyNull(v, "hunter.buffer_size"))
	other := viper.New()
	other.SetConfigType("yaml")
	require.NoError(t, other.ReadConfig(strings.NewReader("pcap_buffer_size: 1024\n")))
	require.False(t, SelectedConfigExplicitlyNull(other, "pcap_buffer_size"))
	require.False(t, SelectedConfigExplicitlyNull(viper.GetViper(), "pcap_buffer_size"))
	// Successfully loading an absent value clears the previous snapshot's null.
	writeConfiguration(t, path, "{}\n")
	require.NoError(t, LoadConfigFile(v, path))
	require.False(t, SelectedConfigExplicitlyNull(v, "pcap_buffer_size"))
	require.False(t, SelectedConfigExplicitlyNull(v, "hunter.buffer_size"))
	setting := CountSetting{Key: "pcap_buffer_size", Default: 16 * 1024 * 1024, Signed: true}
	value, err := setting.Resolve(v, nil)
	require.NoError(t, err)
	require.Equal(t, setting.Default, value)
}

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

func TestSelectedNativeSettingPreservesFileTypesAndPresence(t *testing.T) {
	for _, raw := range []string{"true", "1.5", "0", "[a, b]"} {
		t.Run(raw, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader("sample:\n  inventory:\n    max_entries: "+raw)))
			expected := v.Get("sample.inventory.max_entries")
			flags := pflag.NewFlagSet("fixture", pflag.ContinueOnError)
			flags.Int("limit", 42, "")
			require.NoError(t, v.BindPFlag("sample.inventory.max_entries", flags.Lookup("limit")))
			require.NoError(t, flags.Set("limit", "99"))
			value, present, err := SelectedNativeSetting(v, "sample.inventory.max_entries")
			require.NoError(t, err)
			require.True(t, present)
			require.Equal(t, expected, value)
			_, present, err = SelectedNativeSetting(v, "sample.inventory.absent")
			require.NoError(t, err)
			require.False(t, present)
		})
	}
	for _, text := range []string{"sample: null", "sample: []", "sample: false", "sample:\n  inventory: null", "sample:\n  inventory: []", "sample:\n  inventory:\n    max_entries: null"} {
		t.Run(text, func(t *testing.T) {
			v := viper.New()
			path := filepath.Join(t.TempDir(), "selected.yaml")
			require.NoError(t, os.WriteFile(path, []byte(text), 0600))
			require.NoError(t, LoadConfigFile(v, path))
			_, present, err := SelectedNativeSetting(v, "sample.inventory.max_entries")
			require.True(t, present)
			require.Error(t, err)
		})
	}
}

//go:build all || hunter || processor || tap || cli || tui

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestRootConfigFailurePropagates(t *testing.T) {
	originalFile := cfgFile
	t.Cleanup(func() {
		cfgFile = originalFile
		viper.Reset()
	})
	for _, kind := range []string{"missing", "malformed"} {
		t.Run(kind, func(t *testing.T) {
			viper.Reset()
			cfgFile = filepath.Join(t.TempDir(), "selected.yaml")
			if kind == "malformed" {
				require.NoError(t, os.WriteFile(cfgFile, []byte("invalid: [\n"), 0600))
			}
			// Every variant must return selected-file errors through the same
			// persistent hook inherited by a runnable child.
			require.NotNil(t, rootCmd.PersistentPreRunE)
			err := rootCmd.PersistentPreRunE(&cobra.Command{Use: "probe"}, nil)
			require.ErrorContains(t, err, cfgFile)
		})
	}
}

func TestRootConfigPreservesDefaultsAndEnvironment(t *testing.T) {
	originalFile := cfgFile
	t.Cleanup(func() {
		cfgFile = originalFile
		viper.Reset()
	})
	for _, test := range []struct {
		name, config, environment string
		want                      int
	}{
		{name: "default", config: "probe: true\n", want: 200},
		{name: "file", config: "pcap_timeout_ms: 350\n", want: 350},
		{name: "environment", config: "pcap_timeout_ms: 350\n", environment: "450", want: 450},
	} {
		t.Run(test.name, func(t *testing.T) {
			viper.Reset()
			t.Setenv("PCAP_TIMEOUT_MS", test.environment)
			cfgFile = filepath.Join(t.TempDir(), "selected.yaml")
			require.NoError(t, os.WriteFile(cfgFile, []byte(test.config), 0600))
			require.NoError(t, rootCmd.PersistentPreRunE(&cobra.Command{Use: "probe"}, nil))
			require.Equal(t, test.want, viper.GetInt("pcap_timeout_ms"))
		})
	}
}

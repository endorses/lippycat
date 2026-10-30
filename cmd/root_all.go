//go:build all

package cmd

import (
	"fmt"
	"os"

	"github.com/endorses/lippycat/cmd/hunt"
	"github.com/endorses/lippycat/cmd/list"
	"github.com/endorses/lippycat/cmd/migrate"
	"github.com/endorses/lippycat/cmd/process"
	"github.com/endorses/lippycat/cmd/rm"
	"github.com/endorses/lippycat/cmd/set"
	"github.com/endorses/lippycat/cmd/show"
	"github.com/endorses/lippycat/cmd/sniff"
	"github.com/endorses/lippycat/cmd/tap"
	"github.com/endorses/lippycat/cmd/watch"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/version"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var cfgFile string

var rootCmd = &cobra.Command{
	Use:     "lc",
	Short:   "lippycat sniffs for you",
	Long:    fmt.Sprintf("lippycat %s - Network traffic sniffer and analyzer\n\n%s", version.GetVersion(), "https://🫦🐱.ws"),
	Version: version.GetFullVersion(),
}

func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

func addSubCommandPalattes() {
	rootCmd.AddCommand(migrate.MigrateCmd)
	rootCmd.AddCommand(sniff.SniffCmd)
	rootCmd.AddCommand(watch.WatchCmd)
	rootCmd.AddCommand(list.ListCmd)
	rootCmd.AddCommand(show.ShowCmd)
	rootCmd.AddCommand(set.SetCmd)
	rootCmd.AddCommand(rm.RmCmd)
	rootCmd.AddCommand(hunt.HuntCmd)
	rootCmd.AddCommand(process.ProcessCmd)
	rootCmd.AddCommand(tap.TapCmd)
}

func init() {
	// Initialize structured logging
	logger.Initialize()

	addSubCommandPalattes()
	cmdutil.InstallConfigLoader(rootCmd, initConfig)

	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "config file (default: effective user's ~/.config/lippycat/config.yaml)")

	rootCmd.Flags().BoolP("toggle", "t", false, "Help message for toggle")
}

func initConfig() error {
	viper.AutomaticEnv()

	// Set defaults for capture configuration.
	viper.SetDefault("pcap_timeout_ms", 200)

	if err := cmdutil.LoadConfigFile(viper.GetViper(), cfgFile); err != nil {
		return err
	}
	if path := viper.ConfigFileUsed(); path != "" {
		logger.Debug("using config file", "path", path)
	}
	return nil
}

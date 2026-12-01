//go:build hunter || all

package hunt

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var eventSpoolBytesSetting = hunterconfig.EventSpoolBytesSetting

// pflag's outer error normally repeats the rejected spelling. Keep the typed,
// key-only diagnostic while preserving other Cobra/security flag behavior.
func installHunterSpoolSizeFlagErrors(cmd *cobra.Command) {
	cmdutil.InstallUint64CountFlagErrors(cmd)
}

func bindHunterEventSpoolMaxBytes(v *viper.Viper, flags *pflag.FlagSet) error {
	if flags != nil && flags.Lookup(eventSpoolBytesSetting.Flag) != nil {
		if err := v.BindPFlag(eventSpoolBytesSetting.Key, flags.Lookup(eventSpoolBytesSetting.Flag)); err != nil {
			return fmt.Errorf("bind hunter event spool byte flag: %w", err)
		}
	}
	if err := v.BindEnv(eventSpoolBytesSetting.Key, eventSpoolBytesSetting.Environment); err != nil {
		return fmt.Errorf("bind hunter event spool byte environment: %w", err)
	}
	return nil
}

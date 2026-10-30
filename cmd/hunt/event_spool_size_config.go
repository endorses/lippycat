//go:build hunter || all

package hunt

import (
	"errors"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var eventSpoolBytesSetting = cmdutil.Uint64Setting{
	Key:         "hunter.events.spool.max_bytes",
	Flag:        "event-spool-max-bytes",
	Environment: "LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_BYTES",
	Default:     1 << 30,
}

// pflag's outer error normally repeats the rejected spelling. Keep the typed,
// key-only diagnostic while preserving other Cobra/security flag behavior.
func installHunterSpoolSizeFlagErrors(cmd *cobra.Command) {
	previous := cmd.FlagErrorFunc()
	cmd.SetFlagErrorFunc(func(command *cobra.Command, err error) error {
		var countError *cmdutil.Uint64CountError
		if errors.As(err, &countError) {
			return countError
		}
		return previous(command, err)
	})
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

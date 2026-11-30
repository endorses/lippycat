package radiusconfig

import (
	"context"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type preparedKey struct{}

type preparedConfig struct {
	command *cobra.Command
	config  *Config
}

// Prepare checks the complete ordinary RADIUS configuration for this execution
// so its runtime can use the same ports, criteria and limits after startup.
func Prepare(cmd *cobra.Command, v *viper.Viper) error {
	candidate := candidateFor(cmd)
	if candidate != nil {
		candidate.config = nil
	}
	config, err := Resolve(cmd, v)
	if err != nil {
		return err
	}
	if candidate == nil {
		candidate = &preparedConfig{command: cmd}
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		cmd.SetContext(context.WithValue(ctx, preparedKey{}, candidate))
	}
	candidate.config = &config
	return nil
}

// ClearPrepared discards a candidate when a later startup check fails.
func ClearPrepared(cmd *cobra.Command) {
	if candidate := candidateFor(cmd); candidate != nil {
		candidate.config = nil
	}
}

// ResolvePrepared takes the checked candidate once. Direct runtime entry can
// resolve current settings without the Cobra pre-run hook.
func ResolvePrepared(cmd *cobra.Command, v *viper.Viper) (Config, error) {
	if candidate := candidateFor(cmd); candidate != nil && candidate.config != nil {
		config := *candidate.config
		candidate.config = nil
		return config, nil
	}
	return Resolve(cmd, v)
}

func candidateFor(cmd *cobra.Command) *preparedConfig {
	if ctx := cmd.Context(); ctx != nil {
		if candidate, ok := ctx.Value(preparedKey{}).(*preparedConfig); ok && candidate.command == cmd {
			return candidate
		}
	}
	return nil
}

//go:build tap || all

package tap

import (
	"context"

	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type tapAutoRotateConfigKey struct{}

func prepareTapAutoRotate(cmd *cobra.Command) error {
	config, err := resolveTapAutoRotateForCommand(cmd)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapAutoRotateConfigKey{}, config))
	return nil
}

func tapAutoRotateCommandConfig(cmd *cobra.Command) (*processor.AutoRotateConfig, error) {
	if ctx := cmd.Context(); ctx != nil {
		if config, prepared := ctx.Value(tapAutoRotateConfigKey{}).(*processor.AutoRotateConfig); prepared {
			if config == nil {
				return nil, nil
			}
			resolved := *config
			return &resolved, nil
		}
	}
	return resolveTapAutoRotateForCommand(cmd)
}

func resolveTapAutoRotateForCommand(cmd *cobra.Command) (*processor.AutoRotateConfig, error) {
	defaultEnabled := false
	switch cmd.Name() {
	case "dns", "http", "tls", "email":
		defaultEnabled = true
	}
	return resolveTapAutoRotateConfig(viper.GetViper(), filterStoreFlags, defaultEnabled)
}

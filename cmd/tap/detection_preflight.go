//go:build tap || all

package tap

import (
	"context"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var tapDetectionSetting = cmdutil.BoolSetting{
	Key: "tap.enable_detection", Flag: "detect",
	Environment: "LIPPYCAT_TAP_ENABLE_DETECTION", EnvironmentPrefix: "LIPPYCAT", Default: true,
}

type tapDetectionConfigKey struct{}

func prepareTapDetection(cmd *cobra.Command) error {
	enabled, err := tapDetectionSetting.Resolve(viper.GetViper(), filterStoreFlags)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapDetectionConfigKey{}, enabled))
	return nil
}

func tapDetectionCommandConfig(cmd *cobra.Command) (bool, error) {
	if ctx := cmd.Context(); ctx != nil {
		if enabled, prepared := ctx.Value(tapDetectionConfigKey{}).(bool); prepared {
			return enabled, nil
		}
	}
	return tapDetectionSetting.Resolve(viper.GetViper(), filterStoreFlags)
}

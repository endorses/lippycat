//go:build hunter || all

package hunt

import (
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

func resolveGPUConfig(v *viper.Viper, flags *pflag.FlagSet) (GPUConfig, bool, error) {
	config, explicit, err := cmdutil.ResolveGPUSelection(v, flags, "hunter")
	return GPUConfig(config), explicit, err
}

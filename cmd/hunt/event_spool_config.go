//go:build hunter || all

package hunt

import (
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const (
	eventSpoolMaxAgeKey         = hunterconfig.EventSpoolMaxAgeKey
	eventSpoolMaxAgeEnvironment = hunterconfig.EventSpoolMaxAgeEnvironment
	defaultEventSpoolMaxAge     = hunterconfig.DefaultEventSpoolMaxAge
)

func bindHunterEventSpoolMaxAge(v *viper.Viper, flags *pflag.FlagSet) error {
	return hunterconfig.HunterEventSpoolAge.Bind(v, flags)
}

func resolveHunterEventSpoolMaxAge(v *viper.Viper, flags *pflag.FlagSet) (time.Duration, error) {
	value, _, err := hunterconfig.ResolveEventSpoolMaxAge(v, flags)
	return value, err
}

func parseHunterEventSpoolMaxAge(text string) (time.Duration, error) {
	return hunterconfig.ParseEventSpoolMaxAge(text)
}

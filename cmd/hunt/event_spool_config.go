//go:build hunter || all

package hunt

import (
	"fmt"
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
	flag := flags.Lookup("event-spool-max-age")
	if flag != nil {
		if _, wrapped := flag.Value.(*eventSpoolAgeFlag); !wrapped {
			flag.Value = &eventSpoolAgeFlag{Value: flag.Value}
		}
	}
	if err := v.BindPFlag(eventSpoolMaxAgeKey, flag); err != nil {
		return fmt.Errorf("bind hunter event spool age flag: %w", err)
	}
	if err := v.BindEnv(eventSpoolMaxAgeKey, eventSpoolMaxAgeEnvironment); err != nil {
		return fmt.Errorf("bind hunter event spool age environment: %w", err)
	}
	return nil
}

func resolveHunterEventSpoolMaxAge(v *viper.Viper, flags *pflag.FlagSet) (time.Duration, error) {
	value, _, err := hunterconfig.ResolveEventSpoolMaxAge(v, flags)
	return value, err
}

func parseHunterEventSpoolMaxAge(text string) (time.Duration, error) {
	return hunterconfig.ParseEventSpoolMaxAge(text)
}

// Embedding preserves the existing duration Type, String and help behavior;
// binding repeatedly never adds another wrapper.
type eventSpoolAgeFlag struct{ pflag.Value }

func (f *eventSpoolAgeFlag) Set(text string) error {
	if _, err := parseHunterEventSpoolMaxAge(text); err != nil {
		return err
	}
	return f.Value.Set(text)
}

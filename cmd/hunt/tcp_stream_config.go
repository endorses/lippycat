//go:build hunter || all

package hunt

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const hunterSIPIdleKey = "voip.tcp_sip_idle_timeout"
const hunterSIPIdleEnvironment = "LIPPYCAT_VOIP_TCP_SIP_IDLE_TIMEOUT"
const hunterSIPIdleFlag = "tcp-sip-idle-timeout"

var hunterMaxStreams = cmdutil.CountSetting{Key: "voip.max_streams", Flag: "tcp-max-streams", Environment: "LIPPYCAT_VOIP_MAX_STREAMS", EnvironmentPrefix: "LIPPYCAT"}
var errHunterMaxStreams = errors.New("voip.max_streams (--tcp-max-streams) must be an unsigned decimal integer within the platform int range; positive values may reject new TCP SIP streams")

func registerHunterMaxStreams(cmd *cobra.Command) {
	cmdutil.RegisterCountFlag(cmd.Flags(), &hunterTCPMaxStreams, hunterMaxStreams, "", "Maximum active buffered TCP SIP connections, both directions per slot (0 = unlimited)")
	previous := cmd.FlagErrorFunc()
	cmd.SetFlagErrorFunc(func(command *cobra.Command, err error) error {
		var invalid *pflag.InvalidValueError
		if errors.As(err, &invalid) && invalid.GetFlag().Name == hunterMaxStreams.Flag {
			return errHunterMaxStreams
		}
		return previous(command, err)
	})
}

func resolveHunterMaxStreams(v *viper.Viper, flags *pflag.FlagSet) (int, error) {
	// Root AutomaticEnv uses literal dots by default. Confine this lookup to
	// LIPPYCAT_VOIP_MAX_STREAMS without changing other roles' environment rules.
	lookup := *v
	lookup.SetEnvPrefix(hunterMaxStreams.EnvironmentPrefix)
	lookup.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	limit, source, err := hunterMaxStreams.ResolveWithSource(&lookup, flags)
	if err != nil {
		return 0, errHunterMaxStreams
	}
	if source != cmdutil.SourceFlag && source != cmdutil.SourceEnvironment {
		// Only the original owner knows about nulls in the selected file.
		// A scalar voip parent can also look like an omitted nested count.
		if cmdutil.SelectedConfigExplicitlyNull(v, hunterMaxStreams.Key) {
			return 0, errHunterMaxStreams
		}
		if _, _, err := cmdutil.SelectedNativeSetting(&lookup, hunterMaxStreams.Key); err != nil {
			return 0, errHunterMaxStreams
		}
	}
	return limit, nil
}

func bindHunterSIPIdleTimeout(v *viper.Viper, flags *pflag.FlagSet) error {
	flag := flags.Lookup(hunterSIPIdleFlag)
	if flag != nil {
		if _, wrapped := flag.Value.(*hunterSIPIdleValue); !wrapped {
			flag.Value = &hunterSIPIdleValue{Value: flag.Value}
		}
		// pflag recognizes zero-duration defaults by concrete built-in type.
		// The equivalent zero spelling keeps help clean for this checked wrapper.
		if flag.DefValue == "0s" {
			flag.DefValue = "0"
		}
	}
	if err := v.BindPFlag(hunterSIPIdleKey, flag); err != nil {
		return fmt.Errorf("bind SIP TCP idle timeout: %w", err)
	}
	if err := v.BindEnv(hunterSIPIdleKey, hunterSIPIdleEnvironment); err != nil {
		return fmt.Errorf("bind SIP TCP idle environment: %w", err)
	}
	return nil
}

func resolveHunterSIPIdleTimeout(v *viper.Viper, flags *pflag.FlagSet) (time.Duration, error) {
	var raw any
	if flags != nil && flags.Lookup(hunterSIPIdleFlag) != nil && flags.Changed(hunterSIPIdleFlag) {
		raw = flags.Lookup(hunterSIPIdleFlag).Value.String()
	} else if value, present := os.LookupEnv(hunterSIPIdleEnvironment); present {
		raw = value
	} else {
		if cmdutil.SelectedConfigExplicitlyNull(v, hunterSIPIdleKey) {
			return 0, invalidHunterSIPIdleTimeout()
		}
		if v.InConfig("voip") {
			// Read the native leaf before the duration flag's default can mask
			// nulls or coerce file types, including malformed parent sections.
			section, ok := v.Get("voip").(map[string]any)
			if !ok {
				return 0, invalidHunterSIPIdleTimeout()
			}
			var present bool
			raw, present = section["tcp_sip_idle_timeout"]
			if present && raw == nil {
				return 0, invalidHunterSIPIdleTimeout()
			}
		} else {
			raw = v.Get(hunterSIPIdleKey)
		}
	}
	var duration time.Duration
	if raw != nil {
		switch value := raw.(type) {
		case string:
			var err error
			duration, err = parseHunterEventSpoolMaxAge(value)
			if err != nil {
				return 0, invalidHunterSIPIdleTimeout()
			}
		case time.Duration:
			duration = value
		default:
			// Native integer zero is the existing default sentinel. Nonzero
			// file numbers lack units; floats and booleans are never durations.
			number := reflect.ValueOf(value)
			switch number.Kind() {
			case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
				if number.Int() != 0 {
					return 0, invalidHunterSIPIdleTimeout()
				}
			case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
				if number.Uint() != 0 {
					return 0, invalidHunterSIPIdleTimeout()
				}
			default:
				return 0, invalidHunterSIPIdleTimeout()
			}
		}
	}
	if duration < 0 {
		return 0, invalidHunterSIPIdleTimeout()
	}
	if duration == 0 {
		return voip.DefaultTCPSIPIdleTimeout, nil
	}
	return duration, nil
}

type hunterSIPIdleValue struct{ pflag.Value }

func (v *hunterSIPIdleValue) Set(text string) error {
	if _, err := parseHunterEventSpoolMaxAge(text); err != nil {
		return invalidHunterSIPIdleTimeout()
	}
	return v.Value.Set(text)
}

func invalidHunterSIPIdleTimeout() error {
	return fmt.Errorf("%s (--%s) must be a non-negative Go duration representable above zero, or zero for the 120s default", hunterSIPIdleKey, hunterSIPIdleFlag)
}

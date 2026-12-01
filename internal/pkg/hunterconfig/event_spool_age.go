package hunterconfig

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const (
	EventSpoolMaxAgeKey         = "hunter.events.spool.max_age"
	EventSpoolMaxAgeEnvironment = "LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_AGE"
	DefaultEventSpoolMaxAge     = 24 * time.Hour
)

type eventSpoolAgeSetting struct {
	key, environment string
}

var (
	HunterEventSpoolAge = eventSpoolAgeSetting{EventSpoolMaxAgeKey, EventSpoolMaxAgeEnvironment}
	TapEventSpoolAge    = eventSpoolAgeSetting{"tap.events.spool.max_age", "LIPPYCAT_TAP_EVENTS_SPOOL_MAX_AGE"}
)

func (s eventSpoolAgeSetting) invalid() error {
	return fmt.Errorf("%s must be a non-negative Go duration representable above zero, or an explicit zero (unlimited)", s.key)
}

// Bind retains the duration flag's type and help while checking its original text.
func (s eventSpoolAgeSetting) Bind(v *viper.Viper, flags *pflag.FlagSet) error {
	flag := flags.Lookup("event-spool-max-age")
	if flag != nil {
		if _, wrapped := flag.Value.(*eventSpoolAgeFlag); !wrapped {
			flag.Value = &eventSpoolAgeFlag{Value: flag.Value, setting: s}
		}
	}
	if err := v.BindPFlag(s.key, flag); err != nil {
		return fmt.Errorf("bind %s flag: %w", s.key, err)
	}
	if err := v.BindEnv(s.key, s.environment); err != nil {
		return fmt.Errorf("bind %s environment: %w", s.key, err)
	}
	return nil
}

type eventSpoolAgeFlag struct {
	pflag.Value
	setting eventSpoolAgeSetting
}

func (f *eventSpoolAgeFlag) Set(text string) error {
	if _, err := f.setting.parse(text); err != nil {
		return err
	}
	return f.Value.Set(text)
}

// ResolveEventSpoolMaxAge selects the configured retention age and its source.
func ResolveEventSpoolMaxAge(v *viper.Viper, flags *pflag.FlagSet) (time.Duration, cmdutil.SettingSource, error) {
	return HunterEventSpoolAge.Resolve(v, flags)
}

func (s eventSpoolAgeSetting) Resolve(v *viper.Viper, flags *pflag.FlagSet) (time.Duration, cmdutil.SettingSource, error) {
	source := cmdutil.SourceDefault
	var raw any
	if flags != nil && flags.Lookup("event-spool-max-age") != nil && flags.Changed("event-spool-max-age") {
		raw = flags.Lookup("event-spool-max-age").Value.String()
		source = cmdutil.SourceFlag
	} else if value, present := os.LookupEnv(s.environment); present {
		raw = value
		source = cmdutil.SourceEnvironment
	} else {
		if cmdutil.SelectedConfigExplicitlyNull(v, s.key) {
			return 0, cmdutil.SourceViper, s.invalid()
		}
		// Direct Viper readers can retain a null leaf in its containing map
		// even when the bound duration flag's default masks Get(key).
		lookup := *v
		lookup.SetEnvPrefix("LIPPYCAT")
		lookup.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
		if section, ok := lookup.Get(strings.TrimSuffix(s.key, ".max_age")).(map[string]any); ok {
			if value, present := section["max_age"]; present && value == nil {
				return 0, cmdutil.SourceViper, s.invalid()
			}
		}
		raw = lookup.Get(s.key)
		if raw == nil {
			return DefaultEventSpoolMaxAge, source, nil
		}
		if lookup.IsSet(s.key) {
			source = cmdutil.SourceViper
		}
	}
	duration, err := s.duration(raw)
	return duration, source, err
}

// nonNegativeDuration accepts a Go duration or native integer zero. Nonzero
// counts need units and sub-nanosecond requests must not turn into a sentinel.
func nonNegativeDuration(raw any) (time.Duration, error) {
	return HunterEventSpoolAge.duration(raw)
}

func (s eventSpoolAgeSetting) duration(raw any) (time.Duration, error) {
	switch value := raw.(type) {
	case string:
		return s.parse(value)
	case time.Duration:
		if value >= 0 {
			return value, nil
		}
	default:
		// YAML integer zero is the unlimited sentinel. Other bare numbers
		// lack duration units, and floats and booleans are invalid.
		number := reflect.ValueOf(raw)
		switch number.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			if number.Int() == 0 {
				return 0, nil
			}
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			if number.Uint() == 0 {
				return 0, nil
			}
		}
	}
	return 0, s.invalid()
}

// ParseEventSpoolMaxAge validates the original text before a duration flag can
// normalize a negative or positive sub-nanosecond duration to unlimited zero.
func ParseEventSpoolMaxAge(text string) (time.Duration, error) {
	return HunterEventSpoolAge.parse(text)
}

func (s eventSpoolAgeSetting) parse(text string) (time.Duration, error) {
	if strings.HasPrefix(text, "-") {
		return 0, s.invalid()
	}
	value, err := time.ParseDuration(text)
	if err != nil || value < 0 || value == 0 && strings.IndexFunc(text, func(r rune) bool { return r >= '1' && r <= '9' }) >= 0 {
		return 0, s.invalid()
	}
	return value, nil
}

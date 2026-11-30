package hunterconfig

import (
	"errors"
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

var errEventSpoolMaxAge = errors.New("hunter.events.spool.max_age must be a non-negative Go duration representable above zero, or an explicit zero (unlimited)")

// ResolveEventSpoolMaxAge selects the configured retention age and its source.
func ResolveEventSpoolMaxAge(v *viper.Viper, flags *pflag.FlagSet) (time.Duration, cmdutil.SettingSource, error) {
	source := cmdutil.SourceDefault
	var raw any
	if flags != nil && flags.Lookup("event-spool-max-age") != nil && flags.Changed("event-spool-max-age") {
		raw = flags.Lookup("event-spool-max-age").Value.String()
		source = cmdutil.SourceFlag
	} else if value, present := os.LookupEnv(EventSpoolMaxAgeEnvironment); present {
		raw = value
		source = cmdutil.SourceEnvironment
	} else {
		if cmdutil.SelectedConfigExplicitlyNull(v, EventSpoolMaxAgeKey) {
			return 0, cmdutil.SourceViper, errEventSpoolMaxAge
		}
		// Direct Viper readers can retain a null leaf in its containing map
		// even when the bound duration flag's default masks Get(key).
		if section, ok := v.Get("hunter.events.spool").(map[string]any); ok {
			if value, present := section["max_age"]; present && value == nil {
				return 0, cmdutil.SourceViper, errEventSpoolMaxAge
			}
		}
		raw = v.Get(EventSpoolMaxAgeKey)
		if raw == nil {
			return DefaultEventSpoolMaxAge, source, nil
		}
		if v.IsSet(EventSpoolMaxAgeKey) {
			source = cmdutil.SourceViper
		}
	}
	duration, err := nonNegativeDuration(raw)
	return duration, source, err
}

// nonNegativeDuration accepts a Go duration or native integer zero. Nonzero
// counts need units and sub-nanosecond requests must not turn into a sentinel.
func nonNegativeDuration(raw any) (time.Duration, error) {
	switch value := raw.(type) {
	case string:
		age, err := ParseEventSpoolMaxAge(value)
		return age, err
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
	return 0, errEventSpoolMaxAge
}

// ParseEventSpoolMaxAge validates the original text before a duration flag can
// normalize a negative or positive sub-nanosecond duration to unlimited zero.
func ParseEventSpoolMaxAge(text string) (time.Duration, error) {
	if strings.HasPrefix(text, "-") {
		return 0, errEventSpoolMaxAge
	}
	value, err := time.ParseDuration(text)
	if err != nil || value < 0 || value == 0 && strings.IndexFunc(text, func(r rune) bool { return r >= '1' && r <= '9' }) >= 0 {
		return 0, errEventSpoolMaxAge
	}
	return value, nil
}

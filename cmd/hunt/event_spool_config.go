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
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const (
	eventSpoolMaxAgeKey         = "hunter.events.spool.max_age"
	eventSpoolMaxAgeEnvironment = "LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_AGE"
	defaultEventSpoolMaxAge     = 24 * time.Hour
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
	var raw any
	if flags != nil && flags.Lookup("event-spool-max-age") != nil && flags.Changed("event-spool-max-age") {
		raw = flags.Lookup("event-spool-max-age").Value.String()
	} else if value, present := os.LookupEnv(eventSpoolMaxAgeEnvironment); present {
		raw = value
	} else {
		if cmdutil.SelectedConfigExplicitlyNull(v, eventSpoolMaxAgeKey) {
			return 0, invalidEventSpoolMaxAge()
		}
		// Direct Viper readers also retain a null leaf in its containing map,
		// even when the bound duration flag's default masks Get(key).
		if section, ok := v.Get("hunter.events.spool").(map[string]any); ok {
			if value, present := section["max_age"]; present && value == nil {
				return 0, invalidEventSpoolMaxAge()
			}
		}
		raw = v.Get(eventSpoolMaxAgeKey)
		if raw == nil {
			return defaultEventSpoolMaxAge, nil
		}
	}
	var value time.Duration
	switch raw := raw.(type) {
	case time.Duration:
		value = raw
	case string:
		var err error
		value, err = parseHunterEventSpoolMaxAge(raw)
		if err != nil {
			return 0, invalidEventSpoolMaxAge()
		}
	default:
		// YAML integer zero is the documented unlimited sentinel. Other bare
		// numbers do not carry duration units; floats and booleans are invalid.
		number := reflect.ValueOf(raw)
		switch number.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			if number.Int() != 0 {
				return 0, invalidEventSpoolMaxAge()
			}
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			if number.Uint() != 0 {
				return 0, invalidEventSpoolMaxAge()
			}
		default:
			return 0, invalidEventSpoolMaxAge()
		}
	}
	if value < 0 {
		return 0, invalidEventSpoolMaxAge()
	}
	return value, nil
}

// Validate text before DurationVar normalizes it. Otherwise a nonzero
// sub-nanosecond value (including a negative one) can become the unlimited zero
// sentinel. Go duration units contain no digits, so any nonzero digit in a
// successfully parsed zero duration distinguishes it from a true zero spelling.
func parseHunterEventSpoolMaxAge(text string) (time.Duration, error) {
	if strings.HasPrefix(text, "-") {
		return 0, invalidEventSpoolMaxAge()
	}
	value, err := time.ParseDuration(text)
	if err != nil || value < 0 || value == 0 && strings.IndexFunc(text, func(r rune) bool { return r >= '1' && r <= '9' }) >= 0 {
		return 0, invalidEventSpoolMaxAge()
	}
	return value, nil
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

func invalidEventSpoolMaxAge() error {
	return errors.New("hunter.events.spool.max_age must be a non-negative Go duration representable above zero, or an explicit zero (unlimited)")
}

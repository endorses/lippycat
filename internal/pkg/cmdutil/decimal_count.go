package cmdutil

import (
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// CountSetting resolves a decimal integer from explicit CLI, documented
// environment, configuration, then defaults. Signed is reserved for settings
// with an established negative sentinel; ordinary resource counts are unsigned.
type CountSetting struct {
	Key, Flag, Environment string
	Default                int
	Signed                 bool
}

func (s CountSetting) Resolve(v *viper.Viper, flags *pflag.FlagSet) (int, error) {
	var raw any
	if flags != nil && flags.Lookup(s.Flag) != nil && flags.Changed(s.Flag) {
		raw = flags.Lookup(s.Flag).Value.String()
	} else if env, found := os.LookupEnv(s.Environment); s.Environment != "" && found {
		raw = env
	} else {
		if SelectedConfigExplicitlyNull(v, s.Key) {
			return 0, s.invalid()
		}
		// Viper treats a null leaf as missing, even when a bound flag has a
		// default. Inspect a nested setting's containing object first.
		path := strings.Split(s.Key, ".")
		if len(path) > 1 {
			if section, ok := v.Get(strings.Join(path[:len(path)-1], ".")).(map[string]any); ok {
				if value, present := section[path[len(path)-1]]; present && value == nil {
					return 0, s.invalid()
				}
			}
		}
		raw = v.Get(s.Key)
		if raw == nil {
			return s.Default, nil
		}
	}
	value, err := parseDecimalCount(raw, s.Signed)
	if err != nil {
		return 0, s.invalid()
	}
	return value, nil
}

func (s CountSetting) invalid() error {
	if s.Signed {
		return fmt.Errorf("%s must be a decimal integer within the platform int range", s.Key)
	}
	return fmt.Errorf("%s must be an unsigned decimal integer within the platform int range", s.Key)
}

func parseDecimalCount(raw any, signed bool) (int, error) {
	var text string
	if value, ok := raw.(string); ok {
		text = value
	} else if raw != nil {
		value := reflect.ValueOf(raw)
		switch value.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			text = strconv.FormatInt(value.Int(), 10)
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			text = strconv.FormatUint(value.Uint(), 10)
		}
	}
	if text == "" {
		return 0, fmt.Errorf("decimal integer required")
	}
	digits := text
	if signed && (digits[0] == '-' || digits[0] == '+') {
		digits = digits[1:]
	}
	if digits == "" || strings.IndexFunc(digits, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return 0, fmt.Errorf("decimal digits required")
	}
	value, err := strconv.ParseInt(text, 10, strconv.IntSize)
	return int(value), err
}

// RegisterCountFlag preserves the familiar int flag/help surface while checking
// the original CLI spelling before pflag can normalize away signs or prefixes.
func RegisterCountFlag(flags *pflag.FlagSet, target *int, setting CountSetting, shorthand, usage string) {
	*target = setting.Default
	flags.VarP(&decimalCountFlag{target: target, setting: setting}, setting.Flag, shorthand, usage)
}

type decimalCountFlag struct {
	target  *int
	setting CountSetting
}

func (f *decimalCountFlag) String() string { return strconv.Itoa(*f.target) }
func (f *decimalCountFlag) Type() string   { return "int" }
func (f *decimalCountFlag) Set(text string) error {
	value, err := parseDecimalCount(text, f.setting.Signed)
	if err != nil {
		return f.setting.invalid()
	}
	*f.target = value
	return nil
}

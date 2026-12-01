package cmdutil

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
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
	EnvironmentPrefix      string
}

func (s CountSetting) Resolve(v *viper.Viper, flags *pflag.FlagSet) (int, error) {
	value, _, err := s.ResolveWithSource(v, flags)
	return value, err
}

// ResolveWithSource resolves the same semantic value and precedence as Resolve.
// SourceViper preserves uncertainty for programmatic Viper defaults/overrides.
func (s CountSetting) ResolveWithSource(v *viper.Viper, flags *pflag.FlagSet) (int, SettingSource, error) {
	lookup := canonicalEnvironmentLookup(v, s.EnvironmentPrefix)
	source := fallbackSettingSource(lookup, s.Key)
	var raw any
	if flags != nil && flags.Lookup(s.Flag) != nil && flags.Changed(s.Flag) {
		source = SourceFlag
		raw = flags.Lookup(s.Flag).Value.String()
	} else if env, found := os.LookupEnv(s.Environment); s.Environment != "" && found {
		source = SourceEnvironment
		raw = env
	} else {
		if SelectedConfigExplicitlyNull(v, s.Key) {
			return 0, source, s.invalid()
		}
		// Viper treats a null leaf as missing, even when a bound flag has a
		// default. Inspect a nested setting's containing object first.
		path := strings.Split(s.Key, ".")
		if len(path) > 1 {
			if section, ok := lookup.Get(strings.Join(path[:len(path)-1], ".")).(map[string]any); ok {
				if value, present := section[path[len(path)-1]]; present && value == nil {
					return 0, source, s.invalid()
				}
			}
		}
		raw = lookup.Get(s.Key)
		if raw == nil {
			return s.Default, SourceDefault, nil
		}
	}
	value, err := s.Parse(raw)
	if err != nil {
		return 0, source, err
	}
	return value, source, nil
}

// Parse validates a count already selected from a configuration source.
func (s CountSetting) Parse(raw any) (int, error) {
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
	value, err := f.setting.Parse(text)
	if err != nil {
		return err
	}
	*f.target = value
	return nil
}

// Uint64Setting resolves a full-width unsigned count using explicit CLI,
// its exact environment variable, selected configuration, then the default.
// Explicit zero is a value and never falls through to a lower-priority source.
type Uint64Setting struct {
	Key, Flag, Environment string
	Default                uint64
	Max                    uint64 // Zero permits the full uint64 range.
	EnvironmentPrefix      string
}

func (s Uint64Setting) Resolve(v *viper.Viper, flags *pflag.FlagSet) (uint64, error) {
	value, _, err := s.ResolveWithSource(v, flags)
	return value, err
}

// ResolveWithSource resolves the same semantic value and precedence as Resolve.
// SourceViper preserves uncertainty for programmatic Viper defaults/overrides.
func (s Uint64Setting) ResolveWithSource(v *viper.Viper, flags *pflag.FlagSet) (uint64, SettingSource, error) {
	lookup := canonicalEnvironmentLookup(v, s.EnvironmentPrefix)
	source := fallbackSettingSource(lookup, s.Key)
	var raw any
	if flags != nil && flags.Lookup(s.Flag) != nil && flags.Changed(s.Flag) {
		source = SourceFlag
		raw = flags.Lookup(s.Flag).Value.String()
	} else if env, found := os.LookupEnv(s.Environment); s.Environment != "" && found {
		source = SourceEnvironment
		raw = env
	} else {
		if SelectedConfigExplicitlyNull(v, s.Key) {
			return 0, source, s.invalid()
		}
		// A nested file value must retain its native type. Reading its root
		// avoids a bound leaf's flag/default masking null or malformed objects,
		// including for callers using ReadConfig directly without our loader.
		parts := strings.Split(strings.ToLower(s.Key), ".")
		if len(parts) > 1 && v.InConfig(parts[0]) {
			value := lookup.Get(parts[0])
			for _, part := range parts[1:] {
				object, ok := value.(map[string]any)
				if !ok {
					return 0, source, s.invalid()
				}
				value, ok = object[part]
				if !ok {
					break
				}
				if value == nil {
					return 0, source, s.invalid()
				}
			}
			if value != nil {
				raw = value
			}
		}
		if raw == nil {
			raw = lookup.Get(s.Key)
		}
		if raw == nil {
			return s.Default, SourceDefault, nil
		}
	}
	value, err := s.parse(raw)
	return value, source, err
}

// Uint64CountError identifies a safe diagnostic without retaining the rejected
// value. CLI callers can unwrap pflag's value-echoing error to this cause.
type Uint64CountError struct {
	key string
	max uint64
}

func (e *Uint64CountError) Error() string {
	if e.max != 0 {
		return fmt.Sprintf("%s must be an unsigned decimal integer no greater than %d", e.key, e.max)
	}
	return e.key + " must be an unsigned decimal integer within the uint64 range"
}

// InstallUint64CountFlagErrors returns the safe setting diagnostic in place of
// pflag's wrapper, which includes the original rejected argument.
func InstallUint64CountFlagErrors(cmd *cobra.Command) {
	previous := cmd.FlagErrorFunc()
	cmd.SetFlagErrorFunc(func(command *cobra.Command, err error) error {
		var countError *Uint64CountError
		if errors.As(err, &countError) {
			return countError
		}
		return previous(command, err)
	})
}

func (s Uint64Setting) invalid() error { return &Uint64CountError{key: s.Key, max: s.Max} }

func (s Uint64Setting) parse(raw any) (uint64, error) {
	value, err := parseDecimalUint64(raw)
	if err != nil || s.Max != 0 && value > s.Max {
		return 0, s.invalid()
	}
	return value, nil
}

func parseDecimalUint64(raw any) (uint64, error) {
	var text string
	if value, ok := raw.(string); ok {
		text = value
	} else if raw != nil {
		value := reflect.ValueOf(raw)
		switch value.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			if value.Int() < 0 {
				return 0, fmt.Errorf("unsigned decimal integer required")
			}
			return uint64(value.Int()), nil
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			return value.Uint(), nil
		}
	}
	if text == "" {
		return 0, fmt.Errorf("unsigned decimal integer required")
	}
	for i := range len(text) {
		if text[i] < '0' || text[i] > '9' {
			return 0, fmt.Errorf("unsigned decimal digits required")
		}
	}
	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("unsigned decimal integer exceeds uint64 range")
	}
	return value, nil
}

// RegisterUint64CountFlag retains pflag's uint64/GetUint64 surface while
// validating the original spelling before signs or prefixes are normalized.
func RegisterUint64CountFlag(flags *pflag.FlagSet, target *uint64, setting Uint64Setting, shorthand, usage string) {
	*target = setting.Default
	flags.VarP(&decimalUint64Flag{target: target, setting: setting}, setting.Flag, shorthand, usage)
}

type decimalUint64Flag struct {
	target  *uint64
	setting Uint64Setting
}

func (f *decimalUint64Flag) String() string { return strconv.FormatUint(*f.target, 10) }
func (f *decimalUint64Flag) Type() string   { return "uint64" }
func (f *decimalUint64Flag) Set(text string) error {
	value, err := f.setting.parse(text)
	if err != nil {
		return err
	}
	*f.target = value
	return nil
}

// WrapUnsignedCountFlag preserves an existing signed integer flag's type and
// storage while enforcing unsigned decimal input and the setting's width.
func WrapUnsignedCountFlag(flag *pflag.Flag, setting Uint64Setting) {
	flag.Value = &unsignedCountFlag{Value: flag.Value, setting: setting}
}

type unsignedCountFlag struct {
	pflag.Value
	setting Uint64Setting
}

func (f *unsignedCountFlag) Set(text string) error {
	value, err := f.setting.parse(text)
	if err != nil {
		return err
	}
	return f.Value.Set(strconv.FormatUint(value, 10))
}

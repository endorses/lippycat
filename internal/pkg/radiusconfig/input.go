package radiusconfig

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

func radiusSettingNames(name string) (key, flag, environment string) {
	leaf := strings.ReplaceAll(name, "-", "_")
	if name == "port" {
		leaf = "ports"
	}
	return "radius." + leaf, "radius-" + name, "LIPPYCAT_RADIUS_" + strings.ToUpper(leaf)
}

// radiusInput selects one uncoerced value. Consult the native selected file
// before programmatic Viper fallback so bound defaults cannot hide nulls.
func radiusInput(v *viper.Viper, flags *pflag.FlagSet, name string, fallback any) (any, cmdutil.SettingSource, error) {
	key, flagName, environment := radiusSettingNames(name)
	var flag *pflag.Flag
	if flags != nil {
		flag = flags.Lookup(flagName)
	}
	if flag != nil && flag.Changed {
		switch flag.Value.Type() {
		case "stringArray":
			value, err := flags.GetStringArray(flagName)
			return value, cmdutil.SourceFlag, err
		case "duration":
			value, err := flags.GetDuration(flagName)
			return value, cmdutil.SourceFlag, err
		default:
			return flag.Value.String(), cmdutil.SourceFlag, nil
		}
	}
	if value, present := os.LookupEnv(environment); present {
		return value, cmdutil.SourceEnvironment, nil
	}
	value, present, err := cmdutil.SelectedNativeSetting(v, key)
	if err != nil {
		return nil, cmdutil.SourceViper, fmt.Errorf("%s must have a non-null value in a configuration object", key)
	}
	if present {
		return value, cmdutil.SourceViper, nil
	}
	if section, ok := v.Get("radius").(map[string]any); ok {
		if raw, present := section[strings.TrimPrefix(key, "radius.")]; present && raw == nil {
			return nil, cmdutil.SourceViper, fmt.Errorf("%s must not be null", key)
		}
	}
	if v.IsSet(key) {
		return v.Get(key), cmdutil.SourceViper, nil
	}
	if flag != nil && flag.Value.Type() != "stringArray" {
		fallback = flag.DefValue
	}
	return fallback, cmdutil.SourceDefault, nil
}

func radiusText(v *viper.Viper, flags *pflag.FlagSet, name string) (string, error) {
	raw, source, err := radiusInput(v, flags, name, nil)
	if err != nil {
		return "", err
	}
	value, ok := raw.(string)
	key, _, _ := radiusSettingNames(name)
	if !ok || strings.ContainsRune(value, 0) {
		return "", fmt.Errorf("%s must be a string without NUL bytes", key)
	}
	if source != cmdutil.SourceDefault && value == "" {
		return "", fmt.Errorf("%s must not be empty when supplied", key)
	}
	return value, nil
}

func radiusDuration(v *viper.Viper, flags *pflag.FlagSet, name string, fallback time.Duration) (time.Duration, cmdutil.SettingSource, error) {
	raw, source, err := radiusInput(v, flags, name, fallback)
	if err != nil {
		return 0, source, err
	}
	var duration time.Duration
	switch value := raw.(type) {
	case time.Duration:
		duration = value
	case string:
		duration, err = time.ParseDuration(value)
	}
	if err != nil || duration <= 0 {
		key, _, _ := radiusSettingNames(name)
		return 0, source, &radiusDurationError{key: key}
	}
	return duration, source, nil
}

func radiusPorts(v *viper.Viper, flags *pflag.FlagSet) ([]uint16, cmdutil.SettingSource, error) {
	raw, source, err := radiusInput(v, flags, "port", defaultPorts)
	if err != nil {
		return nil, source, err
	}
	var values []any
	switch input := raw.(type) {
	case string:
		for _, value := range strings.Split(input, ",") {
			values = append(values, value)
		}
	case []string:
		for _, value := range input {
			values = append(values, value)
		}
	case []any:
		values = input
	default:
		values = []any{raw}
	}
	if len(values) == 0 {
		return nil, source, fmt.Errorf("radius.ports must contain at least one UDP port")
	}
	ports := make([]uint16, 0, len(values))
	for _, value := range values {
		if text, ok := value.(string); ok {
			value = strings.TrimSpace(text)
		}
		port, err := (cmdutil.CountSetting{Key: "radius.ports"}).Parse(value)
		if err != nil || port == 0 || port > 65535 {
			return nil, source, fmt.Errorf("radius.ports entries must be decimal UDP ports between 1 and 65535")
		}
		ports = append(ports, uint16(port))
	}
	return ports, source, nil
}

type radiusDurationError struct{ key string }

func (e *radiusDurationError) Error() string {
	return e.key + " requires a positive duration with units"
}

type radiusDurationFlag struct {
	pflag.Value
	key string
}

func (f *radiusDurationFlag) Set(text string) error {
	if err := f.Value.Set(text); err != nil {
		return &radiusDurationError{key: f.key}
	}
	return nil
}

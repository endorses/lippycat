package cmdutil

import (
	"encoding/csv"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// StringSetting resolves only native strings. Explicit empty strings remain
// selected values; field-specific validation belongs to the caller.
type StringSetting struct {
	Key, Flag, Environment, Default string
	EnvironmentPrefix               string
}

func (s StringSetting) Resolve(v *viper.Viper, flags *pflag.FlagSet) (string, error) {
	value, _, err := s.ResolveWithSource(v, flags)
	return value, err
}

// ResolveWithSource preserves Resolve's selected value and reports its layer.
// Programmatic and file Viper values retain the existing uncertain Viper label.
func (s StringSetting) ResolveWithSource(v *viper.Viper, flags *pflag.FlagSet) (string, SettingSource, error) {
	lookup := canonicalEnvironmentLookup(v, s.EnvironmentPrefix)
	source := fallbackSettingSource(lookup, s.Key)
	var raw any
	if flag := explicitSettingFlag(flags, s.Flag); flag != nil {
		value, err := flags.GetString(s.Flag)
		if err != nil {
			return "", source, s.invalid()
		}
		source = SourceFlag
		raw = value
	} else if text, present := os.LookupEnv(s.Environment); s.Environment != "" && present {
		source = SourceEnvironment
		raw = text
	} else {
		value, present, err := selectedNativeSettingFrom(v, lookup, s.Key)
		if err != nil {
			return "", source, s.invalid()
		}
		if present {
			raw = value
		} else if value := lookup.Get(s.Key); value != nil {
			// Direct/programmatic Viper callers retain their existing fallback.
			raw = value
		} else {
			raw = s.Default
		}
	}
	value, ok := raw.(string)
	if !ok || strings.ContainsRune(value, 0) {
		return "", source, s.invalid()
	}
	return value, source, nil
}

func (s StringSetting) invalid() error {
	return fmt.Errorf("%s must be a string without NUL bytes", s.Key)
}

// StringListSetting resolves an owned ordered string list. File values must be
// native lists, whereas the exact environment variable uses one CSV record.
type StringListSetting struct {
	Key, Flag, Environment string
	Default                []string
	EnvironmentPrefix      string
}

func (s StringListSetting) Resolve(v *viper.Viper, flags *pflag.FlagSet) ([]string, error) {
	value, _, err := s.ResolveWithSource(v, flags)
	return value, err
}

// ResolveWithSource returns an owned list and its selected configuration layer.
func (s StringListSetting) ResolveWithSource(v *viper.Viper, flags *pflag.FlagSet) ([]string, SettingSource, error) {
	lookup := canonicalEnvironmentLookup(v, s.EnvironmentPrefix)
	source := fallbackSettingSource(lookup, s.Key)
	var values []string
	if flag := explicitSettingFlag(flags, s.Flag); flag != nil {
		var value []string
		var err error
		if flag.Value.Type() == "stringArray" {
			value, err = flags.GetStringArray(s.Flag)
		} else {
			value, err = flags.GetStringSlice(s.Flag)
		}
		if err != nil {
			return nil, source, s.invalid()
		}
		source = SourceFlag
		values = value
	} else if text, present := os.LookupEnv(s.Environment); s.Environment != "" && present {
		source = SourceEnvironment
		value, err := parseSingleCSVRecord(text)
		if err != nil {
			return nil, source, s.invalid()
		}
		values = value
	} else {
		raw, present, err := selectedNativeSettingFrom(v, lookup, s.Key)
		if err != nil {
			return nil, source, s.invalid()
		}
		if !present {
			raw = lookup.Get(s.Key)
			if raw == nil {
				values = s.Default
			}
		}
		if present || raw != nil {
			switch value := raw.(type) {
			case []string:
				values = value
			case []any:
				values = make([]string, len(value))
				for i, item := range value {
					text, ok := item.(string)
					if !ok {
						return nil, source, s.invalid()
					}
					values[i] = text
				}
			default:
				return nil, source, s.invalid()
			}
		}
	}
	result := make([]string, len(values))
	for i, value := range values {
		if strings.ContainsRune(value, 0) {
			return nil, source, s.invalid()
		}
		result[i] = value
	}
	return result, source, nil
}

func (s StringListSetting) invalid() error {
	return fmt.Errorf("%s must be a list of strings without NUL bytes (environment: one non-empty CSV record)", s.Key)
}

func explicitSettingFlag(flags *pflag.FlagSet, name string) *pflag.Flag {
	if flags != nil && flags.Lookup(name) != nil && flags.Changed(name) {
		return flags.Lookup(name)
	}
	return nil
}

// Read a loaded file's native leaf before bound leaf defaults can coerce it.
// The existing null snapshot preserves selected root nulls, and parent traversal
// rejects malformed ancestors. No file bytes or rejected values are retained.
func selectedNativeSetting(v *viper.Viper, key string) (any, bool, error) {
	return selectedNativeSettingFrom(v, v, key)
}

func selectedNativeSettingFrom(owner, v *viper.Viper, key string) (any, bool, error) {
	if SelectedConfigExplicitlyNull(owner, key) {
		return nil, true, fmt.Errorf("null configuration setting")
	}
	parts := strings.Split(strings.ToLower(key), ".")
	if len(parts) > 1 && v.InConfig(parts[0]) {
		value := v.Get(parts[0])
		for _, part := range parts[1:] {
			object, ok := value.(map[string]any)
			if !ok {
				return nil, true, fmt.Errorf("configuration ancestor must be an object")
			}
			value, ok = object[part]
			if !ok {
				return nil, false, nil
			}
		}
		return value, true, nil
	}
	if v.InConfig(key) {
		return v.Get(key), true, nil
	}
	return nil, false, nil
}

func parseSingleCSVRecord(text string) ([]string, error) {
	if text == "" || strings.ContainsRune(text, 0) {
		return nil, fmt.Errorf("non-empty CSV record required")
	}
	// encoding/csv ignores blank lines. Reject extra record terminators before
	// parsing so leading/trailing blank records cannot silently disappear.
	quoted := false
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '"':
			if quoted && i+1 < len(text) && text[i+1] == '"' {
				i++
			} else {
				quoted = !quoted
			}
		case '\r':
			if !quoted {
				if i+2 != len(text) || text[i+1] != '\n' {
					return nil, fmt.Errorf("one CSV record required")
				}
				i++
			}
		case '\n':
			if !quoted && i+1 != len(text) {
				return nil, fmt.Errorf("one CSV record required")
			}
		}
	}
	reader := csv.NewReader(strings.NewReader(text))
	reader.FieldsPerRecord = -1
	record, err := reader.Read()
	if err != nil || reader.InputOffset() != int64(len(text)) {
		return nil, fmt.Errorf("one valid CSV record required")
	}
	return record, nil
}

// SelectedNativeSetting returns a selected file's native value and presence,
// rejecting nulls and malformed ancestors before bound defaults can hide them.
// It does not resolve CLI/environment/default precedence or reread the file.
func SelectedNativeSetting(v *viper.Viper, key string) (any, bool, error) {
	return selectedNativeSetting(v, key)
}

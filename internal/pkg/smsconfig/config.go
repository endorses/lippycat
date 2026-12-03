package smsconfig

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// RegisterFlags installs opt-in keyword filtering and bounded assembly defaults.
// Prefixes identify the role, such as hunter.voip.sms or tap.voip.sms.
func RegisterFlags(cmd *cobra.Command, v *viper.Viper, prefix string) error {
	cmd.Flags().StringSlice("sms-keywords", nil, "Keep eligible SMS matching any literal keyword (case-insensitive; disabled when empty)")
	cmd.Flags().String("sms-keywords-file", "", "Read optional SMS keywords from a file, one per line")
	for flag, key := range map[string]string{"sms-keywords": "keywords", "sms-keywords-file": "keywords_file"} {
		if err := v.BindPFlag(prefix+"."+key, cmd.Flags().Lookup(flag)); err != nil {
			return fmt.Errorf("bind SMS flag %s: %w", flag, err)
		}
	}
	// The hunter reports the selected layer. Its typed defaults must remain
	// distinguishable from an explicit file or Set supplying the same value.
	if prefix != "hunter.voip.sms" {
		for key, value := range map[string]any{"max_assemblies": 1024, "max_bytes": 4 << 20, "max_segments": 255, "lifetime": "5m", "max_pending_messages": 4096, "max_pending_bytes": 16 << 20} {
			v.SetDefault(prefix+"."+key, value)
		}
	}
	return nil
}

// ReadConfig resolves a detached SMS candidate, including keyword file contents,
// before capture starts. Optional flags identify changed CLI values, including
// an explicit empty list/path. No new environment aliases or resource limits
// are introduced; omitted settings retain the established defaults.
func ReadConfig(v *viper.Viper, prefix string, flagSets ...*pflag.FlagSet) (smsflow.Config, error) {
	var flags *pflag.FlagSet
	if len(flagSets) > 0 {
		flags = flagSets[0]
	}
	config, filename, err := readInputs(v, prefix, flags, nil)
	if err != nil || v == nil {
		return config, err
	}
	// All scalar/list validation precedes file access. The resulting content,
	// rather than the path, is cached by the command until runtime consumes it.
	if filename != "" {
		keywords, err := sms.LoadKeywordsFromFile(filename)
		if err != nil {
			return config, fmt.Errorf("%s.keywords_file: %w", prefix, err)
		}
		config.Keywords = append(config.Keywords, keywords...)
	}
	normalized := make([]string, 0, len(config.Keywords))
	for _, keyword := range config.Keywords {
		if keyword = strings.TrimSpace(keyword); keyword != "" {
			normalized = append(normalized, strings.Clone(keyword))
		}
	}
	config.Keywords = normalized
	if _, err := sms.NewMatcher(config.Keywords); err != nil {
		return config, fmt.Errorf("%s.keywords: %w", prefix, err)
	}
	return config, nil
}

// Resources contains only SMS configuration that is safe to retain in diagnostics.
// A configured file may contain zero keywords; its contents are resolved at startup.
type Resources struct {
	Assembly                            sms.Config
	MaxPendingMessages, MaxPendingBytes int
	HasInlineKeywords, HasKeywordFile   bool
	Sources                             map[string]cmdutil.SettingSource
}

// ReadResources validates resource limits and configured selector types without
// opening the keyword file or retaining selectors or paths.
func ReadResources(v *viper.Viper, prefix string, flags *pflag.FlagSet) (Resources, error) {
	sources := make(map[string]cmdutil.SettingSource, 6)
	c, filename, err := readInputs(v, prefix, flags, sources)
	if err != nil {
		return Resources{}, err
	}
	hasKeywords := false
	for _, keyword := range c.Keywords {
		if strings.TrimSpace(keyword) != "" {
			hasKeywords = true
			break
		}
	}
	return Resources{Assembly: c.Assembly, MaxPendingMessages: c.MaxPendingMessages, MaxPendingBytes: c.MaxPendingBytes,
		HasInlineKeywords: hasKeywords, HasKeywordFile: filename != "", Sources: sources}, nil
}

func readInputs(v *viper.Viper, prefix string, flags *pflag.FlagSet, sources map[string]cmdutil.SettingSource) (smsflow.Config, string, error) {
	config := smsflow.Config{Assembly: sms.Config{MaxAssemblies: 1024, MaxBytes: 4 << 20, MaxSegments: 255, Lifetime: 5 * time.Minute}, MaxPendingMessages: 4096, MaxPendingBytes: 16 << 20}
	if v == nil {
		return config, "", nil
	}
	parent, err := smsParent(v, prefix)
	if err != nil {
		return config, "", err
	}
	// The hunter and tap roots enable AutomaticEnv without a prefix or key replacer.
	// Give their resource leaves a local lookup so native Set overrides retain
	// Viper priority and unrelated keyword/path settings keep their own bindings.
	resources := v
	if prefix == "hunter.voip.sms" || prefix == "tap.voip.sms" {
		lookup := *v
		lookup.SetEnvPrefix("LIPPYCAT")
		lookup.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
		lookup.AutomaticEnv()
		lookup.AllowEmptyEnv(true)
		resources = &lookup
	}
	read := func(name, flag string) (any, bool, error) {
		key := prefix + "." + name
		lookup := v
		if flag == "" {
			if sources != nil {
				sources[key] = cmdutil.SourceDefault
			}
			lookup = resources
		}
		if flags != nil && flag != "" && flags.Lookup(flag) != nil && flags.Changed(flag) {
			if flag == "sms-keywords" {
				values, err := flags.GetStringSlice(flag)
				return values, true, err
			}
			return flags.Lookup(flag).Value.String(), true, nil
		}
		// Preserve Viper's existing leaf selection, including native overrides.
		// A selected environment value can replace a lower file's null, but
		// this reader does not introduce new environment bindings.
		if environment, ok := os.LookupEnv("LIPPYCAT_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))); ok && environment != "" {
			if raw, selected := lookup.Get(key).(string); selected && raw == environment {
				if flag == "" && sources != nil {
					sources[key] = cmdutil.SourceEnvironment
				}
				return raw, true, nil
			}
		}
		if parent != nil {
			object := reflect.ValueOf(parent)
			entry := object.MapIndex(reflect.ValueOf(name).Convert(object.Type().Key()))
			if entry.IsValid() && entry.Interface() == nil {
				return nil, true, fmt.Errorf("%s must not be null", key)
			}
		}
		raw := lookup.Get(key)
		if raw != nil && flag == "" && sources != nil {
			sources[key] = cmdutil.SourceViper
		}
		return raw, raw != nil, nil
	}
	for _, field := range []struct {
		name        string
		destination *int
	}{
		{"max_assemblies", &config.Assembly.MaxAssemblies}, {"max_bytes", &config.Assembly.MaxBytes}, {"max_segments", &config.Assembly.MaxSegments}, {"max_pending_messages", &config.MaxPendingMessages}, {"max_pending_bytes", &config.MaxPendingBytes},
	} {
		raw, present, err := read(field.name, "")
		if err != nil {
			return config, "", err
		}
		if !present {
			continue
		}
		value, err := smsPositiveCount(raw)
		if err != nil {
			return config, "", fmt.Errorf("%s.%s must be a positive decimal integer within the platform int range", prefix, field.name)
		}
		*field.destination = value
	}
	if config.Assembly.MaxSegments > 255 {
		return config, "", fmt.Errorf("%s.max_segments must not exceed 255", prefix)
	}
	if raw, present, err := read("lifetime", ""); err != nil {
		return config, "", err
	} else if present {
		switch value := raw.(type) {
		case time.Duration:
			config.Assembly.Lifetime = value
		case string:
			duration, err := time.ParseDuration(value)
			if err != nil {
				return config, "", fmt.Errorf("%s.lifetime must be a positive representable duration string", prefix)
			}
			config.Assembly.Lifetime = duration
		default:
			return config, "", fmt.Errorf("%s.lifetime must be a positive representable duration string", prefix)
		}
		if config.Assembly.Lifetime <= 0 {
			return config, "", fmt.Errorf("%s.lifetime must be a positive representable duration string", prefix)
		}
	}
	if raw, present, err := read("keywords", "sms-keywords"); err != nil {
		return config, "", err
	} else if present {
		config.Keywords, err = smsKeywords(raw)
		if err != nil {
			return config, "", fmt.Errorf("%s.keywords must be a string list or one CSV record", prefix)
		}
	}
	filename := ""
	if raw, present, err := read("keywords_file", "sms-keywords-file"); err != nil {
		return config, "", err
	} else if present {
		value := reflect.ValueOf(raw)
		if !value.IsValid() || value.Kind() != reflect.String || strings.ContainsRune(value.String(), 0) {
			return config, "", fmt.Errorf("%s.keywords_file must be a string path without NUL", prefix)
		}
		filename = strings.TrimSpace(value.String())
	}
	return config, filename, nil
}

func smsPositiveCount(raw any) (int, error) {
	value := reflect.ValueOf(raw)
	if !value.IsValid() {
		return 0, fmt.Errorf("invalid count")
	}
	var number uint64
	switch value.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if value.Int() <= 0 {
			return 0, fmt.Errorf("invalid count")
		}
		number = uint64(value.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		number = value.Uint()
	case reflect.String:
		text := value.String()
		if text == "" {
			return 0, fmt.Errorf("invalid count")
		}
		for _, c := range text {
			if c < '0' || c > '9' {
				return 0, fmt.Errorf("invalid count")
			}
		}
		var err error
		number, err = strconv.ParseUint(text, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid count")
		}
	default:
		return 0, fmt.Errorf("invalid count")
	}
	if number == 0 || number > uint64(^uint(0)>>1) {
		return 0, fmt.Errorf("invalid count")
	}
	return int(number), nil
}

func smsKeywords(raw any) ([]string, error) {
	if text, ok := raw.(string); ok {
		if strings.TrimSpace(text) == "" {
			return nil, nil
		}
		reader := csv.NewReader(strings.NewReader(text))
		reader.TrimLeadingSpace = true
		reader.FieldsPerRecord = -1
		result, err := reader.Read()
		if err != nil {
			return nil, err
		}
		if _, err = reader.Read(); err != io.EOF {
			return nil, fmt.Errorf("one CSV record required")
		}
		return result, nil
	}
	value := reflect.ValueOf(raw)
	if !value.IsValid() || (value.Kind() != reflect.Slice && value.Kind() != reflect.Array) {
		return nil, fmt.Errorf("string list required")
	}
	result := make([]string, 0, value.Len())
	for i := 0; i < value.Len(); i++ {
		item := value.Index(i)
		if item.Kind() == reflect.Interface {
			item = item.Elem()
		}
		if !item.IsValid() || item.Kind() != reflect.String {
			return nil, fmt.Errorf("string list required")
		}
		result = append(result, strings.Clone(item.String()))
	}
	return result, nil
}

func smsParent(v *viper.Viper, prefix string) (any, error) {
	// Inspect native ancestors before bound leaf defaults can hide a malformed
	// section. Runtime programmatic ancestors remain higher-priority selections.
	parts := strings.Split(prefix, ".")
	parent := v.Get(parts[0])
	for _, part := range parts[1:] {
		if parent == nil {
			break
		}
		object := reflect.ValueOf(parent)
		if object.Kind() != reflect.Map || object.Type().Key().Kind() != reflect.String || object.IsNil() {
			return nil, fmt.Errorf("%s must be an object", prefix)
		}
		entry := object.MapIndex(reflect.ValueOf(part).Convert(object.Type().Key()))
		if !entry.IsValid() {
			parent = nil
			break
		}
		parent = entry.Interface()
		if parent == nil {
			return nil, fmt.Errorf("%s must be an object", prefix)
		}
	}
	if parent == nil {
		parent = v.Get(prefix)
		if parent == nil && cmdutil.SelectedConfigExplicitlyNull(v, prefix) {
			return nil, fmt.Errorf("%s must be an object", prefix)
		}
	}
	if parent != nil {
		object := reflect.ValueOf(parent)
		if object.Kind() != reflect.Map || object.Type().Key().Kind() != reflect.String || object.IsNil() {
			return nil, fmt.Errorf("%s must be an object", prefix)
		}
	}
	return parent, nil
}

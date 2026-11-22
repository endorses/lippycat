package cmdutil

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/spf13/viper"
)

// ReadMediaRuleSettings strictly resolves the thirteen shared media-rule
// settings. It adds no flag/environment aliases and leaves publisher-specific
// options to their existing decoder. Omitted leaves retain base; zero retains
// the typed API's established defaults. Errors never echo rejected values.
func ReadMediaRuleSettings(v *viper.Viper, prefix string, base mediarules.Settings) (mediarules.Settings, error) {
	if v == nil {
		return base.Normalize()
	}
	object, err := mediaRuleObject(v, prefix)
	if err != nil {
		return mediarules.Settings{}, err
	}
	read := func(name string) (any, bool, error) {
		key := prefix + "." + name
		// Select the same effective object as UnmarshalKey(prefix). In
		// particular, an explicit replacement object must not borrow missing
		// leaves or null provenance from a lower-priority configuration object.
		if object != nil {
			value := reflect.ValueOf(object)
			entry := value.MapIndex(reflect.ValueOf(name).Convert(value.Type().Key()))
			if entry.IsValid() {
				if raw := entry.Interface(); raw != nil {
					return raw, true, nil
				}
				return nil, true, fmt.Errorf("%s must not be null", key)
			}
		}
		return nil, false, nil
	}
	if raw, present, err := read("enabled"); err != nil {
		return mediarules.Settings{}, err
	} else if present {
		state := parseSecurityBool(raw)
		if !state.valid {
			return mediarules.Settings{}, fmt.Errorf("%s.enabled must be a boolean (true or false)", prefix)
		}
		base.Enabled = state.value
	}
	if raw, present, err := read("processor_id"); err != nil {
		return mediarules.Settings{}, err
	} else if present {
		value, ok := raw.(string)
		if !ok {
			return mediarules.Settings{}, fmt.Errorf("%s.processor_id must be a string", prefix)
		}
		base.ProcessorID = strings.Clone(value)
	}
	for _, field := range []struct {
		name  string
		value *int
	}{
		{"max_rules", &base.MaxRules}, {"max_bytes", &base.MaxBytes},
		{"max_endpoints", &base.MaxEndpoints}, {"max_endpoints_per_rule", &base.MaxEndpointsPerRule},
		{"max_subscribers", &base.MaxSubscribers}, {"subscription_buffer", &base.SubscriptionBuffer},
		{"max_message_bytes", &base.MaxMessageBytes}, {"max_snapshot_bytes", &base.MaxSnapshotBytes},
	} {
		raw, present, err := read(field.name)
		if err != nil {
			return mediarules.Settings{}, err
		}
		if present {
			value, err := parseDecimalCount(raw, false)
			if err != nil {
				return mediarules.Settings{}, fmt.Errorf("%s.%s must be an unsigned decimal integer within the platform int range", prefix, field.name)
			}
			*field.value = value
		}
	}
	for _, field := range []struct {
		name  string
		value *time.Duration
	}{
		{"rule_ttl", &base.RuleTTL}, {"max_lifetime", &base.MaxLifetime}, {"clock_uncertainty", &base.ClockUncertainty},
	} {
		raw, present, err := read(field.name)
		if err != nil {
			return mediarules.Settings{}, err
		}
		if present {
			value, err := mediaRuleDuration(raw)
			if err != nil {
				return mediarules.Settings{}, fmt.Errorf("%s.%s must be a representable duration string or integer nanoseconds", prefix, field.name)
			}
			*field.value = value
		}
	}
	settings, err := base.Normalize()
	if err != nil {
		return mediarules.Settings{}, fmt.Errorf("%s: %w", prefix, err)
	}
	return settings, nil
}

func mediaRuleObject(v *viper.Viper, prefix string) (any, error) {
	if v == nil {
		return nil, nil
	}
	object := v.Get(prefix)
	if object == nil {
		_, present, err := SelectedNativeSetting(v, prefix)
		if err != nil || present {
			return nil, fmt.Errorf("%s must be an object", prefix)
		}
	} else if value := reflect.ValueOf(object); value.Kind() != reflect.Map || value.Type().Key().Kind() != reflect.String || value.IsNil() {
		return nil, fmt.Errorf("%s must be an object", prefix)
	}
	return object, nil
}

// DecodeMediaRulePublisherOptions preserves the existing publisher-only decoder
// for sources, trailing_grace and call_timeout. It selects the same parent object
// as ReadMediaRuleSettings and never re-decodes the thirteen shared settings.
// target is the caller's existing publication config, retaining omitted fields.
func DecodeMediaRulePublisherOptions(v *viper.Viper, prefix string, target any) error {
	object, err := mediaRuleObject(v, prefix)
	if err != nil || object == nil {
		return err
	}
	options := make(map[string]any, 3)
	value := reflect.ValueOf(object)
	for _, name := range []string{"sources", "trailing_grace", "call_timeout"} {
		entry := value.MapIndex(reflect.ValueOf(name).Convert(value.Type().Key()))
		if entry.IsValid() {
			options[name] = entry.Interface()
		}
	}
	selected := viper.New()
	selected.Set("publisher", options)
	if err := selected.UnmarshalKey("publisher", target); err != nil {
		return fmt.Errorf("decode %s publisher options: %w", prefix, err)
	}
	return nil
}

func mediaRuleDuration(raw any) (time.Duration, error) {
	if text, ok := raw.(string); ok {
		value, err := time.ParseDuration(text)
		if err == nil && value == 0 && strings.ContainsAny(text, "123456789") {
			return 0, fmt.Errorf("nonzero duration is below nanosecond precision")
		}
		return value, err
	}
	if raw != nil {
		value := reflect.ValueOf(raw)
		switch value.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			return time.Duration(value.Int()), nil
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			if value.Uint() <= math.MaxInt64 {
				return time.Duration(value.Uint()), nil
			}
		}
	}
	return 0, fmt.Errorf("invalid duration")
}

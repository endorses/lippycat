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

// DecodeMediaRulePublisherOptions strictly resolves only sources, trailing_grace
// and call_timeout from the selected parent object. Omitted target fields remain
// intact. The target is the existing typed publication config; source conversion
// is bounded by its normalized MaxEndpoints and actual slice element size.
func DecodeMediaRulePublisherOptions(v *viper.Viper, prefix string, target any) error {
	object, err := mediaRuleObject(v, prefix)
	if err != nil || object == nil {
		return err
	}
	destination := reflect.ValueOf(target)
	if destination.Kind() != reflect.Pointer || destination.IsNil() || destination.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("%s requires a typed publication target", prefix)
	}
	destination = destination.Elem()
	options := reflect.ValueOf(object)
	read := func(name string) (any, bool) {
		entry := options.MapIndex(reflect.ValueOf(name).Convert(options.Type().Key()))
		if !entry.IsValid() {
			return nil, false
		}
		return entry.Interface(), true
	}
	var sources reflect.Value
	if raw, present := read("sources"); present {
		sources, err = mediaRuleSources(raw, prefix, destination)
		if err != nil {
			return err
		}
	}
	type durationChange struct {
		field reflect.Value
		value time.Duration
	}
	changes := make([]durationChange, 0, 2)
	for _, option := range []struct{ name, field string }{{"trailing_grace", "TrailingGrace"}, {"call_timeout", "CallTimeout"}} {
		if raw, present := read(option.name); present {
			duration, err := mediaRuleDuration(raw)
			if err != nil || duration < 0 {
				return fmt.Errorf("%s.%s must be a non-negative representable duration string or integer nanoseconds", prefix, option.name)
			}
			field := mediaRuleTargetField(destination, option.field)
			if !field.IsValid() || !field.CanSet() || field.Kind() != reflect.Int64 {
				return fmt.Errorf("%s requires typed publication duration fields", prefix)
			}
			changes = append(changes, durationChange{field, duration})
		}
	}
	// Commit only after every supplied field has passed validation.
	if sources.IsValid() {
		mediaRuleTargetField(destination, "Sources").Set(sources)
	}
	for _, change := range changes {
		change.field.SetInt(int64(change.value))
	}
	return nil
}

func mediaRuleSources(raw any, prefix string, destination reflect.Value) (reflect.Value, error) {
	invalid := func(detail string) (reflect.Value, error) {
		return reflect.Value{}, fmt.Errorf("%s.sources %s", prefix, detail)
	}
	list := reflect.ValueOf(raw)
	if !list.IsValid() || (list.Kind() != reflect.Slice && list.Kind() != reflect.Array) {
		return invalid("must be a list of source objects")
	}
	target := mediaRuleTargetField(destination, "Sources")
	limit := mediaRuleTargetField(destination, "MaxEndpoints")
	if !target.IsValid() || !target.CanSet() || target.Kind() != reflect.Slice || target.Type().Elem().Kind() != reflect.Struct || !limit.IsValid() || limit.Kind() != reflect.Int {
		return invalid("requires typed source fields and endpoint limits")
	}
	maximum := limit.Int()
	if maximum == 0 {
		defaults, err := (mediarules.Settings{}).Normalize()
		if err != nil {
			return invalid("requires valid default endpoint limits")
		}
		maximum = int64(defaults.MaxEndpoints)
	}
	size := target.Type().Elem().Size()
	if maximum < 0 || int64(list.Len()) > maximum || size > uintptr(math.MaxInt) || (size > 0 && list.Len() > math.MaxInt/int(size)) {
		return invalid("exceeds endpoint capacity or representable source allocation")
	}
	for _, field := range []struct {
		name string
		kind reflect.Kind
	}{{"HunterID", reflect.String}, {"Interface", reflect.String}, {"Domain", reflect.Uint32}, {"HunterDomain", reflect.Uint32}} {
		member, ok := target.Type().Elem().FieldByName(field.name)
		if !ok || member.Type.Kind() != field.kind || len(member.Index) != 1 || member.PkgPath != "" {
			return invalid("requires typed source identity and uint32 domain fields")
		}
	}
	result := reflect.MakeSlice(target.Type(), list.Len(), list.Len())
	for index := 0; index < list.Len(); index++ {
		source := list.Index(index)
		for source.IsValid() && (source.Kind() == reflect.Interface || source.Kind() == reflect.Pointer) {
			if source.IsNil() {
				source = reflect.Value{}
				break
			}
			source = source.Elem()
		}
		if !source.IsValid() || (source.Kind() != reflect.Map && source.Kind() != reflect.Struct) {
			return invalid("must contain non-null source objects")
		}
		read := func(key, field string) (any, bool) {
			var value reflect.Value
			if source.Kind() == reflect.Map {
				if source.Type().Key().Kind() != reflect.String && source.Type().Key().Kind() != reflect.Interface {
					return nil, false
				}
				value = source.MapIndex(reflect.ValueOf(key).Convert(source.Type().Key()))
				if !value.IsValid() {
					for iter := source.MapRange(); iter.Next(); {
						name := iter.Key()
						if name.Kind() == reflect.Interface && !name.IsNil() {
							name = name.Elem()
						}
						if name.Kind() == reflect.String && strings.EqualFold(name.String(), key) {
							value = iter.Value()
							break
						}
					}
				}
			} else {
				value = mediaRuleTargetField(source, field)
			}
			if !value.IsValid() || !value.CanInterface() {
				return nil, false
			}
			return value.Interface(), true
		}
		for _, field := range []struct{ key, name string }{{"hunter_id", "HunterID"}, {"interface", "Interface"}} {
			raw, present := read(field.key, field.name)
			value := reflect.ValueOf(raw)
			if !present || !value.IsValid() || value.Kind() != reflect.String || value.String() == "" {
				return invalid("requires non-empty native hunter_id and interface strings")
			}
			result.Index(index).FieldByName(field.name).SetString(strings.Clone(value.String()))
		}
		for _, field := range []struct{ key, name string }{{"domain", "Domain"}, {"hunter_domain", "HunterDomain"}} {
			if raw, present := read(field.key, field.name); present {
				value, err := parseDecimalUint64(raw)
				if err != nil || value > math.MaxUint32 {
					return invalid("requires unsigned decimal uint32 domains")
				}
				result.Index(index).FieldByName(field.name).SetUint(value)
			}
		}
	}
	return result, nil
}

func mediaRuleTargetField(value reflect.Value, name string) reflect.Value {
	member, ok := value.Type().FieldByName(name)
	if !ok {
		return reflect.Value{}
	}
	field, err := value.FieldByIndexErr(member.Index)
	if err != nil {
		return reflect.Value{}
	}
	return field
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

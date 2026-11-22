package filterpolicy

import (
	"fmt"
	"math"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/spf13/viper"
)

// HunterFromViper strictly decodes the effective optional hunter policy object.
// It deliberately leaves the processor's historical FromViper decoder unchanged.
// Like UnmarshalKey, it selects the parent object once: a replacement object must
// not recover omitted leaves from a lower-priority configuration source.
func HunterFromViper(v *viper.Viper, prefix string) (Config, error) {
	key := strings.TrimSuffix(prefix, ".") + ".filter_policy"
	if prefix == "" {
		key = "filter_policy"
	}
	if v == nil {
		return NormalizeHunter(Config{})
	}
	value := v.Get(key)
	if value == nil {
		if hunterPolicyPresent(v, key) {
			return Config{}, fmt.Errorf("%s must be an object", key)
		}
		return NormalizeHunter(Config{})
	}
	var result Config
	if err := decodeHunterPolicy(reflect.ValueOf(value), reflect.ValueOf(&result).Elem(), key); err != nil {
		return Config{}, err
	}
	return NormalizeHunter(result)
}

// Viper's Get treats null as absence. Inspect only the effective ancestor
// objects, without rereading the selected file or bypassing parent overrides.
func hunterPolicyPresent(v *viper.Viper, key string) bool {
	parts := strings.Split(key, ".")
	for index := len(parts) - 1; index > 0; index-- {
		parent := strings.Join(parts[:index], ".")
		value := v.Get(parent)
		if value == nil {
			if hunterPolicyKeyPresent(v, parent) {
				return true
			}
			continue
		}
		object, err := hunterPolicyObject(reflect.ValueOf(value), parent)
		if err != nil {
			return true
		}
		for _, part := range parts[index:] {
			child, found := object[part]
			if !found {
				return false
			}
			if !child.IsValid() || ((child.Kind() == reflect.Interface || child.Kind() == reflect.Pointer) && child.IsNil()) {
				return true
			}
			object, err = hunterPolicyObject(child, key)
			if err != nil {
				return true
			}
		}
		return true
	}
	return hunterPolicyKeyPresent(v, key)
}

func hunterPolicyKeyPresent(v *viper.Viper, key string) bool {
	if v.InConfig(key) || v.IsSet(key) {
		return true
	}
	for _, candidate := range v.AllKeys() {
		if strings.EqualFold(candidate, key) {
			return true
		}
	}
	return false
}

var hunterPolicyDurationType = reflect.TypeFor[time.Duration]()

func decodeHunterPolicy(source, target reflect.Value, path string) error {
	for source.IsValid() && (source.Kind() == reflect.Interface || source.Kind() == reflect.Pointer) {
		if source.IsNil() {
			return fmt.Errorf("%s must not be null", path)
		}
		source = source.Elem()
	}
	if !source.IsValid() {
		return fmt.Errorf("%s must not be null", path)
	}
	if target.Type() == hunterPolicyDurationType {
		value, err := hunterPolicyDuration(source, path)
		if err != nil {
			return err
		}
		target.SetInt(int64(value))
		return nil
	}
	switch target.Kind() {
	case reflect.String:
		if source.Kind() != reflect.String {
			return fmt.Errorf("%s must be a string", path)
		}
		target.SetString(strings.Clone(source.String()))
	case reflect.Struct:
		object, err := hunterPolicyObject(source, path)
		if err != nil {
			return err
		}
		for index := 0; index < target.NumField(); index++ {
			field := target.Type().Field(index)
			name := field.Tag.Get("mapstructure")
			if name == "" {
				name = strings.ToLower(field.Name)
			}
			value, found := object[name]
			if !found {
				continue
			}
			if err := decodeHunterPolicy(value, target.Field(index), path+"."+name); err != nil {
				return err
			}
		}
	case reflect.Slice:
		if (source.Kind() != reflect.Slice && source.Kind() != reflect.Array) || (source.Kind() == reflect.Slice && source.IsNil()) {
			return fmt.Errorf("%s must be a list", path)
		}
		if target.Type().Elem() == reflect.TypeFor[securestore.KeyRef]() && source.Len() > securestore.MaxPriorKeys {
			return fmt.Errorf("%s supports at most four prior read keys", path)
		}
		if size := target.Type().Elem().Size(); size > 0 && uint64(source.Len()) > uint64(math.MaxInt)/uint64(size) {
			return fmt.Errorf("%s list cannot be represented", path)
		}
		result := reflect.MakeSlice(target.Type(), source.Len(), source.Len())
		for index := 0; index < source.Len(); index++ {
			if err := decodeHunterPolicy(source.Index(index), result.Index(index), fmt.Sprintf("%s[%d]", path, index)); err != nil {
				return err
			}
		}
		target.Set(result)
	default:
		return fmt.Errorf("%s has an unsupported type", path)
	}
	return nil
}

// Keys without tags follow the existing mapstructure field-name spelling (for
// example KeyConfig.LegacyID is legacyid). Unknown keys retain prior behavior.
func hunterPolicyObject(value reflect.Value, path string) (map[string]reflect.Value, error) {
	for value.IsValid() && (value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer) {
		if value.IsNil() {
			return nil, fmt.Errorf("%s must be an object", path)
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return nil, fmt.Errorf("%s must be an object", path)
	}
	result := make(map[string]reflect.Value)
	if value.Kind() == reflect.Struct {
		for index := 0; index < value.NumField(); index++ {
			field := value.Type().Field(index)
			if !field.IsExported() {
				continue
			}
			item := value.Field(index)
			// A nil slice in a native typed configuration is its omitted zero
			// value; an explicit null in an object is rejected by the decoder.
			if item.Kind() == reflect.Slice && item.IsNil() {
				continue
			}
			name := field.Tag.Get("mapstructure")
			if name == "" {
				name = field.Name
			}
			result[strings.ToLower(name)] = item
		}
		return result, nil
	}
	if value.Kind() != reflect.Map || value.IsNil() || value.Type().Key().Kind() != reflect.String {
		return nil, fmt.Errorf("%s must be an object with string keys", path)
	}
	keys := value.MapKeys()
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	for _, key := range keys {
		name := strings.ToLower(key.String())
		if _, found := result[name]; !found || key.String() == name {
			result[name] = value.MapIndex(key)
		}
	}
	return result, nil
}

func hunterPolicyDuration(value reflect.Value, path string) (time.Duration, error) {
	if value.Kind() == reflect.String {
		text := value.String()
		duration, err := time.ParseDuration(text)
		if err != nil || (duration == 0 && strings.ContainsAny(text, "123456789")) {
			return 0, fmt.Errorf("%s must be a representable duration", path)
		}
		return duration, nil
	}
	switch value.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return time.Duration(value.Int()), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if value.Uint() <= math.MaxInt64 {
			return time.Duration(value.Uint()), nil
		}
	}
	return 0, fmt.Errorf("%s must be a duration string or integer nanoseconds", path)
}

//go:build hunter || all

package hunt

import (
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/spf13/viper"
)

// Select the parent once, as the historical parent Unmarshal did. Checked
// delivery/ack/resource leaves are deliberately absent from this projection.
func resolveHunterPacketDeliveryFields(v *viper.Viper) (packetforwarding.Config, error) {
	var fields struct {
		DestinationID string `mapstructure:"destination_id"`
		TrustedCert   string `mapstructure:"trusted_cert"`
		Spool         struct {
			Directory        string `mapstructure:"dir"`
			Protection       string
			ExhaustionPolicy string `mapstructure:"exhaustion_policy"`
			Keys             securestore.KeyConfig
		}
	}
	if v == nil {
		return packetforwarding.Config{}, nil
	}
	raw := v.Get("hunter.packets")
	if raw == nil {
		if packetDeliveryParentPresent(v) {
			return packetforwarding.Config{}, fmt.Errorf("hunter.packets must be an object")
		}
		return packetforwarding.Config{}, nil
	}
	if err := decodePacketDeliveryField(reflect.ValueOf(raw), reflect.ValueOf(&fields).Elem(), "hunter.packets"); err != nil {
		return packetforwarding.Config{}, err
	}
	return packetforwarding.Config{DestinationID: fields.DestinationID, TrustedCert: fields.TrustedCert, Spool: packetforwarding.SpoolConfig{Directory: fields.Spool.Directory, Protection: fields.Spool.Protection, ExhaustionPolicy: fields.Spool.ExhaustionPolicy, Keys: fields.Spool.Keys}}, nil
}

func packetDeliveryParentPresent(v *viper.Viper) bool {
	if v.InConfig("hunter.packets") || v.IsSet("hunter.packets") {
		return true
	}
	parent := v.Get("hunter")
	if parent != nil {
		object, err := packetDeliveryObject(reflect.ValueOf(parent), "hunter")
		if err != nil {
			return true
		}
		_, found := object["packets"]
		return found
	}
	for _, key := range v.AllKeys() {
		if strings.EqualFold(key, "hunter") || strings.EqualFold(key, "hunter.packets") {
			return true
		}
	}
	return false
}

func decodePacketDeliveryField(source, target reflect.Value, path string) error {
	for source.IsValid() && (source.Kind() == reflect.Interface || source.Kind() == reflect.Pointer) {
		if source.IsNil() {
			return fmt.Errorf("%s must not be null", path)
		}
		source = source.Elem()
	}
	if !source.IsValid() {
		return fmt.Errorf("%s must not be null", path)
	}
	switch target.Kind() {
	case reflect.String:
		if source.Kind() != reflect.String || strings.ContainsRune(source.String(), 0) {
			return fmt.Errorf("%s must be a string without NUL bytes", path)
		}
		target.SetString(strings.Clone(source.String()))
	case reflect.Struct:
		object, err := packetDeliveryObject(source, path)
		if err != nil {
			return err
		}
		for i := 0; i < target.NumField(); i++ {
			field := target.Type().Field(i)
			name := field.Tag.Get("mapstructure")
			if name == "" {
				name = field.Name
			}
			name = strings.ToLower(name)
			if raw, ok := object[name]; ok {
				if err := decodePacketDeliveryField(raw, target.Field(i), path+"."+name); err != nil {
					return err
				}
			}
		}
	case reflect.Slice:
		if (source.Kind() != reflect.Slice && source.Kind() != reflect.Array) || source.Kind() == reflect.Slice && source.IsNil() {
			return fmt.Errorf("%s must be a list", path)
		}
		// Prior is the only list in this projection. Enforce its existing key
		// collection bound before allocating or cloning any references.
		if source.Len() > securestore.MaxPriorKeys {
			return fmt.Errorf("%s supports at most four prior read keys", path)
		}
		if uint64(source.Len()) > uint64(^uint(0)>>1)/uint64(target.Type().Elem().Size()) {
			return fmt.Errorf("%s list is too large", path)
		}
		value := reflect.MakeSlice(target.Type(), source.Len(), source.Len())
		for i := 0; i < source.Len(); i++ {
			if err := decodePacketDeliveryField(source.Index(i), value.Index(i), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		target.Set(value)
	}
	return nil
}

func packetDeliveryObject(value reflect.Value, path string) (map[string]reflect.Value, error) {
	for value.IsValid() && (value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer) {
		if value.IsNil() {
			return nil, fmt.Errorf("%s must be an object", path)
		}
		value = value.Elem()
	}
	result := make(map[string]reflect.Value)
	if value.IsValid() && value.Kind() == reflect.Struct {
		for i := 0; i < value.NumField(); i++ {
			field := value.Type().Field(i)
			if !field.IsExported() {
				continue
			}
			item := value.Field(i)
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
	if !value.IsValid() || value.Kind() != reflect.Map || value.IsNil() || value.Type().Key().Kind() != reflect.String {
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

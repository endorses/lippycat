//go:build hunter || all

package hunt

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/spf13/viper"
)

const hunterPacketSpoolPrefix = "hunter.packets.spool."

var hunterPacketSpoolResourceNames = []string{"max_bytes", "max_record_bytes", "max_read_bytes", "max_age", "max_records", "max_loss_ranges"}

func isHunterPacketSpoolResource(name string) bool {
	for _, resource := range hunterPacketSpoolResourceNames {
		if name == resource {
			return true
		}
	}
	return false
}

// No flags exist for these controls. Resolve their exact canonical environment
// before native selected-file values, retaining zero/default semantics owned by
// packetspool. Never publish a resolved value back into the settings owner.
func resolveHunterPacketSpoolResources(v *viper.Viper, profile string) (packetforwarding.SpoolConfig, error) {
	var config packetforwarding.SpoolConfig
	provided := false
	for _, name := range hunterPacketSpoolResourceNames {
		key := hunterPacketSpoolPrefix + name
		raw, present, err := hunterPacketSpoolResourceValue(v, name)
		if err != nil {
			return config, err
		}
		provided = provided || present
		if !present {
			continue
		}
		local := viper.New()
		local.Set(key, raw)
		switch name {
		case "max_bytes", "max_record_bytes", "max_read_bytes":
			value, err := (cmdutil.Uint64Setting{Key: key}).Resolve(local, nil)
			if err != nil {
				return config, err
			}
			switch name {
			case "max_bytes":
				config.MaxBytes = value
			case "max_record_bytes":
				config.MaxRecordBytes = value
			case "max_read_bytes":
				config.MaxReadBytes = value
			}
		case "max_records", "max_loss_ranges":
			value, err := (cmdutil.CountSetting{Key: key}).Resolve(local, nil)
			if err != nil {
				return config, err
			}
			if name == "max_records" {
				config.MaxRecords = value
			} else {
				config.MaxLossRanges = value
			}
		case "max_age":
			config.MaxAge, err = parseHunterPacketSpoolAge(raw)
			if err != nil {
				return config, err
			}
		}
	}
	if profile != "reliable" {
		if provided {
			return packetforwarding.SpoolConfig{}, fmt.Errorf("hunter.packets.spool resource settings require reliable packet delivery")
		}
		return config, nil
	}
	return config.NormalizeResources()
}

func hunterPacketSpoolResourceValue(v *viper.Viper, name string) (any, bool, error) {
	key := hunterPacketSpoolPrefix + name
	if text, present := os.LookupEnv("LIPPYCAT_HUNTER_PACKETS_SPOOL_" + strings.ToUpper(name)); present {
		return text, true, nil
	}
	invalid := func() (any, bool, error) {
		return nil, true, fmt.Errorf("%s must be a non-null resource value within an object", key)
	}
	if cmdutil.SelectedConfigExplicitlyNull(v, key) {
		return invalid()
	}
	for _, parent := range []string{"hunter", "hunter.packets", "hunter.packets.spool"} {
		if raw := v.Get(parent); raw != nil {
			object, ok := raw.(map[string]any)
			if !ok {
				return invalid()
			}
			if parent == "hunter.packets.spool" {
				if value, present := object[name]; present && value == nil {
					return invalid()
				}
			}
		}
	}
	raw := v.Get(key)
	if raw == nil {
		if v.InConfig(key) {
			return invalid()
		}
		return nil, false, nil
	}
	return raw, true, nil
}

func parseHunterPacketSpoolAge(raw any) (time.Duration, error) {
	invalid := func() (time.Duration, error) {
		return 0, fmt.Errorf("hunter.packets.spool.max_age must be a non-negative Go duration representable above zero, or an explicit zero (unlimited)")
	}
	switch value := raw.(type) {
	case time.Duration:
		if value < 0 {
			return invalid()
		}
		return value, nil
	case string:
		duration, err := parseHunterEventSpoolMaxAge(value)
		if err != nil {
			return invalid()
		}
		return duration, nil
	default:
		number := reflect.ValueOf(raw)
		switch number.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			if number.Int() == 0 {
				return 0, nil
			}
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			if number.Uint() == 0 {
				return 0, nil
			}
		}
		return invalid()
	}
}

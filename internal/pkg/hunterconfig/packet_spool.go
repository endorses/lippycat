package hunterconfig

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/spf13/viper"
)

const packetSpoolPrefix = "hunter.packets.spool."

var PacketDeliveryProfileSetting = cmdutil.StringSetting{Key: "hunter.packets.delivery_profile", Flag: "packet-delivery-profile", Environment: "LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE", EnvironmentPrefix: "LIPPYCAT", Default: "best-effort"}
var PacketAckScopeSetting = cmdutil.StringSetting{Key: "hunter.packets.ack_scope", Flag: "packet-ack-scope", Environment: "LIPPYCAT_HUNTER_PACKETS_ACK_SCOPE", EnvironmentPrefix: "LIPPYCAT"}

func NormalizePacketAckScope(requested string, reliable bool) (string, error) {
	scope, err := packetspool.NormalizeDeliveryAckScope(requested, reliable)
	if err != nil {
		return "", fmt.Errorf("%s: %w", PacketAckScopeSetting.Key, err)
	}
	return scope, nil
}

func NormalizePacketDeliveryProfile(value string) (string, error) {
	switch strings.ReplaceAll(strings.ToLower(value), "-", "_") {
	case "", "best_effort":
		return "best_effort", nil
	case "reliable":
		return "reliable", nil
	default:
		return "", fmt.Errorf("%s has an unsupported value", PacketDeliveryProfileSetting.Key)
	}
}

// CheckPacketDiskOverflow reports whether the normalized packet delivery
// profile can use the legacy disk buffer with this capture source and selection.
func CheckPacketDiskOverflow(profile string, offline, preserveFragmentOriginals bool) error {
	switch {
	case profile == "reliable":
		return errors.New("reliable raw packets cannot use legacy destructive disk overflow; preserve/migrate it explicitly")
	case profile == "best_effort" && offline:
		return errors.New("best-effort file replay uses a memory queue and does not support disk overflow")
	case !offline && preserveFragmentOriginals:
		return errors.New("live best-effort fragment originals require memory-only forwarding")
	default:
		return nil
	}
}

type PacketSpoolResources struct {
	Effective packetspool.Config
	requested packetspool.Config
	active    bool
	sources   map[string]cmdutil.SettingSource
}

// ResolvePacketSpoolResources selects only the six storage limits. Resolving
// their defaults requires neither storage access nor receipt or encryption keys.
func ResolvePacketSpoolResources(v *viper.Viper, mode, profile string) (PacketSpoolResources, error) {
	r := PacketSpoolResources{active: profile == "reliable", sources: make(map[string]cmdutil.SettingSource)}
	config := &r.requested
	provided := false
	for _, name := range []string{"max_bytes", "max_record_bytes", "max_read_bytes", "max_age", "max_records", "max_loss_ranges"} {
		key := packetSpoolPrefix + name
		raw, source, err := packetSpoolResourceValue(v, name)
		if err != nil {
			return PacketSpoolResources{}, err
		}
		r.sources[key] = source
		if source == cmdutil.SourceDefault {
			continue
		}
		provided = true
		switch name {
		case "max_bytes", "max_record_bytes", "max_read_bytes":
			local := viper.New()
			local.Set(key, raw)
			value, err := (cmdutil.Uint64Setting{Key: key}).Resolve(local, nil)
			if err != nil {
				return PacketSpoolResources{}, err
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
			value, err := (cmdutil.CountSetting{Key: key}).Parse(raw)
			if err != nil {
				return PacketSpoolResources{}, err
			}
			if name == "max_records" {
				config.MaxRecords = value
			} else {
				config.MaxLossRanges = value
			}
		case "max_age":
			config.MaxAge, err = parsePacketSpoolAge(raw)
			if err != nil {
				return PacketSpoolResources{}, err
			}
		}
	}
	if !r.active {
		if provided {
			return PacketSpoolResources{}, fmt.Errorf("hunter.packets.spool resource settings require reliable packet delivery")
		}
		return r, nil
	}
	if mode != "packets" {
		return PacketSpoolResources{}, fmt.Errorf("reliable raw packets require packet mode without event fallback")
	}
	var err error
	r.Effective, err = config.ValidateResources()
	if err != nil {
		return PacketSpoolResources{}, fmt.Errorf("hunter.packets.spool: %w", err)
	}
	return r, nil
}

func packetSpoolResourceValue(v *viper.Viper, name string) (any, cmdutil.SettingSource, error) {
	key := packetSpoolPrefix + name
	if text, present := os.LookupEnv("LIPPYCAT_HUNTER_PACKETS_SPOOL_" + strings.ToUpper(name)); present {
		return text, cmdutil.SourceEnvironment, nil
	}
	invalid := func() (any, cmdutil.SettingSource, error) {
		return nil, cmdutil.SourceViper, fmt.Errorf("%s must be a non-null resource value within an object", key)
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
		return nil, cmdutil.SourceDefault, nil
	}
	return raw, cmdutil.SourceViper, nil
}

func parsePacketSpoolAge(raw any) (time.Duration, error) {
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
		duration, err := ParseEventSpoolMaxAge(value)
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

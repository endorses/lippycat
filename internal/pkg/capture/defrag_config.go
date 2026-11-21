package capture

import (
	"fmt"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/viper"
)

// ResolveIPv4DefragConfig selects canonical environment, YAML, then existing
// defaults. Counts are positive decimal integers; durations are positive Go
// duration strings. Unlike typed configs, explicit zero is not a default marker.
func ResolveIPv4DefragConfig(v *viper.Viper) (IPv4DefragConfig, error) {
	config, _, err := ResolveIPv4DefragConfigWithSource(v)
	return config, err
}

// ResolveIPv4DefragConfigWithSource uses the runtime resolver and exposes only
// fixed-key selected-layer metadata for side-effect-free diagnostics.
func ResolveIPv4DefragConfigWithSource(v *viper.Viper) (IPv4DefragConfig, map[string]cmdutil.SettingSource, error) {
	sources := make(map[string]cmdutil.SettingSource)

	defaults, _ := (IPv4DefragConfig{}).Resolve()
	config := defaults
	if err := resolveDefragSection(v, "ipv4_defrag"); err != nil {
		return config, sources, err
	}
	if err := resolveDefragCounts(v, sources, "ipv4_defrag", &config.MaxDatagrams, &config.MaxFragments, &config.MaxPayloadBytes, &config.MaxFragmentsPerDatagram); err != nil {
		return config, sources, err
	}
	var err error
	config.StaleAge, err = resolveDefragDuration(v, sources, "ipv4_defrag.stale_age", defaults.StaleAge)
	if err != nil {
		return config, sources, err
	}
	config.SweepInterval, err = resolveDefragDuration(v, sources, "ipv4_defrag.sweep_interval", defaults.SweepInterval)
	if err != nil {
		return config, sources, err
	}
	resolved, err := config.Resolve()
	return resolved, sources, err
}

// ResolveIPv6DefragConfig resolves the shared IPv6 pool's existing limits.
// Retained payload includes copied extension prefixes; counts are not RSS limits.
func ResolveIPv6DefragConfig(v *viper.Viper) (IPv6DefragConfig, error) {
	config, _, err := ResolveIPv6DefragConfigWithSource(v)
	return config, err
}

// ResolveIPv6DefragConfigWithSource uses the runtime resolver and exposes only
// fixed-key selected-layer metadata for side-effect-free diagnostics.
func ResolveIPv6DefragConfigWithSource(v *viper.Viper) (IPv6DefragConfig, map[string]cmdutil.SettingSource, error) {
	sources := make(map[string]cmdutil.SettingSource)

	defaults := defaultIPv6DefragConfig()
	config := defaults
	if err := resolveDefragSection(v, "ipv6_defrag"); err != nil {
		return config, sources, err
	}
	if err := resolveDefragCounts(v, sources, "ipv6_defrag", &config.MaxDatagrams, &config.MaxFragments, &config.MaxPayloadBytes, &config.MaxFragmentsPerDatagram); err != nil {
		return config, sources, err
	}
	var err error
	config.StaleAge, err = resolveDefragDuration(v, sources, "ipv6_defrag.stale_age", defaults.StaleAge)
	if err != nil {
		return config, sources, err
	}
	resolved, err := config.Resolve()
	return resolved, sources, err
}

func resolveDefragSection(v *viper.Viper, key string) error {
	if v == nil {
		return fmt.Errorf("%s configuration is required", key)
	}
	if cmdutil.SelectedConfigExplicitlyNull(v, key) || v.InConfig(key) && v.Get(key) == nil {
		return fmt.Errorf("%s configuration must be an object", key)
	}
	for _, presentKey := range v.AllKeys() {
		if strings.EqualFold(presentKey, key) && v.Get(presentKey) == nil {
			return fmt.Errorf("%s configuration must be an object", key)
		}
	}
	if raw := v.Get(key); raw != nil {
		if _, ok := raw.(map[string]any); !ok {
			return fmt.Errorf("%s configuration must be an object", key)
		}
	}
	return nil
}
func resolveDefragCounts(v *viper.Viper, sources map[string]cmdutil.SettingSource, section string, targets ...*int) error {
	for i, name := range []string{"max_datagrams", "max_fragments", "max_payload_bytes", "max_fragments_per_datagram"} {
		key := section + "." + name
		value, source, err := (cmdutil.CountSetting{Key: key, Environment: "LIPPYCAT_" + envKey(key), Default: *targets[i]}).ResolveWithSource(v, nil)
		if err != nil {
			return err
		}
		if value <= 0 {
			return fmt.Errorf("%s must be a positive decimal integer within the platform int range", key)
		}
		*targets[i] = value
		sources[key] = source
	}
	return nil
}
func resolveDefragDuration(v *viper.Viper, sources map[string]cmdutil.SettingSource, key string, fallback time.Duration) (time.Duration, error) {
	text, source, err := (cmdutil.StringSetting{Key: key, Environment: "LIPPYCAT_" + envKey(key), Default: fallback.String()}).ResolveWithSource(v, nil)
	if err != nil {
		return 0, err
	}
	duration, err := time.ParseDuration(text)
	if err != nil || duration <= 0 {
		return 0, fmt.Errorf("%s must be a positive Go duration string", key)
	}
	sources[key] = source
	return duration, nil
}

func IPv4DefragConfigFromViper() (IPv4DefragConfig, error) {
	return ResolveIPv4DefragConfig(viper.GetViper())
}
func IPv6DefragConfigFromViper() (IPv6DefragConfig, error) {
	return ResolveIPv6DefragConfig(viper.GetViper())
}
func ValidateIPv4DefragConfig() error { _, err := IPv4DefragConfigFromViper(); return err }

// ValidateIPDefragConfig checks both families without initializing capture state.
func ValidateIPDefragConfig() error {
	if err := ValidateIPv4DefragConfig(); err != nil {
		return err
	}
	_, err := IPv6DefragConfigFromViper()
	return err
}
func envKey(key string) string { return strings.ToUpper(strings.ReplaceAll(key, ".", "_")) }

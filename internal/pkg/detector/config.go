package detector

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures/voip"
	"github.com/spf13/viper"
)

const (
	DefaultMaxFlows        = 100000
	DefaultMaxCacheEntries = 100000
)

// Limits is an immutable bounded detector's entry-capacity configuration.
// These are separate entry counts, not an aggregate retained-byte guarantee.
type Limits struct {
	MaxFlows        int
	MaxCacheEntries int
	MaxSIPIPPairs   int
}

func DefaultLimits() Limits {
	return Limits{DefaultMaxFlows, DefaultMaxCacheEntries, voip.DefaultMaxSIPIPPairs}
}

func (l Limits) Validate() error {
	for _, setting := range []struct {
		key   string
		value int
	}{{"max_flows", l.MaxFlows}, {"max_cache_entries", l.MaxCacheEntries}, {"max_sip_ip_pairs", l.MaxSIPIPPairs}} {
		if setting.value <= 0 {
			return fmt.Errorf("detector.%s must be a positive decimal integer within the platform int range", setting.key)
		}
	}
	return nil
}

// ResolveLimits snapshots exact canonical environment, selected configuration,
// then established defaults. Explicit unlimited and malformed values fail closed.
func ResolveLimits(v *viper.Viper) (Limits, error) {
	limits, _, err := ResolveLimitsWithSource(v)
	return limits, err
}

// ResolveLimitsWithSource also records the selected layer for each reported limit.
func ResolveLimitsWithSource(v *viper.Viper) (Limits, map[string]cmdutil.SettingSource, error) {
	if v == nil {
		return Limits{}, nil, fmt.Errorf("detector configuration is required")
	}
	if cmdutil.SelectedConfigExplicitlyNull(v, "detector") || v.InConfig("detector") && v.Get("detector") == nil {
		return Limits{}, nil, fmt.Errorf("detector configuration must be an object")
	}
	if section := v.Get("detector"); section != nil {
		if _, ok := section.(map[string]any); !ok {
			return Limits{}, nil, fmt.Errorf("detector configuration must be an object")
		}
	}
	// Unbound Vipers retain a null section in AllKeys while InConfig reports
	// it absent. The selected-file helper covers defaults masking that null.
	for _, key := range v.AllKeys() {
		if strings.EqualFold(key, "detector") && v.Get(key) == nil {
			return Limits{}, nil, fmt.Errorf("detector configuration must be an object")
		}
	}
	defaults := DefaultLimits()
	result := Limits{}
	settings := []struct {
		key, env string
		fallback int
		target   *int
	}{
		{"max_flows", "LIPPYCAT_DETECTOR_MAX_FLOWS", defaults.MaxFlows, &result.MaxFlows},
		{"max_cache_entries", "LIPPYCAT_DETECTOR_MAX_CACHE_ENTRIES", defaults.MaxCacheEntries, &result.MaxCacheEntries},
		{"max_sip_ip_pairs", "LIPPYCAT_DETECTOR_MAX_SIP_IP_PAIRS", defaults.MaxSIPIPPairs, &result.MaxSIPIPPairs},
	}
	sources := make(map[string]cmdutil.SettingSource, len(settings))
	for _, setting := range settings {
		count := cmdutil.CountSetting{Key: "detector." + setting.key, Environment: setting.env, Default: setting.fallback}
		value, source, err := count.ResolveWithSource(v, nil)
		if err != nil {
			return Limits{}, nil, err
		}
		*setting.target = value
		sources[count.Key] = source
	}
	if err := result.Validate(); err != nil {
		return Limits{}, nil, err
	}
	return result, sources, nil
}

func init() {
	viper.SetDefault("detector.max_sip_ip_pairs", voip.DefaultMaxSIPIPPairs)
	viper.SetDefault("detector.max_flows", DefaultMaxFlows)
	viper.SetDefault("detector.max_cache_entries", DefaultMaxCacheEntries)
}

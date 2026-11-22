package cmdutil

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

const mediaRuleTestPrefix = "hunter.voip.media_rules"

func mediaRuleTestFile(t *testing.T, v *viper.Viper, contents string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "selected.yaml")
	require.NoError(t, os.WriteFile(path, []byte(contents), 0600))
	require.NoError(t, LoadConfigFile(v, path))
}

func TestMediaRuleSettingsDefaultsNativeValuesAndZeroSemantics(t *testing.T) {
	defaults, err := (mediarules.Settings{}).Normalize()
	require.NoError(t, err)
	for _, v := range []*viper.Viper{nil, viper.New()} {
		got, err := ReadMediaRuleSettings(v, mediaRuleTestPrefix, mediarules.Settings{})
		require.NoError(t, err)
		require.Equal(t, defaults, got)
	}
	zero := viper.New()
	zero.Set(mediaRuleTestPrefix, map[string]any{"enabled": "FALSE", "processor_id": "", "rule_ttl": "0ns", "max_lifetime": 0, "clock_uncertainty": "-0s", "max_rules": "000", "max_bytes": 0, "max_endpoints": uint64(0), "max_endpoints_per_rule": 0, "max_subscribers": 0, "subscription_buffer": 0, "max_message_bytes": 0, "max_snapshot_bytes": 0})
	got, err := ReadMediaRuleSettings(zero, mediaRuleTestPrefix, mediarules.Settings{Enabled: true})
	require.NoError(t, err)
	require.Equal(t, defaults, got)
	v := viper.New()
	v.Set(mediaRuleTestPrefix, map[string]any{"enabled": "true", "processor_id": "receiver", "rule_ttl": int64(time.Second), "max_lifetime": "10s", "clock_uncertainty": 100 * time.Millisecond, "max_rules": uint32(7), "max_bytes": "4096", "max_endpoints": 10, "max_endpoints_per_rule": "4", "max_subscribers": 2, "subscription_buffer": "3", "max_message_bytes": 512, "max_snapshot_bytes": 1024, "sources": []any{"publisher option outside shared contract"}})
	got, err = ReadMediaRuleSettings(v, mediaRuleTestPrefix, mediarules.Settings{})
	require.NoError(t, err)
	require.Equal(t, mediarules.Settings{Enabled: true, ProcessorID: "receiver", RuleTTL: time.Second, MaxLifetime: 10 * time.Second, ClockUncertainty: 100 * time.Millisecond, MaxRules: 7, MaxBytes: 4096, MaxEndpoints: 10, MaxEndpointsPerRule: 4, MaxSubscribers: 2, SubscriptionBuffer: 3, MaxMessageBytes: 512, MaxSnapshotBytes: 1024}, got)
	base := got
	unchanged, err := ReadMediaRuleSettings(viper.New(), mediaRuleTestPrefix, base)
	require.NoError(t, err)
	require.Equal(t, base, unchanged)
	v.Set(mediaRuleTestPrefix, map[string]int{"max_rules": math.MaxInt})
	got, err = ReadMediaRuleSettings(v, mediaRuleTestPrefix, mediarules.Settings{})
	require.NoError(t, err)
	require.Equal(t, math.MaxInt, got.MaxRules)
}

func TestMediaRuleSettingsRejectWeakCountCoercion(t *testing.T) {
	for _, field := range []string{"max_rules", "max_bytes", "max_endpoints", "max_endpoints_per_rule", "max_subscribers", "subscription_buffer", "max_message_bytes", "max_snapshot_bytes"} {
		for index, raw := range []any{true, 1.0, 1.5, -1, uint64(math.MaxUint64), "+1", "-1", "1e3", "0x10", " 1", nil, []any{1}, map[string]any{"SECRET": false}} {
			t.Run(fmt.Sprintf("%s/%d", field, index), func(t *testing.T) {
				v := viper.New()
				v.Set(mediaRuleTestPrefix, map[string]any{field: raw})
				_, err := ReadMediaRuleSettings(v, mediaRuleTestPrefix, mediarules.Settings{})
				require.ErrorContains(t, err, mediaRuleTestPrefix+"."+field)
				require.NotContains(t, err.Error(), "SECRET")
			})
		}
	}
}

func TestMediaRuleSettingsStrictBooleanStringAndDurationTypes(t *testing.T) {
	for _, field := range []string{"enabled", "processor_id", "rule_ttl", "max_lifetime", "clock_uncertainty"} {
		invalid := []any{nil, []any{}, map[string]any{"SECRET": true}, true, 1.0}
		switch field {
		case "enabled":
			invalid = []any{nil, 1, 0, "1", "t", " false", 1.0}
		case "processor_id":
			invalid = []any{nil, 1, false, []string{"receiver"}}
		default:
			invalid = append(invalid, uint64(math.MaxUint64), "999999999999999h", "0.1ns", "-0.1ns", "1", "-1s", -1)
		}
		for index, raw := range invalid {
			t.Run(fmt.Sprintf("%s/%d", field, index), func(t *testing.T) {
				v := viper.New()
				v.Set(mediaRuleTestPrefix, map[string]any{field: raw})
				_, err := ReadMediaRuleSettings(v, mediaRuleTestPrefix, mediarules.Settings{})
				require.ErrorContains(t, err, mediaRuleTestPrefix)
				require.NotContains(t, err.Error(), "SECRET")
			})
		}
	}
}

func TestMediaRuleSettingsSelectedObjectShapesAndAliases(t *testing.T) {
	for _, text := range []string{
		"hunter: {voip: {media_rules: null}}", "hunter: {voip: {media_rules: true}}", "hunter: {voip: {media_rules: []}}",
		"hunter.voip.media_rules: {max_rules: null}", "hunter: {voip: {media_rules: {max_rules: 1.5}}}",
		"voip: {media_rules: {max_rules: false}}", "base: &rules {max_rules: null}\nhunter: {voip: {media_rules: *rules}}",
		"hunter: {voip: null}",
	} {
		t.Run(text, func(t *testing.T) {
			v := viper.New()
			if strings.Contains(text, "hunter.voip.media_rules:") || text == "hunter: {voip: null}" {
				// Direct Viper callers retain these shapes. The canonical loader's
				// existing alias validation rejects them even earlier.
				v.SetConfigType("yaml")
				require.NoError(t, v.ReadConfig(strings.NewReader(text)))
			} else {
				mediaRuleTestFile(t, v, text)
			}
			_, err := ReadMediaRuleSettings(v, mediaRuleTestPrefix, mediarules.Settings{})
			require.ErrorContains(t, err, mediaRuleTestPrefix)
		})
	}
	for _, text := range []string{"voip: {media_rules: {max_rules: 7}}", "base: &rules {max_rules: 7}\nhunter: {voip: {media_rules: *rules}}"} {
		v := viper.New()
		mediaRuleTestFile(t, v, text)
		got, err := ReadMediaRuleSettings(v, mediaRuleTestPrefix, mediarules.Settings{})
		require.NoError(t, err)
		require.Equal(t, 7, got.MaxRules)
	}
}

func TestMediaRuleSettingsEffectiveOverridesWinMalformedLowerObjects(t *testing.T) {
	for _, lower := range []string{"null", "[]", "false", "{rule_ttl: null}", "{max_rules: false}"} {
		for _, beforeLoad := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/before=%t", lower, beforeLoad), func(t *testing.T) {
				v := viper.New()
				set := func() { v.Set(mediaRuleTestPrefix, map[string]any{"max_rules": 7, "enabled": false}) }
				if beforeLoad {
					set()
				}
				mediaRuleTestFile(t, v, "hunter: {voip: {media_rules: "+lower+"}}")
				if !beforeLoad {
					set()
				}
				got, err := ReadMediaRuleSettings(v, mediaRuleTestPrefix, mediarules.Settings{})
				require.NoError(t, err)
				require.Equal(t, 7, got.MaxRules)
				require.Equal(t, 30*time.Second, got.RuleTTL)
				v.Set(mediaRuleTestPrefix+".max_rules", true)
				_, err = ReadMediaRuleSettings(v, mediaRuleTestPrefix, mediarules.Settings{})
				require.ErrorContains(t, err, mediaRuleTestPrefix+".max_rules")
			})
		}
	}
	v := viper.New()
	mediaRuleTestFile(t, v, "hunter: {voip: {media_rules: {max_rules: null}}}")
	v.Set(mediaRuleTestPrefix+".max_rules", 7)
	got, err := ReadMediaRuleSettings(v, mediaRuleTestPrefix, mediarules.Settings{})
	require.NoError(t, err)
	require.Equal(t, 7, got.MaxRules)
}

func TestMediaRuleSettingsExistingCrossFieldBoundsRemainEnforced(t *testing.T) {
	for _, raw := range []map[string]any{
		{"rule_ttl": "1ns"}, {"rule_ttl": "5s", "max_lifetime": "4s"}, {"rule_ttl": "2s", "clock_uncertainty": "1s"},
		{"max_message_bytes": 127}, {"max_message_bytes": (4 << 20) + 1}, {"max_message_bytes": 1024, "max_snapshot_bytes": 512},
		{"subscription_buffer": math.MaxInt},
	} {
		v := viper.New()
		v.Set(mediaRuleTestPrefix, raw)
		_, err := ReadMediaRuleSettings(v, mediaRuleTestPrefix, mediarules.Settings{})
		require.ErrorContains(t, err, mediaRuleTestPrefix)
	}
}

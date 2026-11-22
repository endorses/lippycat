//go:build tap || all

package tap

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func tapMediaRuleFixture(t *testing.T, cmd *cobra.Command, raw any) {
	t.Helper()
	previous, previousFlags, previousContext := *viper.GetViper(), filterStoreFlags, cmd.Context()
	t.Cleanup(func() { *viper.GetViper(), filterStoreFlags = previous, previousFlags; cmd.SetContext(previousContext) })
	*viper.GetViper() = *viper.New()
	filterStoreFlags = tapResourceFlags(viper.GetViper())
	cmd.SetContext(context.Background())
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	settings := map[string]any{"tap": map[string]any{"insecure": true, "interfaces": []string{"lo"}, "debug_listen": "SECRET-invalid-debug-address", "voip": map[string]any{"media_rules": raw}}}
	contents, err := yaml.Marshal(settings)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "selected.yaml")
	require.NoError(t, os.WriteFile(path, contents, 0600))
	require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
}

func TestTapMediaRulesAllProfilesRejectBeforeDebugAndRuntime(t *testing.T) {
	for _, cmd := range []*cobra.Command{TapCmd, voipTapCmd, dnsTapCmd, httpTapCmd, tlsTapCmd, emailTapCmd, radiusTapCmd} {
		for _, field := range []string{"enabled", "processor_id", "rule_ttl", "max_lifetime", "clock_uncertainty", "max_rules", "max_bytes", "max_endpoints", "max_endpoints_per_rule", "max_subscribers", "subscription_buffer", "max_message_bytes", "max_snapshot_bytes"} {
			t.Run(cmd.Name()+"/"+field, func(t *testing.T) {
				tapMediaRuleFixture(t, cmd, map[string]any{field: 1.5})
				err := TapCmd.PersistentPreRunE(cmd, nil)
				require.ErrorContains(t, err, "tap.voip.media_rules."+field)
				require.NotContains(t, err.Error(), "SECRET")
				require.Nil(t, tapPreparedMediaRuleSettings(cmd))
			})
		}
	}
}

func TestTapMediaRulesAllProfilesPrepareZeroDefaultsBeforeDebug(t *testing.T) {
	defaults, err := (mediarules.Settings{}).Normalize()
	require.NoError(t, err)
	for _, cmd := range []*cobra.Command{TapCmd, voipTapCmd, dnsTapCmd, httpTapCmd, tlsTapCmd, emailTapCmd, radiusTapCmd} {
		t.Run(cmd.Name(), func(t *testing.T) {
			tapMediaRuleFixture(t, cmd, map[string]any{"enabled": false, "rule_ttl": 0, "max_lifetime": 0, "clock_uncertainty": 0, "max_rules": 0, "max_bytes": 0, "max_endpoints": 0, "max_endpoints_per_rule": 0, "max_subscribers": 0, "subscription_buffer": 0, "max_message_bytes": 0, "max_snapshot_bytes": 0})
			err := TapCmd.PersistentPreRunE(cmd, nil)
			require.ErrorContains(t, err, "debug")
			expected := defaults
			expected.ProcessorID = tapPreparedMediaRuleConfig(cmd).ProcessorID
			require.Equal(t, &expected, tapPreparedMediaRuleSettings(cmd))
		})
	}
}

func TestTapMediaRulesNullUnrepresentableAndEffectiveOverride(t *testing.T) {
	for _, raw := range []any{nil, true, []any{}, map[string]any{"max_rules": nil}, map[string]any{"subscription_buffer": math.MaxInt}} {
		tapMediaRuleFixture(t, TapCmd, raw)
		err := TapCmd.PersistentPreRunE(TapCmd, nil)
		require.ErrorContains(t, err, "tap.voip.media_rules")
		require.Nil(t, tapPreparedMediaRuleSettings(TapCmd))
	}
	tapMediaRuleFixture(t, voipTapCmd, map[string]any{"rule_ttl": nil})
	viper.Set("tap.voip.media_rules", map[string]any{"enabled": false, "max_rules": 7})
	err := TapCmd.PersistentPreRunE(voipTapCmd, nil)
	require.ErrorContains(t, err, "debug")
	prepared := tapPreparedMediaRuleSettings(voipTapCmd)
	require.NotNil(t, prepared)
	require.Equal(t, 7, prepared.MaxRules)
	prepared.MaxRules = 17
	require.Equal(t, 7, tapPreparedMediaRuleSettings(voipTapCmd).MaxRules, "prepared settings are detached values")
	// The runtime consumes that already checked candidate, rather than silently
	// coercing a changed shared leaf after preparation.
	viper.Set("tap.voip.media_rules.max_rules", true)
	config, err := resolveTapRuntimeMediaRules(processor.MediaRulesConfig{}, tapPreparedMediaRuleConfig(voipTapCmd))
	require.NoError(t, err)
	require.Equal(t, 7, config.MaxRules)
}

func TestTapMediaRulePublisherOptionsPreserveParentSelectionAndTypedBase(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	*viper.GetViper() = *viper.New()
	path := filepath.Join(t.TempDir(), "selected.yaml")
	require.NoError(t, os.WriteFile(path, []byte("tap:\n  voip:\n    media_rules:\n      max_rules: 9\n      sources: [{hunter_id: edge, interface: eth0, domain: 3, hunter_domain: 4}]\n      trailing_grace: 2s\n      call_timeout: 7s\n"), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
	base := processor.MediaRulesConfig{TrailingGrace: 3 * time.Second, CallTimeout: 8 * time.Second}
	prepared, err := cmdutil.ReadMediaRuleSettings(viper.GetViper(), "tap.voip.media_rules", base.Settings)
	require.NoError(t, err)
	config, err := resolveTapRuntimeMediaRules(base, &processor.MediaRulesConfig{Settings: prepared, Sources: []processor.MediaSourceMapping{{HunterID: "edge", Interface: "eth0", Domain: 3, HunterDomain: 4}}, TrailingGrace: 2 * time.Second, CallTimeout: 7 * time.Second})
	require.NoError(t, err)
	require.Equal(t, []processor.MediaSourceMapping{{HunterID: "edge", Interface: "eth0", Domain: 3, HunterDomain: 4}}, config.Sources)
	require.Equal(t, 2*time.Second, config.TrailingGrace)
	require.Equal(t, 7*time.Second, config.CallTimeout)
	viper.Set("tap.voip.media_rules", map[string]any{"max_rules": 7})
	var old processor.MediaRulesConfig
	require.NoError(t, viper.UnmarshalKey("tap.voip.media_rules", &old))
	config, err = resolveTapRuntimeMediaRules(processor.MediaRulesConfig{}, nil)
	require.NoError(t, err)
	require.Equal(t, old.Sources, config.Sources)
	require.Equal(t, old.TrailingGrace, config.TrailingGrace)
	require.Equal(t, old.CallTimeout, config.CallTimeout)
	require.Equal(t, 7, config.MaxRules)
	config, err = resolveTapRuntimeMediaRules(base, nil)
	require.NoError(t, err)
	require.Equal(t, 3*time.Second, config.TrailingGrace)
	require.Equal(t, 8*time.Second, config.CallTimeout)
}

func TestTapMediaRulePublisherAllProfilesRefuseBeforeDebug(t *testing.T) {
	for _, cmd := range []*cobra.Command{TapCmd, voipTapCmd, dnsTapCmd, httpTapCmd, tlsTapCmd, emailTapCmd, radiusTapCmd} {
		for _, options := range []map[string]any{
			{"sources": nil}, {"sources": []any{map[string]any{"hunter_id": "edge", "interface": "eth0", "hunter_domain": uint64(math.MaxUint32) + 1}}},
			{"sources": []any{map[string]any{"hunter_id": true, "interface": "eth0"}}}, {"sources": []any{nil}},
			{"trailing_grace": -1}, {"call_timeout": "0.1ns"}, {"enabled": true},
			{"sources": []processor.MediaSourceMapping{{HunterID: "*", Interface: "eth0", Domain: 1}, {HunterID: "edge", Interface: "eth1", Domain: 2}}},
		} {
			t.Run(cmd.Name(), func(t *testing.T) {
				tapMediaRuleFixture(t, cmd, options)
				err := TapCmd.PersistentPreRunE(cmd, nil)
				require.Error(t, err)
				require.NotContains(t, err.Error(), "debug")
				require.NotContains(t, err.Error(), "SECRET")
				require.Nil(t, tapPreparedMediaRuleConfig(cmd))
			})
		}
	}
}

func TestTapMediaRuleImplicitEnableAndCompleteCandidateOwnership(t *testing.T) {
	tapMediaRuleFixture(t, voipTapCmd, map[string]any{"enabled": false})
	viper.Set("tap.voip.media_policy", "processor")
	err := TapCmd.PersistentPreRunE(voipTapCmd, nil)
	require.ErrorContains(t, err, "source mappings")
	require.Nil(t, tapPreparedMediaRuleConfig(voipTapCmd))
	viper.Set("tap.tap_id", "actual-tap")
	input := []*processor.MediaSourceMapping{{HunterID: "*", Interface: "eth0", Domain: math.MaxUint32}}
	viper.Set("tap.voip.media_rules", map[string]any{"enabled": false, "sources": input, "trailing_grace": 0, "call_timeout": 0})
	require.ErrorContains(t, TapCmd.PersistentPreRunE(voipTapCmd, nil), "debug")
	input[0].Domain = 1
	viper.Set("tap.voip.media_rules", true)
	viper.Set("tap.tap_id", "late-id")
	config, err := tapMediaRuleCommandConfig(voipTapCmd)
	require.NoError(t, err)
	require.True(t, config.Enabled)
	require.Equal(t, "actual-tap", config.ProcessorID)
	require.EqualValues(t, uint32(math.MaxUint32), config.Sources[0].Domain)
	require.Equal(t, 5*time.Second, config.TrailingGrace)
	require.Equal(t, 30*time.Minute, config.CallTimeout)
	runtime, err := resolveTapRuntimeMediaRules(processor.MediaRulesConfig{}, tapPreparedMediaRuleConfig(voipTapCmd))
	require.NoError(t, err)
	require.Equal(t, config, runtime)
	runtime.Sources[0].Domain = 3
	require.EqualValues(t, uint32(math.MaxUint32), tapPreparedMediaRuleConfig(voipTapCmd).Sources[0].Domain)
	id, err := tapMediaRuleProcessorID(voipTapCmd)
	require.NoError(t, err)
	require.Equal(t, "actual-tap", id)
}

func TestTapMediaRuleActualProtocolIdentityDefaults(t *testing.T) {
	previous, previousID, previousDeprecated := *viper.GetViper(), tapID, tapIDDeprecated
	t.Cleanup(func() { *viper.GetViper(), tapID, tapIDDeprecated = previous, previousID, previousDeprecated })
	*viper.GetViper() = *viper.New()
	tapID, tapIDDeprecated = "", ""
	host, err := os.Hostname()
	require.NoError(t, err)
	for _, cmd := range []*cobra.Command{TapCmd, voipTapCmd, dnsTapCmd, httpTapCmd, tlsTapCmd, emailTapCmd, radiusTapCmd} {
		id, err := resolveTapMediaRuleProcessorID(cmd)
		require.NoError(t, err)
		suffix := "-" + cmd.Name() + "-tap"
		if cmd == TapCmd || cmd == radiusTapCmd {
			suffix = "-tap"
		}
		require.Equal(t, host+suffix, id)
	}
}

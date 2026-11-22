//go:build processor || all

package process

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestProcessMediaRulesRejectBeforeDebugOrRuntime(t *testing.T) {
	previous := *viper.GetViper()
	previousContext := ProcessCmd.Context()
	t.Cleanup(func() { *viper.GetViper() = previous; ProcessCmd.SetContext(previousContext) })
	for _, tc := range []struct {
		key   string
		value any
	}{
		{"enabled", 1}, {"processor_id", true}, {"rule_ttl", 1.5}, {"max_lifetime", true}, {"clock_uncertainty", -1},
		{"max_rules", true}, {"max_bytes", 1.5}, {"max_endpoints", -1}, {"max_endpoints_per_rule", "SECRET-invalid"}, {"max_subscribers", false}, {"subscription_buffer", uint64(^uint64(0))}, {"max_message_bytes", 127}, {"max_snapshot_bytes", 1},
	} {
		t.Run(tc.key, func(t *testing.T) {
			viper.Reset()
			ProcessCmd.SetContext(context.Background())
			viper.Set("processor.insecure", true)
			viper.Set("processor.debug_listen", "0.0.0.0:0")
			viper.Set("processor.voip.media_rules."+tc.key, tc.value)
			err := ProcessCmd.PreRunE(ProcessCmd, nil)
			require.ErrorContains(t, err, "processor.voip.media_rules")
			require.NotContains(t, err.Error(), "SECRET")
			require.NotContains(t, err.Error(), "debug")
			require.ErrorContains(t, runProcess(ProcessCmd, nil), "processor.voip.media_rules", "direct runtime entry also validates before construction")
		})
	}
}
func TestProcessMediaRuleSecurityPrecedence(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	viper.Set("processor.insecure", "SECRET-invalid")
	viper.Set("processor.voip.media_rules.enabled", 7)
	err := ProcessCmd.PreRunE(ProcessCmd, nil)
	require.ErrorContains(t, err, "processor.insecure")
	require.NotContains(t, err.Error(), "media_rules")
	require.NotContains(t, err.Error(), "SECRET")
}
func TestProcessMediaRulePreparedSettingsAreNotWeaklyReread(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	viper.Set("processor.voip.media_rules.enabled", true)
	viper.Set("processor.voip.media_rules.processor_id", "central")
	viper.Set("processor.voip.media_rules.rule_ttl", "2s")
	viper.Set("processor.voip.media_rules.max_lifetime", "10s")
	viper.Set("processor.voip.media_rules.max_rules", 0)
	cmd := &cobra.Command{Use: "process"}
	require.NoError(t, prepareProcessMediaRuleSettings(cmd))
	settings, err := processMediaRuleSettings(cmd)
	require.NoError(t, err)
	require.True(t, settings.Enabled)
	require.Equal(t, 2*time.Second, settings.RuleTTL)
	require.Equal(t, 10000, settings.MaxRules)
	viper.Set("processor.voip.media_rules.enabled", 1)
	viper.Set("processor.voip.media_rules.rule_ttl", true)
	viper.Set("processor.voip.media_rules.sources", []map[string]any{{"hunter_id": "edge", "interface": "eth0", "domain": 7, "hunter_domain": 0}})
	viper.Set("processor.voip.media_rules.trailing_grace", "3s")
	viper.Set("processor.voip.media_rules.call_timeout", "9s")
	cached, err := processMediaRuleSettings(cmd)
	require.NoError(t, err)
	require.Equal(t, settings, cached)
	publication, err := processMediaRulePublication(viper.GetViper(), cached)
	require.NoError(t, err)
	require.Equal(t, settings, publication.Settings)
	require.Len(t, publication.Sources, 1)
	require.Equal(t, "edge", publication.Sources[0].HunterID)
	require.EqualValues(t, 7, publication.Sources[0].Domain)
	require.Zero(t, publication.Sources[0].HunterDomain)
	require.Equal(t, 3*time.Second, publication.TrailingGrace)
	require.Equal(t, 9*time.Second, publication.CallTimeout)
}
func TestProcessMediaRuleOmissionUsesExistingDefaults(t *testing.T) {
	settings, err := resolveProcessMediaRuleSettings(viper.New())
	require.NoError(t, err)
	defaults, err := (mediarules.Settings{}).Normalize()
	require.NoError(t, err)
	require.Equal(t, defaults, settings)
	publication, err := processMediaRulePublication(viper.New(), settings)
	require.NoError(t, err)
	require.Equal(t, settings, publication.Settings)
	require.Nil(t, publication.Sources)
	require.Zero(t, publication.CallTimeout)
	require.Zero(t, publication.TrailingGrace)
}

func TestProcessMediaRulePublisherOptionsMatchSelectedParent(t *testing.T) {
	const prefix = "processor.voip.media_rules"
	for _, replacement := range []map[string]any{
		{"max_rules": 7, "enabled": false},
		{"max_rules": 7, "sources": []map[string]any{{"hunter_id": "replacement", "interface": "eth1", "domain": 8, "hunter_domain": 0}}},
		{"max_rules": 7, "trailing_grace": "4s"},
		{"max_rules": 7, "call_timeout": "8s"},
	} {
		v := viper.New()
		v.SetConfigType("yaml")
		require.NoError(t, v.ReadConfig(strings.NewReader(`processor:
  voip:
    media_rules:
      max_rules: 42
      sources:
        - hunter_id: lower-source
          interface: eth0
          domain: 7
          hunter_domain: 1
      trailing_grace: 3s
      call_timeout: 9s
`)))
		v.Set(prefix, replacement)
		var prior processor.MediaRulesConfig
		require.NoError(t, v.UnmarshalKey(prefix, &prior), "the old parent decoder is the compatibility reference")
		settings, err := resolveProcessMediaRuleSettings(v)
		require.NoError(t, err)
		got, err := processMediaRulePublication(v, settings)
		require.NoError(t, err)
		require.Equal(t, prior.Sources, got.Sources, "omitted higher-priority source mappings must not borrow lower authority")
		require.Equal(t, prior.TrailingGrace, got.TrailingGrace)
		require.Equal(t, prior.CallTimeout, got.CallTimeout)
		require.Equal(t, settings, got.Settings)
	}
}

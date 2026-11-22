//go:build hunter || all

package hunt

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterMediaRulesAllProfilesRejectBeforeDebugAndRuntime(t *testing.T) {
	for _, protocol := range []string{"generic", "voip", "dns", "http", "tls", "email", "radius"} {
		for _, field := range []string{"enabled", "processor_id", "rule_ttl", "max_lifetime", "clock_uncertainty", "max_rules", "max_bytes", "max_endpoints", "max_endpoints_per_rule", "max_subscribers", "subscription_buffer", "max_message_bytes", "max_snapshot_bytes"} {
			t.Run(protocol+"/"+field, func(t *testing.T) {
				f := newHunterPreflightFixture(t, protocol)
				setHunterPreflightLeaf(f.settings, "hunter.voip.media_rules."+field, 1.5)
				setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "SECRET-invalid-debug-address")
				f.load(t)
				f.command.SetArgs(nil)
				err := f.command.Execute()
				require.ErrorContains(t, err, "hunter.voip.media_rules."+field)
				require.NotContains(t, err.Error(), "SECRET")
				require.Zero(t, f.runtimeEntered)
				f.assertNoStores(t)
			})
		}
	}
}

func TestHunterMediaRulesAllProfilesPreserveExplicitZeroDefaults(t *testing.T) {
	defaults, err := (mediarules.Settings{}).Normalize()
	require.NoError(t, err)
	for _, protocol := range []string{"generic", "voip", "dns", "http", "tls", "email", "radius"} {
		t.Run(protocol, func(t *testing.T) {
			f := newHunterPreflightFixture(t, protocol)
			setHunterPreflightLeaf(f.settings, "hunter.voip.media_rules", map[string]any{"enabled": false, "processor_id": "", "rule_ttl": 0, "max_lifetime": "0s", "clock_uncertainty": 0, "max_rules": 0, "max_bytes": 0, "max_endpoints": 0, "max_endpoints_per_rule": 0, "max_subscribers": 0, "subscription_buffer": 0, "max_message_bytes": 0, "max_snapshot_bytes": 0})
			f.load(t)
			f.command.SetArgs(nil)
			require.NoError(t, f.command.Execute())
			require.Equal(t, 1, f.runtimeEntered)
			require.Equal(t, defaults, f.effective.MediaRules)
			f.assertNoStores(t)
		})
	}
}

func TestHunterMediaRulesNullOverflowAndOverridesBeforeRuntime(t *testing.T) {
	for _, raw := range []any{nil, false, []any{}, map[string]any{"max_rules": nil}, map[string]any{"subscription_buffer": math.MaxInt}, map[string]any{"rule_ttl": "0.1ns"}} {
		f := newHunterPreflightFixture(t, "generic")
		setHunterPreflightLeaf(f.settings, "hunter.voip.media_rules", raw)
		f.load(t)
		f.command.SetArgs(nil)
		err := f.command.Execute()
		require.ErrorContains(t, err, "hunter.voip.media_rules")
		require.Zero(t, f.runtimeEntered)
		f.assertNoStores(t)
	}
	f := newHunterPreflightFixture(t, "voip")
	setHunterPreflightLeaf(f.settings, "hunter.voip.media_rules", map[string]any{"rule_ttl": nil, "max_rules": false})
	f.load(t)
	viper.Set("hunter.voip.media_rules", map[string]any{"max_rules": "7", "enabled": false})
	f.command.SetArgs(nil)
	require.NoError(t, f.command.Execute())
	require.Equal(t, 7, f.effective.MediaRules.MaxRules)
	f.assertNoStores(t)
}

func TestHunterMediaRulesModeIssuerAndTransportRejectBeforeDebug(t *testing.T) {
	for _, test := range []struct {
		name, protocol, media, issuer, message string
		enabled                                bool
	}{
		{"wrong mode", "generic", "", "", "VoIP capture mode", true},
		{"wrong policy", "voip", "local", "receiver", "media-policy processor", true},
		{"missing issuer", "voip", "processor", "", "processor_id", false},
		{"insecure issuer", "voip", "processor", "receiver", "verified mutual TLS", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newHunterPreflightFixture(t, test.protocol)
			setHunterPreflightLeaf(f.settings, "hunter.voip.media_rules", map[string]any{"enabled": test.enabled, "processor_id": test.issuer})
			if test.media != "" {
				setHunterPreflightLeaf(f.settings, "hunter.voip.media_policy", test.media)
			}
			setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "SECRET-invalid-debug-address")
			f.load(t)
			f.command.SetArgs(nil)
			err := f.command.Execute()
			require.ErrorContains(t, err, test.message)
			require.NotContains(t, err.Error(), "SECRET")
			require.Zero(t, f.runtimeEntered)
			f.assertNoStores(t)
		})
	}
}

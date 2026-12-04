//go:build hunter || all

package hunt

import (
	"os"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/testutil/durationfixture"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func hunterSIPPriorityFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v, flags := hunterCommonFixture(t)
	for _, env := range []string{sipPromotionFlowsSetting.Environment, sipPromotionIdleSetting.Environment, sipPortHintsSetting.Environment, sipPartialHintsSetting.Environment, sipCleartextPortsSetting.Environment} {
		t.Setenv(env, "")
		require.NoError(t, os.Unsetenv(env))
	}
	registerHunterSIPPriorityFlags(flags)
	require.NoError(t, bindHunterSIPPrioritySettings(v, flags))
	return v, flags
}

func TestHunterSIPPriorityDefaultsAndPrecedence(t *testing.T) {
	v, flags := hunterSIPPriorityFixture(t)
	v.AutomaticEnv()
	t.Setenv("HUNTER.SIP_PRIORITY.PROMOTION_IDLE_TIMEOUT", "PRIVATE-invalid")
	t.Setenv("HUNTER.SIP_PRIORITY.CLEARTEXT_PORTS", "PRIVATE-invalid")
	c, err := resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, 4096, c.SIPPriority.PromotionMaxFlows)
	require.Equal(t, 120*time.Second, c.SIPPriority.PromotionIdleTimeout)
	require.False(t, c.SIPPriority.PortHints)
	require.False(t, c.SIPPriority.PartialPrefixHints)
	require.Equal(t, []uint16{5060}, c.SIPPriority.CleartextPorts)
	loadEventSpoolAgeYAML(t, v, `hunter:
  sip_priority:
    promotion_max_flows: 42
    promotion_idle_timeout: 31s
    port_hints: true
    partial_prefix_hints: true
    cleartext_ports: ["5070", "5071"]
`)
	c, err = resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, 42, c.SIPPriority.PromotionMaxFlows)
	require.Equal(t, 31*time.Second, c.SIPPriority.PromotionIdleTimeout)
	require.True(t, c.SIPPriority.PortHints)
	require.True(t, c.SIPPriority.PartialPrefixHints)
	require.Equal(t, []uint16{5070, 5071}, c.SIPPriority.CleartextPorts)
	t.Setenv(sipPromotionFlowsSetting.Environment, "73")
	t.Setenv(sipPromotionIdleSetting.Environment, "41s")
	t.Setenv(sipPortHintsSetting.Environment, "FaLsE")
	t.Setenv(sipPartialHintsSetting.Environment, "FaLsE")
	t.Setenv(sipCleartextPortsSetting.Environment, "5080,5081")
	c, err = resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, 73, c.SIPPriority.PromotionMaxFlows)
	require.Equal(t, 41*time.Second, c.SIPPriority.PromotionIdleTimeout)
	require.False(t, c.SIPPriority.PortHints)
	require.False(t, c.SIPPriority.PartialPrefixHints)
	require.Equal(t, []uint16{5080, 5081}, c.SIPPriority.CleartextPorts)
	for _, setting := range []struct{ flag, value string }{
		{sipPromotionFlowsSetting.Flag, "13"}, {sipPromotionIdleSetting.Flag, "1ns"},
		{sipPortHintsSetting.Flag, "false"}, {sipPartialHintsSetting.Flag, "false"},
		{sipCleartextPortsSetting.Flag, "5090,5091"},
	} {
		require.NoError(t, flags.Set(setting.flag, setting.value))
	}
	for _, env := range []string{sipPromotionFlowsSetting.Environment, sipPromotionIdleSetting.Environment, sipPortHintsSetting.Environment, sipPartialHintsSetting.Environment, sipCleartextPortsSetting.Environment} {
		t.Setenv(env, "SECRET-invalid")
	}
	loadEventSpoolAgeYAML(t, v, `hunter:
  sip_priority:
    promotion_max_flows: null
    promotion_idle_timeout: [SECRET]
    port_hints: 1
    partial_prefix_hints: {SECRET: true}
    cleartext_ports: false
`)
	c, err = resolveHunterCommonConfig(v, flags)
	require.NoError(t, err, "explicit flags override malformed lower sources")
	require.Equal(t, 13, c.SIPPriority.PromotionMaxFlows)
	require.Equal(t, time.Nanosecond, c.SIPPriority.PromotionIdleTimeout)
	require.False(t, c.SIPPriority.PortHints)
	require.False(t, c.SIPPriority.PartialPrefixHints)
	require.Equal(t, []uint16{5090, 5091}, c.SIPPriority.CleartextPorts)
}

func TestHunterSIPPriorityRejectsMalformedSettings(t *testing.T) {
	for _, tc := range []struct {
		key    string
		values []string
	}{
		{sipPromotionFlowsSetting.Key, []string{"0", "-1", "1.5", "true", "null", "[SECRET]", "{SECRET: true}", "' 3'", "'+3'", "'1e2'", "18446744073709551615"}},
		{sipPromotionIdleSetting.Key, []string{"0", "1", "'0s'", "'-0s'", "'-1s'", "'0.5ns'", "'1hSECRET'", "' 1s'", "'" + durationfixture.Overflow() + "'", "true", "null", "[SECRET]", "{SECRET: true}"}},
		{sipPortHintsSetting.Key, []string{"0", "1", "'yes'", "''", "null", "[SECRET]", "{SECRET: true}"}},
		{sipPartialHintsSetting.Key, []string{"0", "1", "'yes'", "''", "null", "[SECRET]", "{SECRET: true}"}},
		{sipCleartextPortsSetting.Key, []string{"5060", "[5060]", "['0']", "['65536']", "['+5060']", "['5e3']", "[' 5060']", "['']", "true", "null", "{SECRET: true}"}},
	} {
		t.Run(tc.key, func(t *testing.T) {
			for _, raw := range tc.values {
				v, flags := hunterSIPPriorityFixture(t)
				loadEventSpoolAgeYAML(t, v, hunterSettingYAML(tc.key, raw))
				_, err := resolveHunterCommonConfig(v, flags)
				require.ErrorContains(t, err, tc.key, raw)
				require.NotContains(t, err.Error(), "SECRET")
			}
		})
	}
	for _, raw := range []string{"null", "42", "true", "[SECRET]"} {
		v, flags := hunterSIPPriorityFixture(t)
		loadEventSpoolAgeYAML(t, v, hunterSettingYAML("hunter.sip_priority", raw))
		_, err := resolveHunterCommonConfig(v, flags)
		require.ErrorContains(t, err, "hunter.sip_priority")
		require.NotContains(t, err.Error(), "SECRET")
	}
}

func TestHunterSIPPriorityFlagContractAndFailedSetPreservesValue(t *testing.T) {
	_, flags := hunterSIPPriorityFixture(t)
	for _, tc := range []struct {
		flag, kind string
		invalid    []string
	}{
		{sipPromotionFlowsSetting.Flag, "int", []string{"0", "-1", "+1", "1e2", "SECRET"}},
		{sipPromotionIdleSetting.Flag, "duration", []string{"0", "0s", "-0s", "-0.5ns", "0.5ns", "SECRET"}},
		{sipPortHintsSetting.Flag, "bool", []string{"1", "0", "on", "SECRET"}},
		{sipPartialHintsSetting.Flag, "bool", []string{"1", "0", "on", "SECRET"}},
		{sipCleartextPortsSetting.Flag, "stringSlice", []string{"0", "65536", "+5060", " 5060", "5060\n5070", "\n5060", "5060\n\n", "SECRET"}},
	} {
		flag := flags.Lookup(tc.flag)
		require.Equal(t, tc.kind, flag.Value.Type())
		if tc.kind == "bool" {
			require.Equal(t, "true", flag.NoOptDefVal)
		}
		before := flag.Value.String()
		for _, text := range tc.invalid {
			require.Error(t, flag.Value.Set(text), tc.flag)
			require.Equal(t, before, flag.Value.String(), "failed parsing must not mutate selected settings")
		}
	}
	require.NoError(t, flags.Set(sipCleartextPortsSetting.Flag, ""))
	c, err := resolveHunterSIPPriorityConfig(viper.New(), flags)
	require.NoError(t, err)
	require.NotNil(t, c.CleartextPorts)
	require.Empty(t, c.CleartextPorts, "explicit empty ports disable port matches")
}

func TestHunterSIPPriorityBeforeDebugAndOwnedAcrossProtocols(t *testing.T) {
	v, flags := hunterSIPPriorityFixture(t)
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper(), eventPolicyFlags = previous, previousFlags })
	*viper.GetViper(), eventPolicyFlags = *v, flags
	require.NoError(t, flags.Set("debug-listen", "0.0.0.0:0"))
	t.Setenv(sipPromotionFlowsSetting.Environment, "0")
	err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
	require.ErrorContains(t, err, sipPromotionFlowsSetting.Key)
	require.NotContains(t, err.Error(), "debug")
	t.Setenv(sipPromotionFlowsSetting.Environment, "16")
	require.NoError(t, flags.Set(sipCleartextPortsSetting.Flag, "5060,5070"))
	common, err := resolveHunterCommonConfig(viper.GetViper(), flags)
	require.NoError(t, err)
	t.Setenv(sipPromotionFlowsSetting.Environment, "SECRET")
	for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
		c, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, "port 53"), common)
		require.NoError(t, err, protocol)
		require.Equal(t, 16, c.SIPPriority.PromotionMaxFlows)
		require.Equal(t, []uint16{5060, 5070}, c.SIPPriority.CleartextPorts)
		c.SIPPriority.CleartextPorts[0] = 1234
		require.Equal(t, uint16(5060), common.SIPPriority.CleartextPorts[0])
	}
	var candidate hunter.Config
	common.apply(&candidate)
	candidate.SIPPriority.CleartextPorts[0] = 1234
	require.Equal(t, uint16(5060), common.SIPPriority.CleartextPorts[0])
	require.Equal(t, "SECRET", os.Getenv(sipPromotionFlowsSetting.Environment), "typed projection must not rewrite raw input")
}

func TestHunterSIPPriorityRejectsMalformedEnvironment(t *testing.T) {
	for _, tc := range []struct {
		key, environment string
		invalid          []string
	}{
		{sipPromotionFlowsSetting.Key, sipPromotionFlowsSetting.Environment, []string{"", "0", "-1", "+1", "1.5", "1e2", "SECRET"}},
		{sipPromotionIdleSetting.Key, sipPromotionIdleSetting.Environment, []string{"", "0", "-1s", "0.5ns", durationfixture.Overflow(), "SECRET"}},
		{sipPortHintsSetting.Key, sipPortHintsSetting.Environment, []string{"", "1", "on", "SECRET"}},
		{sipPartialHintsSetting.Key, sipPartialHintsSetting.Environment, []string{"", "0", "off", "SECRET"}},
		{sipCleartextPortsSetting.Key, sipCleartextPortsSetting.Environment, []string{"", "0", "65536", "5060,SECRET", "5060\n5070", "[5060]"}},
	} {
		t.Run(tc.key, func(t *testing.T) {
			v, flags := hunterSIPPriorityFixture(t)
			for _, text := range tc.invalid {
				t.Setenv(tc.environment, text)
				_, err := resolveHunterCommonConfig(v, flags)
				require.ErrorContains(t, err, tc.key)
				require.NotContains(t, err.Error(), "SECRET")
			}
		})
	}
}

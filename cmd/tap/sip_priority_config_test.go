//go:build tap || all

package tap

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapSIPPriorityFixture(t *testing.T, yaml string) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	flags := pflag.NewFlagSet("sip-priority", pflag.ContinueOnError)
	registerTapSIPPriorityFlags(flags)
	require.NoError(t, bindTapSIPPrioritySettings(v, flags))
	if yaml != "" {
		path := filepath.Join(t.TempDir(), "tap.yaml")
		require.NoError(t, os.WriteFile(path, []byte(yaml), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(v, path))
	}
	return v, flags
}

func TestTapSIPPriorityDefaultsAndExplicitSources(t *testing.T) {
	v, flags := tapSIPPriorityFixture(t, "")
	got, err := resolveTapSIPPriorityConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, capture.SIPPriorityConfig{PromotionMaxFlows: 4096, PromotionIdleTimeout: 120 * time.Second, CleartextPorts: []uint16{5060}}, got)
	require.NoError(t, v.ReadConfig(strings.NewReader(`tap:
  sip_priority:
    promotion_max_flows: 17
    promotion_idle_timeout: 3s
    port_hints: true
    partial_prefix_hints: true
    cleartext_ports: ['5070', '5080', '5070']
`)))
	got, err = resolveTapSIPPriorityConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, capture.SIPPriorityConfig{PromotionMaxFlows: 17, PromotionIdleTimeout: 3 * time.Second, PortHints: true, PartialPrefixHints: true, CleartextPorts: []uint16{5070, 5080}}, got)

	t.Setenv(sipPromotionFlowsSetting.Environment, "23")
	t.Setenv(sipPromotionIdleSetting.Environment, "4s")
	t.Setenv(sipPortHintsSetting.Environment, "FALSE")
	t.Setenv(sipPartialHintsSetting.Environment, "false")
	t.Setenv(sipCleartextPortsSetting.Environment, `"5090","65535"`)
	got, err = resolveTapSIPPriorityConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, capture.SIPPriorityConfig{PromotionMaxFlows: 23, PromotionIdleTimeout: 4 * time.Second, CleartextPorts: []uint16{5090, 65535}}, got)

	for flag, value := range map[string]string{
		sipPromotionFlowsSetting.Flag: "29", sipPromotionIdleSetting.Flag: "5s",
		sipPortHintsSetting.Flag: "true", sipPartialHintsSetting.Flag: "false",
		sipCleartextPortsSetting.Flag: "",
	} {
		require.NoError(t, flags.Set(flag, value))
	}
	got, err = resolveTapSIPPriorityConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, 29, got.PromotionMaxFlows)
	require.Equal(t, 5*time.Second, got.PromotionIdleTimeout)
	require.True(t, got.PortHints)
	require.False(t, got.PartialPrefixHints)
	require.NotNil(t, got.CleartextPorts)
	require.Empty(t, got.CleartextPorts, "explicit empty ports must not restore the default")
	require.Equal(t, "[]", flags.Lookup(sipCleartextPortsSetting.Flag).Value.String())
}

func TestTapSIPPriorityStrictSources(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"promotion_max_flows", "0"}, {"promotion_max_flows", "true"}, {"promotion_max_flows", "1.5"}, {"promotion_max_flows", "'18446744073709551616'"},
		{"promotion_idle_timeout", "0"}, {"promotion_idle_timeout", "'0s'"}, {"promotion_idle_timeout", "'0.1ns'"}, {"promotion_idle_timeout", "'999999999999999999h'"},
		{"port_hints", "1"}, {"partial_prefix_hints", "'yes'"},
		{"cleartext_ports", "[5060]"}, {"cleartext_ports", "['0']"}, {"cleartext_ports", "['65536']"}, {"cleartext_ports", "['+5060']"}, {"cleartext_ports", "[' 5060']"}, {"cleartext_ports", "'5060'"},
	} {
		t.Run(tc.key+"/"+tc.value, func(t *testing.T) {
			v, flags := tapSIPPriorityFixture(t, "tap:\n  sip_priority:\n    "+tc.key+": "+tc.value+"\n")
			_, err := resolveTapSIPPriorityConfig(v, flags)
			require.ErrorContains(t, err, "tap.sip_priority."+tc.key)
		})
	}
	for _, yaml := range []string{"tap: null\n", "tap: false\n", "tap: []\n", "tap:\n  sip_priority: null\n", "tap:\n  sip_priority: []\n", "tap:\n  sip_priority: 'unknown'\n"} {
		t.Run(yaml, func(t *testing.T) {
			v, flags := tapSIPPriorityFixture(t, yaml)
			_, err := resolveTapSIPPriorityConfig(v, flags)
			require.ErrorContains(t, err, "tap.sip_priority")
		})
	}
	for _, key := range []string{"promotion_max_flows", "promotion_idle_timeout", "port_hints", "partial_prefix_hints", "cleartext_ports"} {
		t.Run(key+"/null", func(t *testing.T) {
			v, flags := tapSIPPriorityFixture(t, "tap:\n  sip_priority:\n    "+key+": null\n")
			_, err := resolveTapSIPPriorityConfig(v, flags)
			require.ErrorContains(t, err, "tap.sip_priority."+key)
		})
	}
}

func TestTapSIPPriorityEnvironmentAndCLIOverrideInvalidFile(t *testing.T) {
	v, flags := tapSIPPriorityFixture(t, "tap:\n  sip_priority: null\n")
	values := []struct{ flag, environment, value string }{
		{sipPromotionFlowsSetting.Flag, sipPromotionFlowsSetting.Environment, "7"},
		{sipPromotionIdleSetting.Flag, sipPromotionIdleSetting.Environment, "1s"},
		{sipPortHintsSetting.Flag, sipPortHintsSetting.Environment, "false"},
		{sipPartialHintsSetting.Flag, sipPartialHintsSetting.Environment, "false"},
		{sipCleartextPortsSetting.Flag, sipCleartextPortsSetting.Environment, "5070"},
	}
	for _, value := range values {
		t.Setenv(value.environment, value.value)
	}
	got, err := resolveTapSIPPriorityConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, 7, got.PromotionMaxFlows)
	for _, value := range values {
		t.Setenv(value.environment, "")
		_, err = resolveTapSIPPriorityConfig(v, flags)
		require.Error(t, err, "an explicitly empty environment value must fail")
		require.NoError(t, flags.Set(value.flag, value.value))
	}
	got, err = resolveTapSIPPriorityConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, []uint16{5070}, got.CleartextPorts)
}

func TestTapSIPPriorityFlagValidationIsAtomicAndRedacted(t *testing.T) {
	for _, tc := range []struct{ flag, invalid string }{
		{sipPromotionFlowsSetting.Flag, "+1"}, {sipPromotionFlowsSetting.Flag, "0"}, {sipPromotionFlowsSetting.Flag, "SECRET-count"},
		{sipPromotionIdleSetting.Flag, "0s"}, {sipPromotionIdleSetting.Flag, "-1s"}, {sipPromotionIdleSetting.Flag, "SECRET-duration"},
		{sipPortHintsSetting.Flag, "1"}, {sipPartialHintsSetting.Flag, "SECRET-bool"},
		{sipCleartextPortsSetting.Flag, "5060,SECRET-port"},
		{sipCleartextPortsSetting.Flag, "\n5060"}, {sipCleartextPortsSetting.Flag, "5060\n\n"}, {sipCleartextPortsSetting.Flag, "5060\r"},
	} {
		t.Run(tc.flag+"/"+tc.invalid, func(t *testing.T) {
			command := &cobra.Command{Use: "tap", RunE: func(*cobra.Command, []string) error { t.Fatal("invalid flag reached runtime"); return nil }}
			registerTapSIPPriorityFlags(command.Flags())
			cmdutil.InstallSecurityFlagErrors(command)
			installTapSIPPriorityFlagErrors(command)
			flag := command.Flags().Lookup(tc.flag)
			before := flag.Value.String()
			command.SetOut(&bytes.Buffer{})
			command.SetErr(&bytes.Buffer{})
			command.SetArgs([]string{"--" + tc.flag + "=" + tc.invalid})
			err := command.Execute()
			require.ErrorContains(t, err, "tap.sip_priority.")
			require.NotContains(t, err.Error(), "SECRET")
			require.Equal(t, before, flag.Value.String())
			require.False(t, flag.Changed)
		})
	}
}

func TestTapSIPPriorityPrecedesDebugAndReachesEveryProtocol(t *testing.T) {
	previous := *viper.GetViper()
	previousFlags := filterStoreFlags
	t.Cleanup(func() { *viper.GetViper() = previous; filterStoreFlags = previousFlags })
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	v, flags := tapSIPPriorityFixture(t, "tap:\n  sip_priority:\n    promotion_max_flows: 0\n  debug_listen: 0.0.0.0:0\n")
	*viper.GetViper() = *v
	filterStoreFlags = flags
	err := TapCmd.PersistentPreRunE(TapCmd, nil)
	require.ErrorContains(t, err, sipPromotionFlowsSetting.Key)
	require.NotContains(t, err.Error(), "debug")
	for _, actual := range []*cobra.Command{dnsTapCmd, tlsTapCmd, httpTapCmd, emailTapCmd, voipTapCmd} {
		require.Nil(t, actual.PersistentPreRunE, "a child hook must not skip the common preflight")
		require.Nil(t, actual.PersistentPreRun)
		parent := &cobra.Command{Use: "tap", PersistentPreRunE: TapCmd.PersistentPreRunE}
		parent.SetOut(&bytes.Buffer{})
		parent.SetErr(&bytes.Buffer{})
		parent.AddCommand(&cobra.Command{Use: actual.Use, RunE: func(*cobra.Command, []string) error {
			t.Fatal("invalid SIP priority reached protocol runtime")
			return nil
		}})
		parent.SetArgs([]string{actual.Use})
		require.ErrorContains(t, parent.Execute(), sipPromotionFlowsSetting.Key, actual.Use)
	}

	v, flags = tapSIPPriorityFixture(t, "tap:\n  sip_priority:\n    promotion_max_flows: 13\n    promotion_idle_timeout: 7s\n    port_hints: true\n    partial_prefix_hints: true\n    cleartext_ports: ['5070']\n")
	*viper.GetViper() = *v
	filterStoreFlags = flags
	for _, name := range []string{"generic", "voip", "dns", "tls", "http", "email", "radius"} {
		config, err := tapSourceConfigChecked(processor.Config{}, "", protocolcatalog.MustLookup(name))
		require.NoError(t, err, name)
		require.Equal(t, capture.SIPPriorityConfig{PromotionMaxFlows: 13, PromotionIdleTimeout: 7 * time.Second, PortHints: true, PartialPrefixHints: true, CleartextPorts: []uint16{5070}}, config.SIPPriority, name)
		config.SIPPriority.CleartextPorts[0] = 1
	}
	// Resolving a runtime candidate must not publish values into Viper or
	// retain a caller-owned port slice.
	require.Equal(t, []any{"5070"}, v.Get("tap.sip_priority.cleartext_ports"))
}

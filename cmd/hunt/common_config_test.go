//go:build hunter || all

package hunt

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func hunterCommonFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v := viper.New()
	flags := pflag.NewFlagSet("hunter-common", pflag.ContinueOnError)
	for _, field := range new(hunterCommonConfig).stringFields() {
		t.Setenv(field.setting.Environment, "")
		require.NoError(t, os.Unsetenv(field.setting.Environment))
		flags.String(field.setting.Flag, field.setting.Default, "")
	}
	t.Setenv(hunterInterfacesSetting.Environment, "")
	require.NoError(t, os.Unsetenv(hunterInterfacesSetting.Environment))
	flags.StringSlice("interface", []string{"any"}, "")
	flags.String("hunter-id", "", "")
	require.NoError(t, bindHunterCommonSettings(v, flags))
	return v, flags
}

func commonValue(c *hunterCommonConfig, key string) string {
	for _, field := range c.stringFields() {
		if field.setting.Key == key {
			return *field.destination
		}
	}
	panic("unknown test setting")
}

func TestHunterCommonStringSources(t *testing.T) {
	for _, field := range new(hunterCommonConfig).stringFields() {
		setting := field.setting
		t.Run(setting.Key, func(t *testing.T) {
			v, flags := hunterCommonFixture(t)
			v.AutomaticEnv()
			t.Setenv(strings.ToUpper(setting.Key), "bare-dotted-alias")
			t.Setenv("LIPPYCAT_"+strings.ToUpper(setting.Key), "prefixed-dotted-alias")
			selected, source, err := setting.ResolveWithSource(v, flags)
			require.NoError(t, err)
			require.Equal(t, setting.Default, selected)
			require.Equal(t, cmdutil.SourceDefault, source)
			_, err = resolveHunterCommonConfig(v, flags)
			require.NoError(t, err)
			if setting.Key == hunterconfig.PacketAckScopeSetting.Key {
				require.NoError(t, flags.Set(hunterconfig.PacketDeliveryProfileSetting.Flag, "reliable"))
			}
			values := map[string]string{
				"hunter.forward_mode":                   "events",
				"hunter.events.delivery_profile":        "memory-only",
				"hunter.events.spool.exhaustion_policy": "drop_new",
				"hunter.packets.delivery_profile":       "reliable",
				"hunter.packets.ack_scope":              "central",
			}
			value := values[setting.Key]
			if value == "" {
				value = "selected-string"
			}
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML(setting.Key, "'"+value+"'"))
			c, err := resolveHunterCommonConfig(v, flags)
			require.NoError(t, err)
			expected := value
			if expected == "memory-only" {
				expected = "memory_only"
			}
			require.Equal(t, expected, commonValue(&c, setting.Key))
			t.Setenv(setting.Environment, value)
			selected, source, err = setting.ResolveWithSource(v, flags)
			require.NoError(t, err)
			require.Equal(t, value, selected)
			require.Equal(t, cmdutil.SourceEnvironment, source)
			// Empty remains selected, including when the lower file representation is
			// a collection. Existing empty profile defaults are normalized explicitly.
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML(setting.Key, "{SECRET: [malformed]}"))
			t.Setenv(setting.Environment, "")
			c, err = resolveHunterCommonConfig(v, flags)
			require.NoError(t, err)
			require.NotEqual(t, "selected-string", commonValue(&c, setting.Key))
			t.Setenv(setting.Environment, "SECRET-invalid")
			require.NoError(t, flags.Set(setting.Flag, value))
			c, err = resolveHunterCommonConfig(v, flags)
			require.NoError(t, err)
			require.Equal(t, expected, commonValue(&c, setting.Key))
		})
	}
}

func TestHunterCommonStringsRejectNativeNonStringsAndNullAncestors(t *testing.T) {
	for _, field := range new(hunterCommonConfig).stringFields() {
		t.Run(field.setting.Key, func(t *testing.T) {
			for _, raw := range []string{"null", "true", "42", "[SECRET]", "{SECRET: false}"} {
				v, flags := hunterCommonFixture(t)
				loadEventSpoolAgeYAML(t, v, hunterSettingYAML(field.setting.Key, raw))
				_, err := resolveHunterCommonConfig(v, flags)
				require.ErrorContains(t, err, field.setting.Key)
				require.NotContains(t, err.Error(), "SECRET")
			}
		})
	}
	for _, key := range []string{"hunter", "hunter.tls", "hunter.events.spool"} {
		t.Run(key, func(t *testing.T) {
			v, flags := hunterCommonFixture(t)
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML(key, "null"))
			_, err := resolveHunterCommonConfig(v, flags)
			require.Error(t, err)
		})
	}
}

func TestHunterCommonInterfacesSelectionAndOwnership(t *testing.T) {
	v, flags := hunterCommonFixture(t)
	v.AutomaticEnv()
	t.Setenv("HUNTER.INTERFACES", "bare-dotted-alias")
	t.Setenv("LIPPYCAT_HUNTER.INTERFACES", "prefixed-dotted-alias")
	t.Setenv("HUNTER.EVENTS.DESTINATION_ID", "bare-dotted-alias")
	t.Setenv("LIPPYCAT_HUNTER.EVENTS.TRUSTED_CERT", "prefixed-dotted-alias")
	c, err := resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{"any"}, c.Interfaces)
	loadEventSpoolAgeYAML(t, v, "hunter:\n  interfaces: ['eth0,eth1', ' spaced interface ']\n")
	c, err = resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{"eth0", "eth1", " spaced interface "}, c.Interfaces)
	t.Setenv(hunterInterfacesSetting.Environment, "env0,env1")
	c, err = resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{"env0", "env1"}, c.Interfaces)
	t.Setenv(hunterInterfacesSetting.Environment, "")
	_, source, err := hunterInterfacesSetting.ResolveWithSource(v, flags)
	require.ErrorContains(t, err, hunterInterfacesSetting.Key)
	require.Equal(t, cmdutil.SourceEnvironment, source)
	require.NoError(t, flags.Set("interface", "any"))
	t.Setenv(hunterInterfacesSetting.Environment, "SECRET-\"invalid")
	c, err = resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{"any"}, c.Interfaces, "explicit default any overrides file and environment")
	var config hunter.Config
	c.apply(&config)
	c.Interfaces[0] = "changed"
	require.Equal(t, []string{"any"}, config.Interfaces)
}

func TestHunterCommonInterfacesRejectMalformedSources(t *testing.T) {
	for _, raw := range []string{"eth0", "42", "null", "[]", "[eth0, 42]", "['']", "['eth0,']"} {
		t.Run(raw, func(t *testing.T) {
			v, flags := hunterCommonFixture(t)
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML("hunter.interfaces", raw))
			_, err := resolveHunterCommonConfig(v, flags)
			require.ErrorContains(t, err, "hunter.interfaces")
		})
	}
	for _, value := range []string{"", "eth0,", "\"unterminated", "eth0\neth1", string([]byte{0xff})} {
		v, flags := hunterCommonFixture(t)
		t.Setenv(hunterInterfacesSetting.Environment, value)
		_, err := resolveHunterCommonConfig(v, flags)
		require.ErrorContains(t, err, "hunter.interfaces")
	}
}

func TestHunterCommonInterfaceNULRejected(t *testing.T) {
	v, flags := hunterCommonFixture(t)
	v.Set("hunter.interfaces", []string{"eth0\x00"})
	_, err := resolveHunterCommonConfig(v, flags)
	require.ErrorContains(t, err, "hunter.interfaces")
}

func TestHunterCommonDeprecatedIDIsSelectedWithoutGlobalMutation(t *testing.T) {
	v, flags := hunterCommonFixture(t)
	loadEventSpoolAgeYAML(t, v, "hunter:\n  id: file-id\n")
	t.Setenv("LIPPYCAT_HUNTER_ID", "env-id")
	previous := hunterID
	require.NoError(t, flags.Set("hunter-id", "deprecated-id"))
	c, err := resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, "deprecated-id", c.ID)
	require.Equal(t, previous, hunterID)
	require.NoError(t, flags.Set("id", "deprecated-id"))
	_, err = resolveHunterCommonConfig(v, flags)
	require.ErrorContains(t, err, "cannot use both")
}

func TestHunterCommonEnumCompatibilityAndCrossConstraints(t *testing.T) {
	v, flags := hunterCommonFixture(t)
	for _, name := range []string{"forward-mode", "event-delivery-profile", "event-spool-exhaustion-policy", "packet-delivery-profile"} {
		require.NoError(t, flags.Set(name, ""))
	}
	c, err := resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, "packets", c.ForwardMode)
	require.Equal(t, "reliable", c.EventDeliveryProfile)
	require.Equal(t, "drop_oldest", c.EventSpoolExhaustionPolicy)
	require.Equal(t, "best_effort", c.PacketDeliveryProfile)
	require.Empty(t, c.PacketAckScope)
	require.NoError(t, flags.Set("forward-mode", "EVENTS"))
	require.NoError(t, flags.Set("event-delivery-profile", "MEMORY-ONLY"))
	require.NoError(t, flags.Set("packet-delivery-profile", "BEST-EFFORT"))
	require.NoError(t, flags.Set("event-spool-dir", ""))
	c, err = resolveHunterCommonConfig(v, flags)
	require.NoError(t, err, "memory-only delivery accepts an empty spool directory")
	require.Equal(t, "memory_only", c.EventDeliveryProfile)
	require.NoError(t, flags.Set("event-delivery-profile", "reliable"))
	_, err = resolveHunterCommonConfig(v, flags)
	require.ErrorContains(t, err, "hunter.events.spool.dir")
	require.NoError(t, flags.Set("forward-mode", "packets"))
	for _, tc := range []struct{ flag, key, value string }{
		{"forward-mode", "hunter.forward_mode", "SECRET"},
		{"event-delivery-profile", "hunter.events.delivery_profile", " reliable"},
		{"event-spool-exhaustion-policy", "hunter.events.spool.exhaustion_policy", "drop-oldest"},
		{"packet-delivery-profile", "hunter.packets.delivery_profile", "SECRET"},
		{"packet-ack-scope", "hunter.packets.ack_scope", "Receiver"},
	} {
		old := flags.Lookup(tc.flag).Value.String()
		require.NoError(t, flags.Set(tc.flag, tc.value))
		_, err := resolveHunterCommonConfig(v, flags)
		require.ErrorContains(t, err, tc.key)
		require.NotContains(t, err.Error(), "SECRET")
		require.NoError(t, flags.Set(tc.flag, old))
	}
}

func TestHunterEventSpoolExhaustionPolicyMatchesEffectiveReport(t *testing.T) {
	v, flags := hunterCommonFixture(t)
	policy := hunterconfig.EventSpoolExhaustionPolicySetting
	require.NoError(t, flags.Set("forward-mode", "events"))
	require.NoError(t, flags.Set("event-delivery-profile", "memory-only"))
	loadEventSpoolAgeYAML(t, v, "events:\n  spool:\n    exhaustion_policy: invalid-file-value\n")
	t.Setenv(policy.Environment, "invalid-env-value")
	for _, tc := range []struct{ requested, effective string }{{"DrOp_NeW", "drop_new"}, {"", "drop_oldest"}} {
		require.NoError(t, flags.Set(policy.Flag, tc.requested))
		common, err := resolveHunterCommonConfig(v, flags)
		require.NoError(t, err)
		require.Equal(t, tc.effective, common.EventSpoolExhaustionPolicy)
		resources, err := hunterconfig.Resolve(v, flags)
		require.NoError(t, err)
		report, err := resources.Report("offline")
		require.NoError(t, err)
		found := false
		for _, row := range report.Resources {
			if row.Key == policy.Key {
				found = true
				require.Equal(t, cmdutil.SourceFlag, row.Source)
				require.Equal(t, tc.requested, row.Requested)
				require.Equal(t, common.EventSpoolExhaustionPolicy, row.Effective)
			}
		}
		require.True(t, found)
	}
}

func TestHunterPacketAckScopeMatchesEffectiveReport(t *testing.T) {
	flags := installCommonConfigFixture(t)
	v := viper.GetViper()
	loadEventSpoolAgeYAML(t, v, `hunter:
  packets:
    delivery_profile: reliable
    ack_scope: central
    destination_id: processor
    trusted_cert: /not-opened/pinned.pem
    spool:
      dir: /not-opened/spool
      protection: private
`)
	setting := hunterconfig.PacketAckScopeSetting
	t.Setenv(setting.Environment, "PRIVATE-invalid")
	require.NoError(t, flags.Set(setting.Flag, ""))
	common, err := resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.Empty(t, common.PacketAckScope)
	config, err := buildHunterConfigChecked(genericHunterConfigSpec(""), common)
	require.NoError(t, err)
	require.Equal(t, "receiver", config.Packets.AckScope)
	resources, err := hunterconfig.Resolve(v, flags)
	require.NoError(t, err)
	report, err := resources.Report("live")
	require.NoError(t, err)
	for _, item := range report.Resources {
		if item.Key == setting.Key {
			require.Equal(t, "", item.Requested)
			require.Equal(t, config.Packets.AckScope, item.Effective)
			require.Equal(t, cmdutil.SourceFlag, item.Source)
			require.Equal(t, "active", item.Status)
			return
		}
	}
	t.Fatalf("missing %s from effective report", setting.Key)
}

func TestCheckedHunterCommonCandidateRetainsSnapshotAndComposedBPF(t *testing.T) {
	v, flags := hunterCommonFixture(t)
	previous := *viper.GetViper()
	previousFlags := eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	*viper.GetViper() = *v
	eventPolicyFlags = flags
	require.NoError(t, flags.Set("id", "chosen-id"))
	require.NoError(t, flags.Set("filter", "udp"))
	loadEventSpoolAgeYAML(t, viper.GetViper(), "hunter:\n  packets:\n    delivery_profile: {SECRET: true}\n    ack_scope: [SECRET]\n")
	require.NoError(t, flags.Set("packet-delivery-profile", "best-effort"))
	require.NoError(t, flags.Set("packet-ack-scope", ""))
	common, err := resolveHunterCommonConfig(viper.GetViper(), flags)
	require.NoError(t, err)
	require.NoError(t, flags.Set("id", "later-id"))
	require.NoError(t, flags.Set("filter", "tcp"))
	config, err := buildHunterConfigChecked(genericHunterConfigSpec("(udp) and port 53"), common)
	require.NoError(t, err)
	require.Equal(t, "chosen-id", config.HunterID)
	require.Equal(t, "(udp) and port 53", config.BPFFilter)
	require.Equal(t, "best_effort", config.Packets.DeliveryProfile)
	require.Empty(t, config.Packets.AckScope)
	require.Equal(t, "later-id", viper.GetString("hunter.id"), "building must not publish overrides into Viper")
	require.IsType(t, map[string]any{}, viper.GetStringMap("hunter")["packets"].(map[string]any)["delivery_profile"], "original selected file remains unchanged")
}

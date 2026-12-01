//go:build hunter || all

package hunt

import (
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func installCommonConfigFixture(t *testing.T) *pflag.FlagSet {
	t.Helper()
	v, flags := hunterCommonFixture(t)
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper(), eventPolicyFlags = previous, previousFlags })
	*viper.GetViper(), eventPolicyFlags = *v, flags
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	return flags
}

func TestHunterCommonFailuresPrecedeDebugSetup(t *testing.T) {
	for _, tc := range []struct{ key, raw, want string }{
		{"hunter.id", "[SECRET]", "hunter.id"},
		{"hunter.interfaces", "[eth0, false]", "hunter.interfaces"},
		{"hunter.bpf_filter", "{SECRET: true}", "hunter.bpf_filter"},
		{"hunter.tls.ca_file", "42", "hunter.tls.ca_file"},
		{"hunter.events.spool.dir", "null", "hunter.events.spool.dir"},
		{"hunter.packets.delivery_profile", "SECRET", "hunter.packets.delivery_profile"},
		{"hunter.packets.ack_scope", "Receiver", "hunter.packets.ack_scope"},
		{"hunter.packets.ack_scope", "receiver", "require reliable packet delivery"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			flags := installCommonConfigFixture(t)
			loadEventSpoolAgeYAML(t, viper.GetViper(), hunterSettingYAML(tc.key, tc.raw))
			require.NoError(t, flags.Set("debug-listen", "0.0.0.0:0"))
			err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), "SECRET")
			require.NotContains(t, err.Error(), "debug")
		})
	}
	for _, id := range []string{strings.Repeat("x", observationscope.MaxIdentifierBytes+1), string([]byte{0xff})} {
		t.Run("unrepresentable-id", func(t *testing.T) {
			flags := installCommonConfigFixture(t)
			require.NoError(t, flags.Set("id", id))
			require.NoError(t, flags.Set("debug-listen", "0.0.0.0:0"))
			err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
			require.ErrorContains(t, err, "hunter.id")
			require.NotContains(t, err.Error(), "debug")
		})
	}
}

func TestHunterTLSFilesAndIDAliasesPrecedeDebugSetup(t *testing.T) {
	t.Run("credentials", func(t *testing.T) {
		flags := installCommonConfigFixture(t)
		require.NoError(t, flags.Set("tls-cert", "missing-client-cert"))
		require.NoError(t, flags.Set("debug-listen", "0.0.0.0:0"))
		err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
		require.ErrorContains(t, err, "hunter TLS configuration")
		require.NotContains(t, err.Error(), "debug")
	})
	t.Run("conflicting-flags", func(t *testing.T) {
		flags := installCommonConfigFixture(t)
		require.NoError(t, flags.Set("id", "same-id"))
		require.NoError(t, flags.Set("hunter-id", "same-id"))
		require.NoError(t, flags.Set("debug-listen", "0.0.0.0:0"))
		err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
		require.ErrorContains(t, err, "cannot use both")
		require.NotContains(t, err.Error(), "debug")
	})
}

func TestHunterCommonSnapshotAppliesToEveryProtocol(t *testing.T) {
	flags := installCommonConfigFixture(t)
	loadEventSpoolAgeYAML(t, viper.GetViper(), "hunter:\n  id: chosen-id\n  interfaces: [chosen0, ' chosen1 ']\n  bpf_filter: udp\n")
	// Explicit empty is selected over the file filter and cannot be replaced
	// when protocol-specific BPF is composed.
	require.NoError(t, flags.Set("filter", ""))
	common, err := resolveHunterCommonConfig(viper.GetViper(), flags)
	require.NoError(t, err)
	require.Empty(t, common.BPFFilter)
	viper.Set("hunter.id", "later-id")
	viper.Set("hunter.interfaces", []string{"later0"})
	for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
		t.Run(protocol, func(t *testing.T) {
			config, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, "port 53"), common)
			require.NoError(t, err)
			require.Equal(t, "chosen-id", config.HunterID)
			require.Equal(t, []string{"chosen0", " chosen1 "}, config.Interfaces)
			require.Equal(t, "port 53", config.BPFFilter)
			config.Interfaces[0] = "changed"
			require.Equal(t, "chosen0", common.Interfaces[0])
		})
	}
}

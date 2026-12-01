//go:build hunter || all

package hunt

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func hunterDNSConfigFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v := viper.New()
	flags := pflag.NewFlagSet("dns", pflag.ContinueOnError)
	for _, env := range []string{hunterconfig.DNSPortsSetting.Environment, hunterconfig.DNSUDPOnlySetting.Environment, hunterDNSTunnelingSetting.Environment, hunterconfig.DNSBufferBytesSetting.Environment, hunterconfig.DNSMaxSessionsSetting.Environment} {
		t.Setenv(env, "")
		require.NoError(t, os.Unsetenv(env))
	}
	flags.String("dns-port", "53", "")
	var udp, tunneling bool
	var bufferBytes, sessions int
	cmdutil.RegisterCountFlag(flags, &bufferBytes, hunterconfig.DNSBufferBytesSetting, "", "")
	cmdutil.RegisterCountFlag(flags, &sessions, hunterconfig.DNSMaxSessionsSetting, "", "")
	require.NoError(t, v.BindPFlag(hunterconfig.DNSBufferBytesSetting.Key, flags.Lookup(hunterconfig.DNSBufferBytesSetting.Flag)))
	require.NoError(t, v.BindPFlag(hunterconfig.DNSMaxSessionsSetting.Key, flags.Lookup(hunterconfig.DNSMaxSessionsSetting.Flag)))
	cmdutil.RegisterBoolFlag(flags, &udp, hunterconfig.DNSUDPOnlySetting, "", "")
	cmdutil.RegisterBoolFlag(flags, &tunneling, hunterDNSTunnelingSetting, "", "")
	require.NoError(t, v.BindPFlag(hunterconfig.DNSPortsSetting.Key, flags.Lookup("dns-port")))
	require.NoError(t, v.BindPFlag(hunterconfig.DNSUDPOnlySetting.Key, flags.Lookup("udp-only")))
	require.NoError(t, v.BindPFlag(hunterDNSTunnelingSetting.Key, flags.Lookup("detect-tunneling")))
	return v, flags
}

func readHunterDNSYAML(t *testing.T, v *viper.Viper, text string) {
	t.Helper()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(text)))
}

func TestHunterDNSConfigPrecedenceAndProjection(t *testing.T) {
	v, flags := hunterDNSConfigFixture(t)
	got, err := resolveHunterDNSConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, hunterDNSConfig{Ports: []uint16{53}, DetectTunneling: true, BufferBytes: 64 << 20, MaxSessions: 100000}, got)
	readHunterDNSYAML(t, v, "hunter:\n  dns:\n    ports: '5353,5355'\n    udp_only: true\ndns:\n  detect_tunneling: false\n")
	got, err = resolveHunterDNSConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, hunterDNSConfig{Ports: []uint16{5353, 5355}, UDPOnly: true, BufferBytes: 64 << 20, MaxSessions: 100000}, got)
	t.Setenv(hunterconfig.DNSPortsSetting.Environment, "1053")
	t.Setenv(hunterconfig.DNSUDPOnlySetting.Environment, "false")
	t.Setenv(hunterDNSTunnelingSetting.Environment, "true")
	got, err = resolveHunterDNSConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, hunterDNSConfig{Ports: []uint16{1053}, DetectTunneling: true, BufferBytes: 64 << 20, MaxSessions: 100000}, got)
	require.NoError(t, flags.Set("dns-port", "2053,3053"))
	require.NoError(t, flags.Set("udp-only", "true"))
	require.NoError(t, flags.Set("detect-tunneling", "false"))
	got, err = resolveHunterDNSConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, hunterDNSConfig{Ports: []uint16{2053, 3053}, UDPOnly: true, BufferBytes: 64 << 20, MaxSessions: 100000}, got)
	var config hunter.Config
	got.apply(&config, false)
	require.Equal(t, got.Ports, config.EventAnalysis.EffectiveDNS().Ports)
	require.False(t, config.EventAnalysis.EffectiveDNS().DetectTunneling)
	got.Ports[0] = 9999
	require.Equal(t, uint16(2053), config.EventAnalysis.EffectiveDNS().Ports[0])
	filter := dns.NewFilterBuilder().Build(dns.FilterConfig{Ports: config.EventAnalysis.EffectiveDNS().Ports, UDPOnly: got.UDPOnly})
	require.Equal(t, "udp and (port 2053 or port 3053)", filter)
}

func TestHunterDNSConfigRejectsMalformedSelectedValues(t *testing.T) {
	for _, text := range []string{"", "0", "65536", "-1", "+53", "53,", ",53", "53,,5353", "53,53", "1e2"} {
		t.Run("ports_"+text, func(t *testing.T) {
			v, flags := hunterDNSConfigFixture(t)
			t.Setenv(hunterconfig.DNSPortsSetting.Environment, text)
			_, err := resolveHunterDNSConfig(v, flags)
			require.ErrorContains(t, err, hunterconfig.DNSPortsSetting.Key)
			require.NoError(t, flags.Set("dns-port", "53"))
			_, err = resolveHunterDNSConfig(v, flags)
			require.NoError(t, err)
		})
	}
	for _, text := range []string{"hunter:\n  dns:\n    ports: [53]\n", "hunter:\n  dns:\n    ports: 53\n", "hunter:\n  dns:\n    ports: null\n", "hunter:\n  dns:\n    udp_only: 1\n", "hunter:\n  dns: false\n", "dns:\n  detect_tunneling: 1\n", "dns:\n  detect_tunneling: null\n"} {
		t.Run(text, func(t *testing.T) {
			v, flags := hunterDNSConfigFixture(t)
			readHunterDNSYAML(t, v, text)
			_, err := resolveHunterDNSConfig(v, flags)
			require.Error(t, err)
		})
	}
	for _, setting := range []cmdutil.BoolSetting{hunterconfig.DNSUDPOnlySetting, hunterDNSTunnelingSetting} {
		t.Run(setting.Key, func(t *testing.T) {
			v, flags := hunterDNSConfigFixture(t)
			t.Setenv(setting.Environment, "1")
			_, err := resolveHunterDNSConfig(v, flags)
			require.ErrorContains(t, err, setting.Key)
			require.NoError(t, flags.Set(setting.Flag, "false"))
			_, err = resolveHunterDNSConfig(v, flags)
			require.NoError(t, err)
			require.Error(t, flags.Set(setting.Flag, "1"))
		})
	}
}

func TestHunterDNSConfigPreservesCanonicalNoticeChoice(t *testing.T) {
	for _, canonical := range []bool{false, true} {
		policyConfig := eventconfig.Default()
		config := hunter.Config{EventAnalysis: &policyConfig}
		policy := config.EventAnalysis.EffectiveDNS()
		policy.DetectTunneling = canonical
		config.EventAnalysis.DNS = &policy
		hunterDNSConfig{Ports: []uint16{1053}, DetectTunneling: !canonical}.apply(&config, true)
		require.Equal(t, canonical, config.EventAnalysis.EffectiveDNS().DetectTunneling)
		require.Equal(t, []uint16{1053}, config.EventAnalysis.EffectiveDNS().Ports)
	}
}

func TestHunterDNSConfigRejectsBeforeDebugSetup(t *testing.T) {
	for _, text := range []string{"hunter:\n  dns:\n    ports: '0'\n", "hunter:\n  dns:\n    udp_only: 1\n", "dns:\n  detect_tunneling: null\n"} {
		t.Run(text, func(t *testing.T) {
			v, flags := hunterDNSConfigFixture(t)
			readHunterDNSYAML(t, v, text)
			command := &cobra.Command{Use: "dns"}
			command.Flags().AddFlagSet(flags)
			previous, previousCommand := *viper.GetViper(), dnsHuntCmd
			t.Cleanup(func() { *viper.GetViper(), dnsHuntCmd = previous, previousCommand })
			*viper.GetViper(), dnsHuntCmd = *v, command
			viper.Set("hunter.debug_listen", "0.0.0.0:0")
			err := HuntCmd.PersistentPreRunE(command, nil)
			require.Error(t, err)
			require.Contains(t, err.Error(), "dns.")
			require.NotContains(t, err.Error(), "debug")
		})
	}
}

func TestHunterDNSCompletedEventProfileProjection(t *testing.T) {
	for _, mode := range []string{"packets", "events"} {
		t.Run(mode, func(t *testing.T) {
			config := hunter.Config{ForwardMode: mode}
			resolved := hunterDNSConfig{Ports: []uint16{18053}, UDPOnly: true, BufferBytes: 64 << 20, MaxSessions: 100000}
			resolved.apply(&config, false)
			resolved.applyForwardingConfig(&config)
			if mode == "packets" {
				require.Nil(t, config.DNSEvents)
				return
			}
			require.NotNil(t, config.DNSEvents)
			require.Equal(t, []uint16{18053}, config.DNSEvents.Ports)
			require.True(t, config.DNSEvents.UDPOnly)
			require.Equal(t, 100000, config.DNSEvents.MaxSessions)
			require.Equal(t, uint64(64<<20), config.DNSEvents.MaxRetainedBytes)
			resolved.Ports[0] = 53
			require.Equal(t, uint16(18053), config.DNSEvents.Ports[0])
		})
	}
}

func TestHunterDNSEventFallbackRejectedBeforeDebug(t *testing.T) {
	v, flags := hunterDNSConfigFixture(t)
	flags.String("forward-mode", "packets", "")
	var fallback bool
	cmdutil.RegisterBoolFlag(flags, &fallback, eventFallbackSetting, "", "")
	require.NoError(t, flags.Set("forward-mode", "events"))
	require.NoError(t, flags.Set(eventFallbackSetting.Flag, "true"))
	command := &cobra.Command{Use: "dns"}
	command.Flags().AddFlagSet(flags)
	previous, previousCommand := *viper.GetViper(), dnsHuntCmd
	t.Cleanup(func() { *viper.GetViper(), dnsHuntCmd = previous, previousCommand })
	*viper.GetViper(), dnsHuntCmd = *v, command
	viper.Set("hunter.debug_listen", "0.0.0.0:0")
	err := HuntCmd.PersistentPreRunE(command, nil)
	require.ErrorContains(t, err, "DNS event selection does not support packet fallback")
	require.NotContains(t, err.Error(), "debug")
}

func TestHunterDNSResourcePrecedence(t *testing.T) {
	v, flags := hunterDNSConfigFixture(t)
	readHunterDNSYAML(t, v, "hunter:\n  dns:\n    buffer_bytes: 70000000\n    max_sessions: 12\n")
	got, err := resolveHunterDNSConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, 70000000, got.BufferBytes)
	require.Equal(t, 12, got.MaxSessions)
	t.Setenv(hunterconfig.DNSBufferBytesSetting.Environment, "71000000")
	t.Setenv(hunterconfig.DNSMaxSessionsSetting.Environment, "13")
	got, err = resolveHunterDNSConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, 71000000, got.BufferBytes)
	require.Equal(t, 13, got.MaxSessions)
	require.NoError(t, flags.Set("dns-buffer-bytes", "72000000"))
	require.NoError(t, flags.Set("dns-max-sessions", "14"))
	t.Setenv(hunterconfig.DNSBufferBytesSetting.Environment, "invalid")
	t.Setenv(hunterconfig.DNSMaxSessionsSetting.Environment, "invalid")
	got, err = resolveHunterDNSConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, 72000000, got.BufferBytes)
	require.Equal(t, 14, got.MaxSessions)
}

func TestHunterDNSResourceRejectsMalformedNativeValues(t *testing.T) {
	for _, setting := range []cmdutil.CountSetting{hunterconfig.DNSBufferBytesSetting, hunterconfig.DNSMaxSessionsSetting} {
		for _, value := range []string{"0", "-1", "1.5", "true", "[1]", "null", "18446744073709551616"} {
			t.Run(setting.Flag+value, func(t *testing.T) {
				v, flags := hunterDNSConfigFixture(t)
				_, leaf, _ := strings.Cut(setting.Key, "hunter.dns.")
				readHunterDNSYAML(t, v, "hunter:\n  dns:\n    "+leaf+": "+value+"\n")
				_, err := resolveHunterDNSConfig(v, flags)
				require.ErrorContains(t, err, setting.Key)
				require.NoError(t, flags.Set(setting.Flag, "75000000"))
				_, err = resolveHunterDNSConfig(v, flags)
				require.NoError(t, err)
			})
		}
	}
}

func TestHunterDNSResourceControlsApplyToPacketAndEventModes(t *testing.T) {
	v, flags := hunterDNSConfigFixture(t)
	require.NoError(t, validateHunterDNSMode(v, flags))
	for _, setting := range []cmdutil.CountSetting{hunterconfig.DNSBufferBytesSetting, hunterconfig.DNSMaxSessionsSetting} {
		for _, source := range []string{"flag", "env", "yaml"} {
			t.Run(setting.Flag+source, func(t *testing.T) {
				v, flags := hunterDNSConfigFixture(t)
				switch source {
				case "flag":
					require.NoError(t, flags.Set(setting.Flag, "75000000"))
				case "env":
					t.Setenv(setting.Environment, "75000000")
				case "yaml":
					_, leaf, _ := strings.Cut(setting.Key, "hunter.dns.")
					readHunterDNSYAML(t, v, "hunter:\n  dns:\n    "+leaf+": 75000000\n")
				}
				require.NoError(t, validateHunterDNSMode(v, flags))
				v.Set(hunterForwardModeSetting.Key, "events")
				require.NoError(t, validateHunterDNSMode(v, flags))
			})
		}
	}
}

func TestHunterDNSResourceRejectedBeforeDebug(t *testing.T) {
	for _, events := range []bool{false, true} {
		t.Run(map[bool]string{false: "packets", true: "events"}[events], func(t *testing.T) {
			v, flags := hunterDNSConfigFixture(t)
			v.Set(hunterconfig.DNSBufferBytesSetting.Key, 1)
			if events {
				v.Set(hunterForwardModeSetting.Key, "events")
			}
			command := &cobra.Command{Use: "dns"}
			command.Flags().AddFlagSet(flags)
			previous, previousCommand := *viper.GetViper(), dnsHuntCmd
			t.Cleanup(func() { *viper.GetViper(), dnsHuntCmd = previous, previousCommand })
			*viper.GetViper(), dnsHuntCmd = *v, command
			viper.Set("hunter.debug_listen", "0.0.0.0:0")
			err := HuntCmd.PersistentPreRunE(command, nil)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "debug")
		})
	}
}

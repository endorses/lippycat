//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapDNSConfigFixture(t *testing.T) (*viper.Viper, *cobra.Command) {
	t.Helper()
	v := viper.New()
	cmd := &cobra.Command{Use: "dns"}
	for _, s := range []cmdutil.StringSetting{tapDNSPortsSetting, tapDNSDomainSetting, tapDNSDomainsFileSetting} {
		t.Setenv(s.Environment, "")
		require.NoError(t, os.Unsetenv(s.Environment))
		cmd.Flags().String(s.Flag, s.Default, "")
		require.NoError(t, v.BindPFlag(s.Key, cmd.Flags().Lookup(s.Flag)))
	}
	for _, s := range []cmdutil.BoolSetting{tapDNSUDPOnlySetting, tapDNSTunnelingSetting, tapDNSNoticesSetting} {
		t.Setenv(s.Environment, "")
		require.NoError(t, os.Unsetenv(s.Environment))
		cmd.Flags().Bool(s.Flag, s.Default, "")
		cmdutil.WrapBoolFlag(cmd.Flags().Lookup(s.Flag), s)
		require.NoError(t, v.BindPFlag(s.Key, cmd.Flags().Lookup(s.Flag)))
	}
	cmd.Flags().StringSlice(tapDNSAnalysisPortsSetting.Flag, []string{"53", "5353"}, "")
	require.NoError(t, v.BindPFlag(tapDNSAnalysisPortsSetting.Key, cmd.Flags().Lookup(tapDNSAnalysisPortsSetting.Flag)))
	for _, env := range []string{tapDNSAnalysisPortsSetting.Environment, "LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES"} {
		t.Setenv(env, "")
		require.NoError(t, os.Unsetenv(env))
	}
	return v, cmd
}
func tapDNSReadYAML(t *testing.T, v *viper.Viper, text string) {
	t.Helper()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(text)))
}

func TestTapDNSConfigSelectedSourcesDriveCaptureNativeAndCanonicalPorts(t *testing.T) {
	v, cmd := tapDNSConfigFixture(t)
	v.AutomaticEnv()
	cfg, err := resolveTapDNSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []uint16{53}, cfg.Ports)
	require.True(t, cfg.DetectTunneling)
	require.True(t, cfg.Analysis.EffectiveDNS().DetectTunneling)
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("tap:\n  dns:\n    ports: '15353,25353'\n    udp_only: true\n    domain_pattern: '*.example.test'\n    domains_file: 'file.txt'\ndns:\n  detect_tunneling: false\nevents:\n  reassembly:\n    max_retained_bytes: 2097152\n"), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(v, path))
	t.Setenv("TAP.DNS.PORTS", "65353")
	before := v.AllSettings()
	cfg, err = resolveTapDNSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []uint16{15353, 25353}, cfg.Ports)
	require.Equal(t, cfg.Ports, cfg.Native.Ports)
	require.Equal(t, cfg.Ports, cfg.Analysis.EffectiveDNS().Ports)
	require.Equal(t, "udp and (port 15353 or port 25353)", dns.NewFilterBuilder().Build(dns.FilterConfig{Ports: cfg.Ports, UDPOnly: cfg.UDPOnly}))
	require.True(t, cfg.UDPOnly)
	require.True(t, cfg.Native.UDPOnly)
	require.False(t, cfg.DetectTunneling)
	require.Equal(t, uint64(2097152), cfg.Native.MaxBytes)
	require.Equal(t, before, v.AllSettings())
	t.Setenv(tapDNSPortsSetting.Environment, "35353")
	t.Setenv(tapDNSUDPOnlySetting.Environment, "false")
	t.Setenv(tapDNSTunnelingSetting.Environment, "true")
	t.Setenv(tapDNSDomainSetting.Environment, "environment.test")
	t.Setenv(tapDNSDomainsFileSetting.Environment, "environment.txt")
	cfg, err = resolveTapDNSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []uint16{35353}, cfg.Native.Ports)
	require.Equal(t, cfg.Native.Ports, cfg.Analysis.EffectiveDNS().Ports)
	require.Equal(t, "(udp or tcp) and (port 35353)", dns.NewFilterBuilder().Build(dns.FilterConfig{Ports: cfg.Ports, UDPOnly: cfg.UDPOnly}))
	require.False(t, cfg.UDPOnly)
	require.True(t, cfg.DetectTunneling)
	require.Equal(t, []string{"environment.test"}, cfg.Domains)
	require.Equal(t, "environment.txt", cfg.DomainsFile)
	for flag, value := range map[string]string{"dns-port": "45353", "udp-only": "true", "detect-tunneling": "false", "domain": "", "domains-file": ""} {
		require.NoError(t, cmd.Flags().Set(flag, value))
	}
	t.Setenv(tapDNSPortsSetting.Environment, "SECRET-bad")
	cfg, err = resolveTapDNSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []uint16{45353}, cfg.Ports)
	require.Equal(t, cfg.Ports, cfg.Native.Ports)
	require.Equal(t, cfg.Ports, cfg.Analysis.EffectiveDNS().Ports)
	require.Equal(t, "udp and (port 45353)", dns.NewFilterBuilder().Build(dns.FilterConfig{Ports: cfg.Ports, UDPOnly: cfg.UDPOnly}))
	require.True(t, cfg.UDPOnly)
	require.False(t, cfg.DetectTunneling)
	require.Empty(t, cfg.Domains)
	require.Empty(t, cfg.DomainsFile)
}

func TestTapDNSIgnoresUndocumentedEnvironmentAliases(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"TAP.DNS.PORTS", "15353"},
		{"TAP.DNS.UDP_ONLY", "true"},
		{"TAP.DNS.DOMAIN_PATTERN", "other.example.test"},
		{"TAP.DNS.DOMAINS_FILE", "other-domains.txt"},
		{"DNS.DETECT_TUNNELING", "false"},
		{"EVENTS.DNS.NOTICES", "false"},
		{"EVENTS.DNS.PORTS", "15353"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			v, cmd := tapDNSConfigFixture(t)
			v.AutomaticEnv()
			t.Setenv(tc.key, tc.value)
			cfg, err := resolveTapDNSConfig(v, cmd.Flags())
			require.NoError(t, err)
			require.Equal(t, []uint16{53}, cfg.Ports)
			require.Equal(t, cfg.Ports, cfg.Native.Ports)
			require.Equal(t, cfg.Ports, cfg.Analysis.EffectiveDNS().Ports)
			require.False(t, cfg.UDPOnly)
			require.False(t, cfg.Native.UDPOnly)
			require.True(t, cfg.DetectTunneling)
			require.True(t, cfg.Analysis.EffectiveDNS().DetectTunneling)
			require.Empty(t, cfg.Domains)
			require.Empty(t, cfg.DomainsFile)
		})
	}
}

func TestTapDNSConfigCanonicalNoticePrecedenceAndPortAgreement(t *testing.T) {
	for _, source := range []string{"file", "environment", "flag"} {
		t.Run(source, func(t *testing.T) {
			v, cmd := tapDNSConfigFixture(t)
			require.NoError(t, cmd.Flags().Set("dns-port", "15353,25353"))
			switch source {
			case "file":
				tapDNSReadYAML(t, v, "events:\n  dns:\n    notices: false\n    ports: ['25353','15353']\n")
			case "environment":
				t.Setenv(tapDNSNoticesSetting.Environment, "false")
				t.Setenv(tapDNSAnalysisPortsSetting.Environment, "25353,15353")
			case "flag":
				require.NoError(t, cmd.Flags().Set("dns-notices", "false"))
				require.NoError(t, cmd.Flags().Set("dns-analysis-ports", "25353,15353"))
			}
			cfg, err := resolveTapDNSConfig(v, cmd.Flags())
			require.NoError(t, err)
			require.True(t, cfg.DetectTunneling)
			require.False(t, cfg.Analysis.EffectiveDNS().DetectTunneling)
			require.NoError(t, cmd.Flags().Set("dns-analysis-ports", "53"))
			_, err = resolveTapDNSConfig(v, cmd.Flags())
			require.ErrorContains(t, err, "events.dns.ports conflicts with tap.dns.ports")
		})
	}
	v, cmd := tapDNSConfigFixture(t)
	require.NoError(t, cmd.Flags().Set("detect-tunneling", "false"))
	require.NoError(t, cmd.Flags().Set("dns-notices", "true"))
	cfg, err := resolveTapDNSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.False(t, cfg.DetectTunneling)
	require.True(t, cfg.Analysis.EffectiveDNS().DetectTunneling)
}

func TestTapDNSConfigRejectsInvalidNativeTypesAndExplicitEmptyPorts(t *testing.T) {
	for _, raw := range []string{"53", "null", "true", "[]", "{}"} {
		v, cmd := tapDNSConfigFixture(t)
		tapDNSReadYAML(t, v, "tap:\n  dns:\n    ports: "+raw+"\n")
		_, err := resolveTapDNSConfig(v, cmd.Flags())
		require.ErrorContains(t, err, tapDNSPortsSetting.Key)
		t.Setenv(tapDNSPortsSetting.Environment, "15353")
		_, err = resolveTapDNSConfig(v, cmd.Flags())
		require.NoError(t, err)
	}
	for _, raw := range []string{"53", "null", "[]", "{}"} {
		v, cmd := tapDNSConfigFixture(t)
		tapDNSReadYAML(t, v, "events:\n  dns:\n    ports: "+raw+"\n")
		_, err := resolveTapDNSConfig(v, cmd.Flags())
		require.ErrorContains(t, err, tapDNSAnalysisPortsSetting.Key)
		t.Setenv(tapDNSAnalysisPortsSetting.Environment, "53")
		_, err = resolveTapDNSConfig(v, cmd.Flags())
		require.NoError(t, err)
	}
	for _, raw := range []string{"", " ", "0", "65536", "+53", "53,", "53,053", "SECRET-value"} {
		v, cmd := tapDNSConfigFixture(t)
		require.NoError(t, cmd.Flags().Set("dns-port", raw))
		_, err := resolveTapDNSConfig(v, cmd.Flags())
		require.ErrorContains(t, err, tapDNSPortsSetting.Key)
		require.NotContains(t, err.Error(), "SECRET")
	}
	for _, setting := range []cmdutil.BoolSetting{tapDNSUDPOnlySetting, tapDNSTunnelingSetting, tapDNSNoticesSetting} {
		for _, raw := range []string{"0", "1", "yes", ""} {
			v, cmd := tapDNSConfigFixture(t)
			t.Setenv(setting.Environment, raw)
			_, err := resolveTapDNSConfig(v, cmd.Flags())
			require.ErrorContains(t, err, setting.Key)
		}
	}
	for _, key := range []string{"domain_pattern", "domains_file"} {
		v, cmd := tapDNSConfigFixture(t)
		tapDNSReadYAML(t, v, "tap:\n  dns:\n    "+key+": []\n")
		_, err := resolveTapDNSConfig(v, cmd.Flags())
		require.ErrorContains(t, err, "tap.dns."+key)
	}
}

func TestTapDNSPreflightValidatesBeforeFileIOAndDebug(t *testing.T) {
	for _, mode := range []string{"ports", "domain", "bytes", "analysis-ports", "notices"} {
		t.Run(mode, func(t *testing.T) {
			v, cmd := tapDNSConfigFixture(t)
			require.NoError(t, cmd.Flags().Set("domains-file", filepath.Join(t.TempDir(), "must-not-open")))
			switch mode {
			case "ports":
				require.NoError(t, cmd.Flags().Set("dns-port", "SECRET-port"))
			case "domain":
				require.NoError(t, cmd.Flags().Set("domain", "."))
			case "bytes":
				v.Set("events.reassembly.max_retained_bytes", 1)
			case "analysis-ports":
				require.NoError(t, cmd.Flags().Set("dns-analysis-ports", "15353"))
			case "notices":
				t.Setenv(tapDNSNoticesSetting.Environment, "SECRET-bool")
			}
			previous, previousCmd := *viper.GetViper(), dnsTapCmd
			t.Cleanup(func() { *viper.GetViper(), dnsTapCmd = previous, previousCmd })
			*viper.GetViper(), dnsTapCmd = *v, cmd
			viper.Set("tap.debug_listen", "0.0.0.0:0")
			before := viper.AllSettings()
			err := TapCmd.PersistentPreRunE(cmd, nil)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "must-not-open")
			require.NotContains(t, err.Error(), "debug")
			require.NotContains(t, err.Error(), "SECRET")
			require.Equal(t, before, viper.AllSettings())
		})
	}
}

func TestTapDNSCommandSnapshotsFileSelectorsWithoutGlobalMutation(t *testing.T) {
	v, cmd := tapDNSConfigFixture(t)
	path := filepath.Join(t.TempDir(), "domains.txt")
	require.NoError(t, os.WriteFile(path, []byte("file.example.test\n"), 0600))
	require.NoError(t, cmd.Flags().Set("domain", "direct.example.test"))
	require.NoError(t, cmd.Flags().Set("domains-file", path))
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	*viper.GetViper() = *v
	viper.Set("dns.domain_pattern", "unrelated.test")
	before := viper.AllSettings()
	require.NoError(t, prepareTapDNSCommand(cmd))
	require.NoError(t, os.WriteFile(path, []byte("changed.test\n"), 0600))
	cfg, err := tapDNSCommandConfig(cmd)
	require.NoError(t, err)
	require.Equal(t, []string{"direct.example.test", "file.example.test"}, cfg.Domains)
	require.Equal(t, before, viper.AllSettings())
	for _, contents := range []string{"# empty\n", ".\n"} {
		require.NoError(t, os.WriteFile(path, []byte(contents), 0600))
		_, err = cfg.loadSelectors()
		require.Error(t, err)
	}
	require.Equal(t, eventconfig.DefaultReassemblyRetainedBytes, tapDNSDefaultBytes(t))
}
func tapDNSDefaultBytes(t *testing.T) uint64 {
	t.Helper()
	v, cmd := tapDNSConfigFixture(t)
	cfg, err := resolveTapDNSConfig(v, cmd.Flags())
	require.NoError(t, err)
	return cfg.Native.MaxBytes
}

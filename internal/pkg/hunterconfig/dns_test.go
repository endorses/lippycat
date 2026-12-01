package hunterconfig

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func dnsResourcesFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	for _, name := range []string{
		DNSPortsSetting.Environment, DNSUDPOnlySetting.Environment, DNSBufferBytesSetting.Environment, DNSMaxSessionsSetting.Environment,
		EventFallbackSetting.Environment, "LIPPYCAT_EVENTS_DNS_PORTS",
	} {
		t.Setenv(name, "")
		require.NoError(t, os.Unsetenv(name))
	}
	flags := pflag.NewFlagSet("dns", pflag.ContinueOnError)
	flags.String(DNSPortsSetting.Flag, DNSPortsSetting.Default, "")
	var udpOnly bool
	cmdutil.RegisterBoolFlag(flags, &udpOnly, DNSUDPOnlySetting, "", "")
	for _, setting := range []cmdutil.CountSetting{DNSBufferBytesSetting, DNSMaxSessionsSetting} {
		var count int
		cmdutil.RegisterCountFlag(flags, &count, setting, "", "")
		require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
	}
	require.NoError(t, v.BindPFlag(DNSPortsSetting.Key, flags.Lookup(DNSPortsSetting.Flag)))
	require.NoError(t, v.BindPFlag(DNSUDPOnlySetting.Key, flags.Lookup(DNSUDPOnlySetting.Flag)))
	flags.StringSlice("dns-analysis-ports", []string{"53"}, "")
	require.NoError(t, v.BindPFlag("events.dns.ports", flags.Lookup("dns-analysis-ports")))
	return v, flags
}

func TestResolveDNSResourcesDefaultsAndNativeProjection(t *testing.T) {
	v, flags := dnsResourcesFixture(t)
	r, err := ResolveDNSResources(v, flags)
	require.NoError(t, err)
	require.Equal(t, []uint16{53}, r.Ports)
	require.False(t, r.UDPOnly)
	require.Equal(t, 64<<20, r.BufferBytes)
	require.Equal(t, 100000, r.MaxSessions)
	require.Len(t, r.Sources, 4)
	for _, source := range r.Sources {
		require.Equal(t, cmdutil.SourceDefault, source)
	}
	require.NoError(t, r.ValidateAnalysisPorts(v, flags))
	require.NoError(t, r.ValidateForForwarding(v, flags, "packets"))
	require.NoError(t, r.ValidateForForwarding(v, flags, "events"))
	config := r.PacketProcessorConfig()
	require.Equal(t, dns.DefaultCorrelationConfig().MaxAge, config.MaxAge)
	require.Equal(t, uint64(r.BufferBytes), config.MaxBytes)
	require.Equal(t, r.MaxSessions, config.MaxSessions)
	require.Nil(t, config.Correlation)
	r.Ports[0] = 1053
	require.Equal(t, []uint16{53}, config.Ports)
}

func TestResolveDNSResourcesPreservesPrecedenceAndScope(t *testing.T) {
	v, flags := dnsResourcesFixture(t)
	require.NoError(t, v.ReadConfig(strings.NewReader(`hunter:
  dns:
    ports: '5353, 53'
    udp_only: true
    buffer_bytes: 42000000
    max_sessions: 21
dns:
  detect_tunneling: [outside-resource-scope]
`)))
	t.Setenv(DNSUDPOnlySetting.Environment, "false")
	t.Setenv(DNSMaxSessionsSetting.Environment, "sensitive-lower-layer")
	require.NoError(t, flags.Set(DNSMaxSessionsSetting.Flag, "33"))
	r, err := ResolveDNSResources(v, flags)
	require.NoError(t, err)
	require.Equal(t, []uint16{5353, 53}, r.Ports)
	require.False(t, r.UDPOnly)
	require.Equal(t, 42000000, r.BufferBytes)
	require.Equal(t, 33, r.MaxSessions)
	require.Equal(t, map[string]cmdutil.SettingSource{
		DNSPortsSetting.Key:       cmdutil.SourceViper,
		DNSUDPOnlySetting.Key:     cmdutil.SourceEnvironment,
		DNSBufferBytesSetting.Key: cmdutil.SourceViper,
		DNSMaxSessionsSetting.Key: cmdutil.SourceFlag,
	}, r.Sources)
	t.Setenv(DNSPortsSetting.Environment, "sensitive-invalid-port")
	_, err = ResolveDNSResources(v, flags)
	require.ErrorContains(t, err, DNSPortsSetting.Key)
	require.NotContains(t, err.Error(), "sensitive-invalid-port")
}

func TestDNSResourcesExplicitAnalysisPortsMatchDedicatedSet(t *testing.T) {
	v, flags := dnsResourcesFixture(t)
	require.NoError(t, v.ReadConfig(strings.NewReader(`events:
  dns:
    ports: ['53', '5353', '53']
`)))
	r := DNSResources{Ports: []uint16{5353, 53}}
	require.NoError(t, r.ValidateAnalysisPorts(v, flags))
	require.Equal(t, []uint16{5353, 53}, r.Ports)
	t.Setenv("LIPPYCAT_EVENTS_DNS_PORTS", "53")
	require.ErrorContains(t, r.ValidateAnalysisPorts(v, flags), "events.dns.ports conflicts with hunter.dns.ports")
	t.Setenv("LIPPYCAT_EVENTS_DNS_PORTS", "sensitive-invalid-port")
	err := r.ValidateAnalysisPorts(v, flags)
	require.ErrorContains(t, err, "events.dns.ports must be a nonempty string list")
	require.NotContains(t, err.Error(), "sensitive-invalid-port")
	require.NoError(t, flags.Set("dns-analysis-ports", "5353,53"))
	require.NoError(t, r.ValidateAnalysisPorts(v, flags))
}

func TestDNSResourcesValidateNativeAndEventBounds(t *testing.T) {
	v, flags := dnsResourcesFixture(t)
	r, err := ResolveDNSResources(v, flags)
	require.NoError(t, err)
	r.BufferBytes = 1
	require.ErrorContains(t, r.ValidateForForwarding(v, flags, "packets"), "minimum native reservation")
	require.ErrorContains(t, r.ValidateForForwarding(v, flags, "events"), "minimum analysis reservation")
	r.BufferBytes = int(eventanalysis.DNSMinimumDecodingReservation())
	r.UDPOnly = true
	require.NoError(t, r.ValidateForForwarding(v, flags, "EvEnTs"))
	r.UDPOnly = false
	require.ErrorContains(t, r.ValidateForForwarding(v, flags, "events"), "minimum analysis reservation")
	r.BufferBytes = DNSBufferBytesSetting.Default
	t.Setenv(EventFallbackSetting.Environment, "true")
	require.NoError(t, r.ValidateForForwarding(v, flags, "packets"))
	require.ErrorContains(t, r.ValidateForForwarding(v, flags, "events"), "DNS event selection does not support packet fallback")
}

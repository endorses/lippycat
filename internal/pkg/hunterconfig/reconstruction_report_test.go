package hunterconfig

import (
	"encoding/json"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"os"
	"strings"
	"testing"
	"time"
)

func reconstructionViper(t *testing.T) *viper.Viper {
	t.Helper()
	v := resourcesViper(t)
	for _, prefix := range []string{"LIPPYCAT_IPV4_DEFRAG_", "LIPPYCAT_IPV6_DEFRAG_"} {
		for _, suffix := range []string{"MAX_DATAGRAMS", "MAX_FRAGMENTS", "MAX_PAYLOAD_BYTES", "MAX_FRAGMENTS_PER_DATAGRAM", "STALE_AGE", "SWEEP_INTERVAL"} {
			key := prefix + suffix
			t.Setenv(key, "")
			require.NoError(t, os.Unsetenv(key))
		}
	}
	for _, key := range []string{SIPPromotionFlowsSetting.Environment, SIPPromotionIdleSetting.Environment, SIPPortHintsSetting.Environment, SIPPartialHintsSetting.Environment, SIPCleartextPortsSetting.Environment} {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
	return v
}

func TestReconstructionReportUsesRuntimeResolutionAndOwnedValues(t *testing.T) {
	v := reconstructionViper(t)
	require.NoError(t, v.ReadConfig(strings.NewReader(`hunter:
  sip_priority:
    promotion_max_flows: 17
    promotion_idle_timeout: 1.5s
    port_hints: true
    cleartext_ports: ["05070", "5070", "5071"]
ipv4_defrag:
  max_datagrams: 13
  stale_age: 15s
ipv6_defrag:
  max_payload_bytes: 1024
  stale_age: 1ns
api_key: PRIVATE_DIAGNOSTIC_SECRET
`)))
	t.Setenv("LIPPYCAT_IPV4_DEFRAG_MAX_DATAGRAMS", "21")
	t.Setenv(SIPPartialHintsSetting.Environment, "FaLsE")
	before := v.AllSettings()
	r, err := Resolve(v, nil)
	require.NoError(t, err)
	ip4, err := capture.ResolveIPv4DefragConfig(v)
	require.NoError(t, err)
	ip6, err := capture.ResolveIPv6DefragConfig(v)
	require.NoError(t, err)
	sip, err := ResolveSIPPriority(v, nil)
	require.NoError(t, err)
	require.Equal(t, ip4, r.IPv4Defrag)
	require.Equal(t, ip6, r.IPv6Defrag)
	require.Equal(t, sip, r.SIPPriority.Config)
	for _, source := range []string{"live", "offline"} {
		report, err := r.Report(source)
		require.NoError(t, err)
		flows := reportResource(t, report, SIPPromotionFlowsSetting.Key)
		require.Equal(t, 17, flows.Effective)
		require.Equal(t, cmdutil.SourceViper, flows.Source)
		age := reportResource(t, report, "ipv6_defrag.stale_age")
		require.Equal(t, "1ns", age.Requested)
		require.Equal(t, int64(1), age.Effective)
		require.Equal(t, "nanoseconds", age.Unit)
		require.Equal(t, "shared_ipv6_pool", age.Scope)
		require.Equal(t, "active", age.Status)
		require.Nil(t, age.Backend)
		datagrams := reportResource(t, report, "ipv4_defrag.max_datagrams")
		require.Equal(t, 21, datagrams.Effective)
		require.Equal(t, cmdutil.SourceEnvironment, datagrams.Source)
		require.Equal(t, "per_ipv4_reassembler", datagrams.Scope)
		ports := reportResource(t, report, SIPCleartextPortsSetting.Key)
		require.Equal(t, []string{"05070", "5070", "5071"}, ports.Requested)
		require.Equal(t, []uint16{5070, 5071}, ports.Effective)
		ports.Requested.([]string)[0] = "changed"
		ports.Effective.([]uint16)[0] = 1
		again, err := r.Report(source)
		require.NoError(t, err)
		require.Equal(t, []uint16{5070, 5071}, reportResource(t, again, SIPCleartextPortsSetting.Key).Effective)
		encoded, err := json.Marshal(again)
		require.NoError(t, err)
		require.NotContains(t, string(encoded), "PRIVATE_DIAGNOSTIC_SECRET")
	}
	require.Equal(t, before, v.AllSettings(), "reporting neither publishes resolved defaults nor changes file state")
}

func TestReconstructionReportDefaultsAndInactivePortHints(t *testing.T) {
	v := reconstructionViper(t)
	r, err := Resolve(v, nil)
	require.NoError(t, err)
	report, err := r.Report("offline")
	require.NoError(t, err)
	require.Equal(t, 4096, reportResource(t, report, SIPPromotionFlowsSetting.Key).Effective)
	require.Equal(t, int64(120*time.Second), reportResource(t, report, SIPPromotionIdleSetting.Key).Effective)
	require.Equal(t, cmdutil.SourceDefault, reportResource(t, report, SIPPromotionIdleSetting.Key).Source)
	ports := reportResource(t, report, SIPCleartextPortsSetting.Key)
	require.Equal(t, []string{"5060"}, ports.Requested)
	require.Nil(t, ports.Effective)
	require.Equal(t, "inactive", ports.Status)
	require.Equal(t, "active", reportResource(t, report, "ipv4_defrag.sweep_interval").Status)
	v.Set(SIPPortHintsSetting.Key, true)
	v.Set(SIPCleartextPortsSetting.Key, []string{})
	r, err = Resolve(v, nil)
	require.NoError(t, err)
	report, err = r.Report("live")
	require.NoError(t, err)
	ports = reportResource(t, report, SIPCleartextPortsSetting.Key)
	require.Equal(t, "active", ports.Status)
	require.Equal(t, []uint16{}, ports.Effective)
}

func TestReconstructionReportRejectsSameMalformedValuesAsRuntime(t *testing.T) {
	for _, tc := range []struct {
		key   string
		value any
	}{
		{SIPPromotionFlowsSetting.Key, 0}, {SIPPromotionIdleSetting.Key, "0.5ns"}, {SIPPortHintsSetting.Key, "yes"}, {SIPCleartextPortsSetting.Key, []int{5060}},
		{"ipv4_defrag.stale_age", 0}, {"ipv4_defrag.max_fragments", 0}, {"ipv6_defrag.max_datagrams", -1}, {"ipv6_defrag.stale_age", "PRIVATE_INVALID"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			v := reconstructionViper(t)
			v.Set(tc.key, tc.value)
			_, err := Resolve(v, nil)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "PRIVATE_INVALID")
			if strings.HasPrefix(tc.key, "ipv4") {
				_, err = capture.ResolveIPv4DefragConfig(v)
			} else if strings.HasPrefix(tc.key, "ipv6") {
				_, err = capture.ResolveIPv6DefragConfig(v)
			} else {
				_, err = ResolveSIPPriority(v, nil)
			}
			require.Error(t, err)
		})
	}
}

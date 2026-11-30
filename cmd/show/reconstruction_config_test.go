//go:build cli || all

package show

import (
	"encoding/json"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestShowConfigEffectiveReconstructionScopesAndPrecedence(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, `hunter:
  sip_priority:
    promotion_max_flows: 31
    promotion_idle_timeout: 2.5s
    port_hints: true
    partial_prefix_hints: false
    cleartext_ports: ["05070", "5070", "5071"]
ipv4_defrag:
  max_datagrams: 15
  stale_age: 4s
ipv6_defrag:
  max_payload_bytes: 2048
  stale_age: 1ns
private_unrelated: PRIVATE_RECONSTRUCTION_SECRET
`)
	t.Setenv("LIPPYCAT_HUNTER_SIP_PRIORITY_PROMOTION_MAX_FLOWS", "33")
	t.Setenv("LIPPYCAT_IPV4_DEFRAG_MAX_DATAGRAMS", "17")
	before := viper.AllSettings()
	for _, source := range []string{"live", "offline"} {
		stdout, stderr, err := executeShowConfig(t, "--effective", "--source", source)
		require.NoError(t, err)
		require.Empty(t, stderr)
		_, rows := decodeShowResources(t, stdout)
		require.Equal(t, json.Number("33"), rows["hunter.sip_priority.promotion_max_flows"]["effective"])
		require.Equal(t, "environment", rows["hunter.sip_priority.promotion_max_flows"]["source"])
		require.Equal(t, json.Number("2500000000"), rows["hunter.sip_priority.promotion_idle_timeout"]["effective"])
		require.Equal(t, []any{"05070", "5070", "5071"}, rows["hunter.sip_priority.cleartext_ports"]["requested"])
		require.Equal(t, []any{json.Number("5070"), json.Number("5071")}, rows["hunter.sip_priority.cleartext_ports"]["effective"])
		require.Equal(t, json.Number("17"), rows["ipv4_defrag.max_datagrams"]["effective"])
		for _, key := range []string{"max_datagrams", "max_fragments", "max_payload_bytes", "stale_age", "sweep_interval"} {
			require.Equal(t, "shared_ipv4_pool", rows["ipv4_defrag."+key]["scope"], key)
		}
		require.Equal(t, "per_ipv4_datagram", rows["ipv4_defrag.max_fragments_per_datagram"]["scope"])
		require.Equal(t, "shared_ipv6_pool", rows["ipv6_defrag.stale_age"]["scope"])
		require.Equal(t, json.Number("1"), rows["ipv6_defrag.stale_age"]["effective"])
		require.Equal(t, "nanoseconds", rows["ipv6_defrag.stale_age"]["unit"])
		require.Equal(t, "active", rows["ipv4_defrag.sweep_interval"]["status"])
		require.NotContains(t, rows["ipv6_defrag.stale_age"], "backend")
		require.NotContains(t, stdout+stderr, "PRIVATE_RECONSTRUCTION_SECRET")
	}
	require.Equal(t, before, viper.AllSettings())
}

func TestShowConfigEffectiveRejectsInvalidReconstructionWithoutPartialReport(t *testing.T) {
	for _, text := range []string{
		"hunter:\n  sip_priority:\n    promotion_max_flows: 0\n",
		"hunter:\n  sip_priority:\n    cleartext_ports: [5060]\n",
		"ipv4_defrag:\n  stale_age: null\n",
		"ipv6_defrag:\n  max_payload_bytes: false\n",
	} {
		t.Run(text, func(t *testing.T) {
			isolatedShowConfig(t)
			loadShowConfig(t, text)
			stdout, _, err := executeShowConfig(t, "--effective")
			require.Error(t, err)
			require.Empty(t, stdout)
		})
	}
}

//go:build cli || all

package show

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestShowConfigEffectiveDNSResources(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, "hunter:\n  dns:\n    ports: '5353,8053'\n    udp_only: true\n    buffer_bytes: 33554432\n    max_sessions: 42\n")
	t.Setenv("LIPPYCAT_HUNTER_DNS_UDP_ONLY", "false")
	for _, mode := range []string{"packets", "events"} {
		t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", mode)
		out, _, err := executeShowConfig(t, "--effective", "--protocol", "dns", "--source", "offline")
		require.NoError(t, err)
		report, rows := decodeShowResources(t, out)
		require.Equal(t, "dns", report.Protocol)
		require.Equal(t, []any{json.Number("5353"), json.Number("8053")}, rows["hunter.dns.ports"]["effective"])
		require.Equal(t, "viper", rows["hunter.dns.ports"]["source"])
		require.Equal(t, false, rows["hunter.dns.udp_only"]["requested"])
		require.Equal(t, false, rows["hunter.dns.udp_only"]["effective"])
		require.Equal(t, "environment", rows["hunter.dns.udp_only"]["source"])
		require.Equal(t, json.Number("33554432"), rows["hunter.dns.buffer_bytes"]["effective"])
		sessions := rows["hunter.dns.max_sessions"]
		require.Equal(t, json.Number("42"), sessions["requested"])
		require.Equal(t, json.Number("42"), sessions["effective"])
		require.Equal(t, "active", sessions["status"])
	}
	t.Setenv("LIPPYCAT_HUNTER_DNS_UDP_ONLY", "true")
	out, _, err := executeShowConfig(t, "--effective", "--protocol", "dns")
	require.NoError(t, err)
	_, rows := decodeShowResources(t, out)
	require.Nil(t, rows["hunter.dns.max_sessions"]["effective"])
	require.Equal(t, "inactive", rows["hunter.dns.max_sessions"]["status"])
	t.Setenv("LIPPYCAT_EVENTS_DNS_PORTS", "53")
	out, _, err = executeShowConfig(t, "--effective", "--protocol", "dns")
	require.ErrorContains(t, err, "events.dns.ports conflicts with hunter.dns.ports")
	require.Empty(t, out)
}

func TestShowConfigEffectiveTLSResources(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, "hunter:\n  tls:\n    ports: '9443'\n")
	t.Setenv("LIPPYCAT_HUNTER_TLS_PORTS", "443,8443")
	for _, source := range []string{"live", "offline"} {
		out, _, err := executeShowConfig(t, "--effective", "--protocol", "tls", "--source", source)
		require.NoError(t, err)
		report, rows := decodeShowResources(t, out)
		require.Equal(t, "tls", report.Protocol)
		row := rows["hunter.tls.ports"]
		ports := []any{json.Number("443"), json.Number("8443")}
		require.Equal(t, ports, row["requested"])
		require.Equal(t, ports, row["effective"])
		require.Equal(t, "active", row["status"])
		require.Equal(t, "ports", row["unit"])
		require.Equal(t, "environment", row["source"])
	}
	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "events")
	t.Setenv("LIPPYCAT_HUNTER_EVENTS_FALLBACK_TO_PACKETS", "true")
	out, _, err := executeShowConfig(t, "--effective", "--protocol", "tls")
	require.ErrorContains(t, err, "TLS event selection does not support packet fallback")
	require.Empty(t, out)
}

func TestShowConfigEffectiveHTTPPortsAndSessions(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, "hunter:\n  http:\n    ports: '18080'\n    max_sessions: 42\n    host: PRIVATE-http-selector\n")
	t.Setenv("LIPPYCAT_HUNTER_HTTP_PORTS", "18081,18082")
	for _, mode := range []string{"packets", "events"} {
		t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", mode)
		out, _, err := executeShowConfig(t, "--effective", "--protocol", "http")
		require.NoError(t, err)
		require.NotContains(t, out, "PRIVATE-http-selector")
		report, rows := decodeShowResources(t, out)
		require.Equal(t, "http", report.Protocol)
		ports := rows["hunter.http.ports"]
		require.Equal(t, []any{json.Number("18081"), json.Number("18082")}, ports["effective"])
		require.Equal(t, "environment", ports["source"])
		sessions := rows["hunter.http.max_sessions"]
		require.Equal(t, json.Number("42"), sessions["requested"])
		require.Equal(t, json.Number("42"), sessions["effective"])
		require.Equal(t, "active", sessions["status"])
		require.Equal(t, "sessions", sessions["unit"])
		require.Equal(t, "viper", sessions["source"])
	}
}

func TestShowConfigEffectiveRADIUSPortsAndAssociationLimits(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, "radius:\n  ports: '2412,1813,2412'\n  transaction_timeout: '10s'\n  quiet_guard: '40s'\n  max_per_key: 4\n  username: PRIVATE-radius-selector\n")
	t.Setenv("LIPPYCAT_RADIUS_MAX_PER_KEY", "3")
	for _, mode := range []string{"packets", "events"} {
		t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", mode)
		out, _, err := executeShowConfig(t, "--effective", "--protocol", "radius")
		require.NoError(t, err)
		require.NotContains(t, out, "PRIVATE-radius-selector")
		report, rows := decodeShowResources(t, out)
		require.Equal(t, "radius", report.Protocol)
		ports := rows["radius.ports"]
		require.Equal(t, []any{json.Number("2412"), json.Number("1813"), json.Number("2412")}, ports["requested"])
		require.Equal(t, []any{json.Number("1812"), json.Number("1813"), json.Number("2412")}, ports["effective"])
		require.Equal(t, "viper", ports["source"])
		require.Equal(t, "active", ports["status"])
		timeout := rows["radius.transaction_timeout"]
		require.Equal(t, "10s", timeout["requested"])
		require.Equal(t, "nanoseconds", timeout["unit"])
		maxPerKey := rows["radius.max_per_key"]
		require.Equal(t, json.Number("3"), maxPerKey["requested"])
		require.Equal(t, "environment", maxPerKey["source"])
		if mode == "packets" {
			require.Equal(t, json.Number("10000000000"), timeout["effective"])
			require.Equal(t, json.Number("3"), maxPerKey["effective"])
			require.Equal(t, "active", maxPerKey["status"])
		} else {
			require.Nil(t, timeout["effective"])
			require.Nil(t, maxPerKey["effective"])
			require.Equal(t, "inactive", maxPerKey["status"])
		}
	}
}

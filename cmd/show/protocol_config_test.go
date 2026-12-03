//go:build cli || all

package show

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/viper"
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

func TestShowConfigEffectiveTLSRetentionScope(t *testing.T) {
	isolatedShowConfig(t)
	const limit = "8388608"
	t.Setenv("LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES", limit)
	for _, tc := range []struct{ protocol, mode, scope string }{
		{"tls", "packets", "hunter_tls_packet_retention"},
		{"tls", "events", "shared_event_reassembly"},
		{"common", "packets", "shared_event_reassembly"},
		{"common", "events", "shared_event_reassembly"},
	} {
		for _, source := range []string{"live", "offline"} {
			t.Run(tc.protocol+"/"+tc.mode+"/"+source, func(t *testing.T) {
				t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", tc.mode)
				out, _, err := executeShowConfig(t, "--effective", "--protocol", tc.protocol, "--source", source)
				require.NoError(t, err)
				_, rows := decodeShowResources(t, out)
				row := rows["events.reassembly.max_retained_bytes"]
				require.Equal(t, tc.scope, row["scope"])
				require.Equal(t, "active", row["status"])
				require.Equal(t, "environment", row["source"])
				require.Equal(t, "bytes", row["unit"])
				require.Equal(t, "bytes", row["requested_unit"])
				require.Equal(t, json.Number(limit), row["requested"])
				require.Equal(t, json.Number(limit), row["effective"])
			})
		}
	}
}

func TestShowConfigEffectiveHTTPResources(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, `hunter:
  http:
    ports: '18080'
    max_sessions: 42
    host: PRIVATE-http-selector
    capture_body: true
    max_body_size: 128
    buffer_bytes: 33554432
    max_header_bytes: 2048
`)
	t.Setenv("LIPPYCAT_HUNTER_HTTP_PORTS", "18081,18082")
	t.Setenv("LIPPYCAT_HUNTER_HTTP_MAX_HEADER_BYTES", "4096")
	for _, mode := range []string{"packets", "events"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", mode)
			retentionScope := "hunter_http_packet_retention"
			if mode == "events" {
				retentionScope = "hunter_http_event_retention"
				t.Setenv("LIPPYCAT_HUNTER_HTTP_CAPTURE_BODY", "false")
			}
			for _, source := range []string{"live", "offline"} {
				t.Run(source, func(t *testing.T) {
					out, _, err := executeShowConfig(t, "--effective", "--protocol", "http", "--source", source)
					require.NoError(t, err)
					require.NotContains(t, out, "PRIVATE-")
					report, rows := decodeShowResources(t, out)
					require.Equal(t, "http", report.Protocol)
					require.Equal(t, source, report.Source)
					ports := rows["hunter.http.ports"]
					require.Equal(t, []any{json.Number("18081"), json.Number("18082")}, ports["effective"])
					require.Equal(t, "environment", ports["source"])
					sessions := rows["hunter.http.max_sessions"]
					require.Equal(t, json.Number("42"), sessions["requested"])
					require.Equal(t, json.Number("42"), sessions["effective"])
					require.Equal(t, "active", sessions["status"])
					require.Equal(t, "sessions", sessions["unit"])
					require.Equal(t, "viper", sessions["source"])
					buffer := rows["hunter.http.buffer_bytes"]
					require.Equal(t, json.Number("33554432"), buffer["requested"])
					require.Equal(t, json.Number("33554432"), buffer["effective"])
					require.Equal(t, "bytes", buffer["unit"])
					require.Equal(t, retentionScope, buffer["scope"])
					require.Equal(t, "active", buffer["status"])
					header := rows["hunter.http.max_header_bytes"]
					require.Equal(t, json.Number("4096"), header["requested"])
					require.Equal(t, json.Number("4096"), header["effective"])
					require.Equal(t, "environment", header["source"])
					capture, preview := rows["hunter.http.capture_body"], rows["hunter.http.max_body_size"]
					require.Equal(t, mode == "packets", capture["requested"])
					require.Equal(t, mode == "packets", capture["effective"])
					require.Equal(t, json.Number("128"), preview["requested"])
					if mode == "packets" {
						require.Equal(t, "viper", capture["source"])
						require.Equal(t, "active", preview["status"])
						require.Equal(t, json.Number("128"), preview["effective"])
					} else {
						require.Equal(t, "environment", capture["source"])
						require.Equal(t, "inactive", preview["status"])
						require.Nil(t, preview["effective"])
					}
				})
			}
		})
	}
	t.Setenv("LIPPYCAT_HUNTER_HTTP_MAX_BODY_SIZE", "PRIVATE-invalid-preview")
	out, _, err := executeShowConfig(t, "--effective", "--protocol", "http")
	require.ErrorContains(t, err, "hunter.http.max_body_size")
	require.NotContains(t, err.Error(), "PRIVATE-")
	require.Empty(t, out)
}

func TestShowConfigEffectiveRADIUSPortsAndAssociationLimits(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, "radius:\n  ports: '2412,1813,2412'\n  transaction_timeout: '10s'\n  quiet_guard: '40s'\n  max_per_key: 4\n  username: PRIVATE-radius-selector\n")
	t.Setenv("LIPPYCAT_RADIUS_MAX_PER_KEY", "3")
	for _, mode := range []string{"packets", "events"} {
		t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", mode)
		for _, source := range []string{"live", "offline"} {
			t.Run(mode+"/"+source, func(t *testing.T) {
				out, _, err := executeShowConfig(t, "--effective", "--protocol", "radius", "--source", source)
				require.NoError(t, err)
				require.NotContains(t, out, "PRIVATE-radius-selector")
				report, rows := decodeShowResources(t, out)
				require.Equal(t, "radius", report.Protocol)
				require.Equal(t, source, report.Source)
				ports := rows["radius.ports"]
				require.Equal(t, []any{json.Number("2412"), json.Number("1813"), json.Number("2412")}, ports["requested"])
				require.Equal(t, []any{json.Number("1812"), json.Number("1813"), json.Number("2412")}, ports["effective"])
				require.Equal(t, "viper", ports["source"])
				require.Equal(t, "active", ports["status"])
				require.Equal(t, "10s", rows["radius.transaction_timeout"]["requested"])
				require.Equal(t, "nanoseconds", rows["radius.transaction_timeout"]["unit"])
				require.Equal(t, json.Number("3"), rows["radius.max_per_key"]["requested"])
				require.Equal(t, "environment", rows["radius.max_per_key"]["source"])
				for key, effective := range map[string]json.Number{
					"transaction_timeout": "10000000000", "quiet_guard": "40000000000", "cleanup_interval": "1000000000",
					"max_candidates": "65536", "max_per_key": "3", "max_suppression_keys": "65536",
					"candidate_bytes": "67108864", "total_bytes": "100663296",
				} {
					row := rows["radius."+key]
					require.Equal(t, "active", row["status"], key)
					require.Equal(t, "hunter_radius_correlation", row["scope"], key)
					require.Equal(t, effective, row["effective"], key)
				}
			})
		}
	}
	for _, protocol := range []string{"common", "dns"} {
		out, _, err := executeShowConfig(t, "--effective", "--protocol", protocol)
		require.NoError(t, err)
		_, rows := decodeShowResources(t, out)
		require.NotContains(t, rows, "radius.transaction_timeout")
	}
}

func TestShowConfigEffectiveHTTPEventFramingPreflight(t *testing.T) {
	for _, tc := range []struct{ name, yaml, want string }{
		{"header exceeds envelope", "max_header_bytes: 2097152", "HTTP event framing/preview configuration"},
		{"body exceeds envelope", "max_body_size: 2097152", "HTTP event framing/preview configuration"},
		{"retention below reservation", "buffer_bytes: 8", "below minimum connection reservation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolatedShowConfig(t)
			t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "events")
			loadShowConfig(t, "hunter:\n  http:\n    "+tc.yaml+"\n")
			for _, source := range []string{"live", "offline"} {
				out, _, err := executeShowConfig(t, "--effective", "--protocol", "http", "--source", source)
				require.ErrorContains(t, err, tc.want)
				require.Empty(t, out)
			}
			t.Setenv("LIPPYCAT_HUNTER_HTTP_MAX_HEADER_BYTES", "1024")
			t.Setenv("LIPPYCAT_HUNTER_HTTP_MAX_BODY_SIZE", "256")
			t.Setenv("LIPPYCAT_HUNTER_HTTP_BUFFER_BYTES", "67108864")
			out, _, err := executeShowConfig(t, "--effective", "--protocol", "http")
			require.NoError(t, err)
			_, rows := decodeShowResources(t, out)
			require.Equal(t, json.Number("1024"), rows["hunter.http.max_header_bytes"]["effective"])
			require.Equal(t, json.Number("256"), rows["hunter.http.max_body_size"]["requested"])
			require.Equal(t, json.Number("67108864"), rows["hunter.http.buffer_bytes"]["effective"])
		})
	}
}

func TestShowConfigEffectiveHTTPPacketFramingPreflight(t *testing.T) {
	isolatedShowConfig(t)
	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "packets")
	for _, source := range []string{"live", "offline"} {
		t.Run(source, func(t *testing.T) {
			t.Setenv("LIPPYCAT_HUNTER_HTTP_BUFFER_BYTES", "8")
			out, _, err := executeShowConfig(t, "--effective", "--protocol", "http", "--source", source)
			require.ErrorContains(t, err, "hunter.http.buffer_bytes must exceed the configured HTTP framing reservation")
			require.Empty(t, out)

			t.Setenv("LIPPYCAT_HUNTER_HTTP_BUFFER_BYTES", "67108864")
			out, _, err = executeShowConfig(t, "--effective", "--protocol", "http", "--source", source)
			require.NoError(t, err)
			_, rows := decodeShowResources(t, out)
			limit := rows["hunter.http.buffer_bytes"]
			require.Equal(t, "active", limit["status"])
			require.Equal(t, "environment", limit["source"])
			require.Equal(t, json.Number("67108864"), limit["effective"])

			t.Setenv("LIPPYCAT_HUNTER_HTTP_MAX_HEADER_BYTES", strconv.Itoa(math.MaxInt))
			out, _, err = executeShowConfig(t, "--effective", "--protocol", "http", "--source", source)
			require.ErrorContains(t, err, "HTTP framing reservation overflow")
			require.Empty(t, out)
		})
	}
}

func TestShowConfigEffectiveHTTPPacketFixedWorkspaceBoundary(t *testing.T) {
	isolatedShowConfig(t)
	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "packets")
	loadShowConfig(t, "hunter:\n  http:\n    ports: '8000,8080,9090'\n    max_header_bytes: 4096\n")
	resources, err := hunterconfig.ResolveHTTPResources(viper.GetViper(), nil)
	require.NoError(t, err)
	cfg, err := resources.PacketProcessorConfig(1)
	require.NoError(t, err)
	floor := http.HTTPHunterProcessorFixedReservation(cfg) + uint64(cfg.FramingBytes)
	for _, source := range []string{"live", "offline"} {
		t.Run(source, func(t *testing.T) {
			t.Setenv("LIPPYCAT_HUNTER_HTTP_BUFFER_BYTES", strconv.FormatUint(floor, 10))
			out, _, err := executeShowConfig(t, "--effective", "--protocol", "http", "--source", source)
			require.ErrorContains(t, err, "hunter HTTP retention: HTTP byte allowance must exceed fixed workspace and framing reservation "+strconv.FormatUint(floor, 10))
			require.Empty(t, out)

			allowed := strconv.FormatUint(floor+1, 10)
			t.Setenv("LIPPYCAT_HUNTER_HTTP_BUFFER_BYTES", allowed)
			out, _, err = executeShowConfig(t, "--effective", "--protocol", "http", "--source", source)
			require.NoError(t, err)
			_, rows := decodeShowResources(t, out)
			limit := rows["hunter.http.buffer_bytes"]
			require.Equal(t, "active", limit["status"])
			require.Equal(t, json.Number(allowed), limit["effective"])
		})
	}
}

func TestShowConfigEffectiveHTTPPacketPreviewUsesPacketLimits(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, "hunter:\n  http:\n    capture_body: true\n    max_body_size: 2097152\n")
	out, _, err := executeShowConfig(t, "--effective", "--protocol", "http")
	require.NoError(t, err)
	_, rows := decodeShowResources(t, out)
	require.Equal(t, json.Number("2097152"), rows["hunter.http.max_body_size"]["effective"])
}

func TestShowConfigEffectiveVoIPPortRestrictions(t *testing.T) {
	isolatedShowConfig(t)
	const sip = "hunter.voip.sip_ports"
	const rtp = "hunter.voip.rtp_port_ranges"
	loadShowConfig(t, "hunter:\n  voip:\n    sip_ports: '5060, 5080'\n    rtp_port_ranges: '10000-11000'\n")
	t.Setenv("LIPPYCAT_HUNTER_VOIP_RTP_PORT_RANGES", "12000 - 12500, 13000-13000")
	for _, source := range []string{"live", "offline"} {
		stdout, _, err := executeShowConfig(t, "--effective", "--protocol", "voip", "--source", source)
		require.NoError(t, err)
		_, rows := decodeShowResources(t, stdout)
		require.Equal(t, "5060, 5080", rows[sip]["requested"])
		require.Equal(t, []any{json.Number("5060"), json.Number("5080")}, rows[sip]["effective"])
		require.Equal(t, "viper", rows[sip]["source"])
		require.Equal(t, "12000 - 12500, 13000-13000", rows[rtp]["requested"])
		require.Equal(t, []any{[]any{json.Number("12000"), json.Number("12500")}, []any{json.Number("13000"), json.Number("13000")}}, rows[rtp]["effective"])
		require.Equal(t, "environment", rows[rtp]["source"])
	}
	t.Setenv("LIPPYCAT_HUNTER_VOIP_SIP_PORTS", "")
	t.Setenv("LIPPYCAT_HUNTER_VOIP_RTP_PORT_RANGES", "")
	out, _, err := executeShowConfig(t, "--effective", "--protocol", "voip")
	require.NoError(t, err)
	_, rows := decodeShowResources(t, out)
	for _, key := range []string{sip, rtp} {
		require.Equal(t, "", rows[key]["requested"])
		require.Equal(t, []any{}, rows[key]["effective"])
		require.Equal(t, "environment", rows[key]["source"])
	}
	for _, tc := range []struct{ env, key, value string }{
		{"LIPPYCAT_HUNTER_VOIP_SIP_PORTS", sip, "5060,,5080"},
		{"LIPPYCAT_HUNTER_VOIP_RTP_PORT_RANGES", rtp, "PRIVATE-range"},
	} {
		t.Setenv(tc.env, tc.value)
		out, stderr, err := executeShowConfig(t, "--effective", "--protocol", "voip")
		require.ErrorContains(t, err, tc.key)
		require.Empty(t, out)
		require.NotContains(t, err.Error()+stderr, tc.value)
		t.Setenv(tc.env, "")
	}
}

func TestShowProtocolResourceEnvironment(t *testing.T) {
	for _, tc := range []struct {
		protocol string
		settings map[string]string
	}{
		{"dns", map[string]string{"ports": "1053", "udp_only": "false", "buffer_bytes": "33554432", "max_sessions": "32"}},
		{"tls", map[string]string{"ports": "8443"}},
		{"http", map[string]string{"ports": "18080", "capture_body": "true", "max_sessions": "20", "max_body_size": "128", "buffer_bytes": "33554432", "max_header_bytes": "2048"}},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			isolatedShowConfig(t)
			viper.AutomaticEnv()
			report := func() map[string]map[string]any {
				out, _, err := executeShowConfig(t, "--effective", "--protocol", tc.protocol)
				require.NoError(t, err)
				_, rows := decodeShowResources(t, out)
				return rows
			}
			prefix := "hunter." + tc.protocol + "."
			before := report()
			for leaf := range tc.settings {
				t.Setenv(strings.ToUpper(prefix+leaf), "PRIVATE-invalid")
			}
			if tc.protocol == "dns" {
				t.Setenv("EVENTS.DNS.PORTS", "PRIVATE-invalid")
			}
			require.Equal(t, before, report())
			for leaf, value := range tc.settings {
				t.Setenv("LIPPYCAT_"+strings.ToUpper(strings.ReplaceAll(prefix+leaf, ".", "_")), value)
			}
			rows := report()
			for leaf, value := range tc.settings {
				row := rows[prefix+leaf]
				require.Equal(t, "environment", row["source"], leaf)
				switch leaf {
				case "ports":
					require.Equal(t, []any{json.Number(value)}, row["requested"], leaf)
				case "capture_body", "udp_only":
					require.Equal(t, value == "true", row["requested"], leaf)
				default:
					require.Equal(t, json.Number(value), row["requested"], leaf)
				}
			}
		})
	}
}

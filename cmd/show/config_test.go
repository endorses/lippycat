//go:build cli || all

package show

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/testutil/durationfixture"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func isolatedShowConfig(t *testing.T) {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	for _, key := range []string{
		"LIPPYCAT_VOIP_TCP_SIP_IDLE_TIMEOUT", "LIPPYCAT_VOIP_MAX_STREAMS",
		"LIPPYCAT_HUNTER_VOIP_SIP_PORTS", "LIPPYCAT_HUNTER_VOIP_RTP_PORT_RANGES",
		"LIPPYCAT_HUNTER_VOIP_FILTER_ENABLED", "LIPPYCAT_HUNTER_VOIP_FILTER_GPU_BACKEND", "LIPPYCAT_HUNTER_VOIP_FILTER_GPU_BATCH_SIZE",
		"LIPPYCAT_VOIP_PATTERN_ALGORITHM", "LIPPYCAT_VOIP_PATTERN_BUFFER_MB",
		"LIPPYCAT_PRODUCTION", "LIPPYCAT_HUNTER_INSECURE", "LIPPYCAT_HUNTER_TLS_SKIP_VERIFY",
		"LIPPYCAT_DETECTOR_MAX_FLOWS", "LIPPYCAT_DETECTOR_MAX_CACHE_ENTRIES", "LIPPYCAT_DETECTOR_MAX_SIP_IP_PAIRS",
		"LIPPYCAT_HUNTER_CAPTURE_SNAPLEN", "LIPPYCAT_HUNTER_BUFFER_SIZE", "LIPPYCAT_HUNTER_SIP_BUFFER_SIZE",
		"LIPPYCAT_HUNTER_BATCH_SIZE", "LIPPYCAT_HUNTER_BATCH_TIMEOUT_MS", "LIPPYCAT_HUNTER_BATCH_QUEUE_SIZE",
		"LIPPYCAT_HUNTER_SLOW_INTERVAL_MS", "LIPPYCAT_PCAP_BUFFER_SIZE", "LIPPYCAT_HUNTER_DISK_BUFFER_MAX_MB",
		"LIPPYCAT_PCAP_TIMEOUT_MS", "PCAP_TIMEOUT_MS", "LIPPYCAT_HUNTER_CAPTURE_PAYLOAD_BYTES",
		"LIPPYCAT_HUNTER_FORWARDING_PAYLOAD_BYTES", "LIPPYCAT_HUNTER_DISK_BUFFER_ENABLED",
		"LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES",
		"LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_BYTES", "LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_AGE", "LIPPYCAT_HUNTER_FORWARD_MODE",
		"LIPPYCAT_HUNTER_EVENTS_SPOOL_EXHAUSTION_POLICY", "LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE", "LIPPYCAT_HUNTER_EVENTS_DELIVERY_PROFILE",
		"LIPPYCAT_HUNTER_PACKETS_ACK_SCOPE",
		"LIPPYCAT_HUNTER_EMAIL_PROTOCOL", "LIPPYCAT_HUNTER_EMAIL_SMTP_PORTS", "LIPPYCAT_HUNTER_EMAIL_IMAP_PORTS",
		"LIPPYCAT_HUNTER_EMAIL_POP3_PORTS", "LIPPYCAT_HUNTER_EMAIL_CAPTURE_BODY", "LIPPYCAT_HUNTER_EMAIL_MAX_BODY_SIZE",
		"LIPPYCAT_HUNTER_EVENTS_FALLBACK_TO_PACKETS",
		"LIPPYCAT_HUNTER_DNS_PORTS", "LIPPYCAT_HUNTER_DNS_UDP_ONLY", "LIPPYCAT_HUNTER_DNS_BUFFER_BYTES", "LIPPYCAT_HUNTER_DNS_MAX_SESSIONS",
		"LIPPYCAT_EVENTS_DNS_PORTS", "LIPPYCAT_HUNTER_TLS_PORTS",
		"LIPPYCAT_HUNTER_HTTP_PORTS", "LIPPYCAT_HUNTER_HTTP_MAX_SESSIONS",
		"LIPPYCAT_HUNTER_HTTP_CAPTURE_BODY", "LIPPYCAT_HUNTER_HTTP_MAX_BODY_SIZE",
		"LIPPYCAT_HUNTER_HTTP_BUFFER_BYTES", "LIPPYCAT_HUNTER_HTTP_MAX_HEADER_BYTES",
		"LIPPYCAT_RADIUS_PORTS", "LIPPYCAT_RADIUS_TRANSACTION_TIMEOUT", "LIPPYCAT_RADIUS_QUIET_GUARD", "LIPPYCAT_RADIUS_CLEANUP_INTERVAL",
		"LIPPYCAT_RADIUS_MAX_CANDIDATES", "LIPPYCAT_RADIUS_MAX_PER_KEY", "LIPPYCAT_RADIUS_MAX_SUPPRESSION_KEYS", "LIPPYCAT_RADIUS_CANDIDATE_BYTES", "LIPPYCAT_RADIUS_TOTAL_BYTES",
		"LIPPYCAT_HUNTER_VOIP_PRESERVE_FRAGMENT_ORIGINALS", "LIPPYCAT_HUNTER_VOIP_PRESERVE_TCP_ORIGINALS", "LIPPYCAT_HUNTER_VOIP_PRESERVE_FRAGMENTED_TCP_ORIGINALS",
		"LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_BYTES", "LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_RECORD_BYTES", "LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_READ_BYTES",
		"LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_AGE", "LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_RECORDS", "LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_LOSS_RANGES",
		"LIPPYCAT_HUNTER_FAILOVER_ATTEMPT_TIMEOUT", "LIPPYCAT_HUNTER_FAILOVER_RECONNECT_ATTEMPTS", "LIPPYCAT_HUNTER_FAILOVER_RETRY_INITIAL", "LIPPYCAT_HUNTER_FAILOVER_RETRY_MAX",
		"LIPPYCAT_HUNTER_SHUTDOWN_DRAIN_TIMEOUT_MS", "LIPPYCAT_HUNTER_SHUTDOWN_TIMEOUT_MS",
		"LIPPYCAT_HUNTER_SIP_PRIORITY_PROMOTION_MAX_FLOWS", "LIPPYCAT_HUNTER_SIP_PRIORITY_PROMOTION_IDLE_TIMEOUT", "LIPPYCAT_HUNTER_SIP_PRIORITY_PORT_HINTS", "LIPPYCAT_HUNTER_SIP_PRIORITY_PARTIAL_PREFIX_HINTS", "LIPPYCAT_HUNTER_SIP_PRIORITY_CLEARTEXT_PORTS",
		"LIPPYCAT_IPV4_DEFRAG_MAX_DATAGRAMS", "LIPPYCAT_IPV4_DEFRAG_MAX_FRAGMENTS", "LIPPYCAT_IPV4_DEFRAG_MAX_PAYLOAD_BYTES", "LIPPYCAT_IPV4_DEFRAG_MAX_FRAGMENTS_PER_DATAGRAM", "LIPPYCAT_IPV4_DEFRAG_STALE_AGE", "LIPPYCAT_IPV4_DEFRAG_SWEEP_INTERVAL",
		"LIPPYCAT_IPV6_DEFRAG_MAX_DATAGRAMS", "LIPPYCAT_IPV6_DEFRAG_MAX_FRAGMENTS", "LIPPYCAT_IPV6_DEFRAG_MAX_PAYLOAD_BYTES", "LIPPYCAT_IPV6_DEFRAG_MAX_FRAGMENTS_PER_DATAGRAM", "LIPPYCAT_IPV6_DEFRAG_STALE_AGE",
		"LIPPYCAT_HUNTER_OFFLINE_MAX_PACKET_BYTES", "LIPPYCAT_HUNTER_OFFLINE_MAX_RECORD_BYTES", "LIPPYCAT_HUNTER_OFFLINE_MAX_READER_BYTES", "LIPPYCAT_HUNTER_OFFLINE_MAX_TEMP_BYTES", "LIPPYCAT_HUNTER_OFFLINE_MAX_FILES", "LIPPYCAT_HUNTER_OFFLINE_MAX_INTERFACES",
		"LIPPYCAT_HUNTER_OFFLINE_REPEAT_COUNT", "LIPPYCAT_HUNTER_OFFLINE_PACE",
		"LIPPYCAT_PROMISCUOUS", "LIPPYCAT_HUNTER_NO_FILTER_POLICY",
		"LIPPYCAT_ESP_NULL", "LIPPYCAT_ESP_HEURISTIC", "LIPPYCAT_ESP_ICV_SIZE", "ESP_NULL", "ESP_HEURISTIC", "ESP_ICV_SIZE",
	} {
		if previous, found := os.LookupEnv(key); found {
			require.NoError(t, os.Unsetenv(key))
			t.Cleanup(func() { require.NoError(t, os.Setenv(key, previous)) })
		}
	}
}

type showResourceReport struct {
	Protocol  string           `json:"protocol"`
	Version   int              `json:"version"`
	Role      string           `json:"role"`
	Source    string           `json:"source"`
	Resources []map[string]any `json:"resources"`
}

func decodeShowResources(t *testing.T, stdout string) (showResourceReport, map[string]map[string]any) {
	t.Helper()
	var report showResourceReport
	decoder := json.NewDecoder(strings.NewReader(stdout))
	decoder.UseNumber()
	require.NoError(t, decoder.Decode(&report))
	var extra any
	require.ErrorIs(t, decoder.Decode(&extra), io.EOF, "diagnostics must emit exactly one JSON document")
	require.Equal(t, 1, report.Version)
	require.Equal(t, "hunter", report.Role)
	expected := map[string]bool{
		"hunter.events.fallback_to_packets": true,
		"LIPPYCAT_PRODUCTION":               true, "hunter.insecure": true, "hunter.tls.skip_verify": true,
		"hunter.shutdown_drain_timeout_ms": true, "hunter.shutdown_timeout_ms": true,
		"hunter.buffer_size": true, "hunter.sip_buffer_size": true, "hunter.batch_size": true,
		"hunter.batch_timeout_ms": true, "hunter.batch_queue_size": true, "hunter.slow_interval_ms": true,
		"hunter.capture.snaplen": true, "pcap_buffer_size": true, "pcap_timeout_ms": true,
		"hunter.capture_payload_bytes": true, "hunter.forwarding_payload_bytes": true,
		"events.reassembly.max_retained_bytes": true,
		"hunter.events.spool.max_bytes":        true, "hunter.events.spool.max_age": true,
		"hunter.events.spool.exhaustion_policy": true,
		"hunter.packets.spool.max_bytes":        true, "hunter.packets.spool.max_record_bytes": true, "hunter.packets.spool.max_read_bytes": true,
		"hunter.packets.spool.max_age": true, "hunter.packets.spool.max_records": true, "hunter.packets.spool.max_loss_ranges": true,
		"hunter.disk_buffer.enabled": true, "hunter.disk_buffer.max_mb": true,
	}
	for _, key := range []string{
		"hunter.sip_priority.promotion_max_flows", "hunter.sip_priority.promotion_idle_timeout", "hunter.sip_priority.port_hints", "hunter.sip_priority.partial_prefix_hints", "hunter.sip_priority.cleartext_ports",
		"ipv4_defrag.max_datagrams", "ipv4_defrag.max_fragments", "ipv4_defrag.max_payload_bytes", "ipv4_defrag.max_fragments_per_datagram", "ipv4_defrag.stale_age", "ipv4_defrag.sweep_interval",
		"ipv6_defrag.max_datagrams", "ipv6_defrag.max_fragments", "ipv6_defrag.max_payload_bytes", "ipv6_defrag.max_fragments_per_datagram", "ipv6_defrag.stale_age",
		"hunter.offline.max_packet_bytes", "hunter.offline.max_record_bytes", "hunter.offline.max_reader_bytes", "hunter.offline.max_temp_bytes", "hunter.offline.max_files", "hunter.offline.max_interfaces",
		"hunter.offline.repeat_count", "hunter.offline.pace",
		"hunter.failover.attempt_timeout", "hunter.failover.reconnect_attempts", "hunter.failover.retry_initial", "hunter.failover.retry_max",
		"esp_null", "esp_heuristic", "esp_icv_size",
		"detector.max_flows", "detector.max_cache_entries", "detector.max_sip_ip_pairs",
		"voip.sip_retained_payload_bytes", "voip.sip_retained_metadata_bytes",
		"voip.pattern_algorithm", "voip.pattern_buffer_mb",
		"hunter.voip_filter.enabled", "hunter.voip_filter.gpu_backend", "hunter.voip_filter.gpu_batch_size",
		"hunter.voip.preserve_fragment_originals",
		"hunter.voip.preserve_tcp_originals",
		"hunter.voip.preserve_fragmented_tcp_originals",
		"promiscuous", "hunter.no_filter_policy", "hunter.filter_policy.mode", "hunter.forward_mode", "hunter.events.delivery_profile", "hunter.packets.delivery_profile", "hunter.packets.ack_scope",
	} {
		expected[key] = true
	}
	if report.Protocol == "voip" {
		for _, field := range []string{"max_assemblies", "max_bytes", "max_segments", "lifetime", "max_pending_messages", "max_pending_bytes"} {
			expected["hunter.voip.sms."+field] = true
		}
		expected["hunter.voip.udp_only"] = true
		expected["voip.call_expiration_time"] = true
		expected["hunter.voip.sip_ports"] = true
		expected["hunter.voip.rtp_port_ranges"] = true
		expected["voip.max_streams"] = true
		expected["voip.tcp_sip_idle_timeout"] = true
	}
	if report.Protocol == "email" {
		for _, field := range []string{"protocol", "smtp_ports", "imap_ports", "pop3_ports", "capture_body", "max_body_size"} {
			expected["hunter.email."+field] = true
		}
	}
	if report.Protocol == "dns" {
		for _, field := range []string{"ports", "udp_only", "buffer_bytes", "max_sessions"} {
			expected["hunter.dns."+field] = true
		}
	}
	if report.Protocol == "tls" {
		expected["hunter.tls.ports"] = true
	}
	if report.Protocol == "http" {
		for _, field := range []string{"ports", "max_sessions", "buffer_bytes", "max_header_bytes", "capture_body", "max_body_size"} {
			expected["hunter.http."+field] = true
		}
	}
	if report.Protocol == "radius" {
		for _, field := range []string{"ports", "transaction_timeout", "quiet_guard", "cleanup_interval", "max_candidates",
			"max_per_key", "max_suppression_keys", "candidate_bytes", "total_bytes"} {
			expected["radius."+field] = true
		}
	}
	rows := make(map[string]map[string]any)
	require.Len(t, report.Resources, len(expected))
	for _, row := range report.Resources {
		key, ok := row["key"].(string)
		require.True(t, ok)
		require.True(t, expected[key], "effective diagnostics must use the fixed resource allowlist")
		require.NotContains(t, rows, key, "resource keys must be unique")
		rows[key] = row
		for _, required := range []string{"requested", "effective", "requested_unit", "unit", "scope", "status", "source"} {
			require.Contains(t, row, required)
		}
		for _, field := range []string{"requested_unit", "unit", "scope", "status", "source"} {
			require.NotEmpty(t, row[field])
		}
		fields := []string{"key", "requested", "effective", "requested_unit", "unit", "scope", "status", "source", "backend"}
		if key == "hunter.capture_payload_bytes" {
			fields = append(fields, "regular_input_payload_limit_bytes")
		}
		for field := range row {
			require.Contains(t, fields, field)
		}
	}
	return report, rows
}

func TestShowConfigEffectiveOfflineReaderLimitsAndApplicability(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, `hunter:
  offline:
    files: [PRIVATE_INPUT_PATH_MUST_NOT_BE_OPENED]
    max_packet_bytes: 1024
    max_record_bytes: 32768
    max_reader_bytes: 4194304
    max_temp_bytes: 12345678
    max_files: 25
`)
	t.Setenv("LIPPYCAT_HUNTER_OFFLINE_MAX_PACKET_BYTES", "2048")
	t.Setenv("LIPPYCAT_HUNTER_OFFLINE_MAX_FILES", "12")
	before := viper.AllSettings()
	for _, source := range []string{"offline", "live"} {
		stdout, stderr, err := executeShowConfig(t, "--effective", "--source", source)
		require.NoError(t, err)
		require.Empty(t, stderr)
		require.NotContains(t, stdout, "PRIVATE_INPUT_PATH_MUST_NOT_BE_OPENED")
		report, rows := decodeShowResources(t, stdout)
		require.Equal(t, source, report.Source)
		for _, item := range []struct{ name, value, unit, scope, provenance string }{
			{"max_packet_bytes", "2048", "bytes", "offline_captured_packet", "environment"},
			{"max_record_bytes", "32768", "bytes", "offline_decoded_record", "viper"},
			{"max_reader_bytes", "4194304", "bytes", "offline_reader_aggregate", "viper"},
			{"max_temp_bytes", "12345678", "bytes", "offline_temporary_storage", "viper"},
			{"max_files", "12", "arguments", "offline_file_arguments_per_pass", "environment"},
			{"max_interfaces", "4096", "descriptors", "offline_active_interfaces_aggregate", "default"},
		} {
			row := rows["hunter.offline."+item.name]
			require.Equal(t, json.Number(item.value), row["requested"], item.name)
			require.Equal(t, item.unit, row["requested_unit"], item.name)
			require.Equal(t, item.unit, row["unit"], item.name)
			require.Equal(t, item.scope, row["scope"], item.name)
			require.Equal(t, item.provenance, row["source"], item.name)
			require.NotContains(t, row, "backend")
			switch {
			case source == "live":
				require.Equal(t, "inapplicable", row["status"], item.name)
				require.Nil(t, row["effective"])
			case item.name == "max_temp_bytes":
				require.Equal(t, "inactive", row["status"])
				require.Nil(t, row["effective"])
			default:
				require.Equal(t, "active", row["status"], item.name)
				require.Equal(t, json.Number(item.value), row["effective"], item.name)
			}
		}
	}
	require.Equal(t, before, viper.AllSettings())
}

func TestShowConfigEffectiveOfflineReaderRejectsInvalidSelectedValues(t *testing.T) {
	for _, tc := range []struct{ value, reason string }{
		{"PRIVATE_BAD_LIMIT", "hunter.offline.max_packet_bytes"},
		{"16777216", "max_packet_bytes + 16 <= max_record_bytes"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			isolatedShowConfig(t)
			loadShowConfig(t, "hunter:\n  offline:\n    files: [PRIVATE_FILE_NAME]\n    max_packet_bytes: 2048\n")
			t.Setenv("LIPPYCAT_HUNTER_OFFLINE_MAX_PACKET_BYTES", tc.value)
			stdout, stderr, err := executeShowConfig(t, "--effective", "--source", "offline")
			require.ErrorContains(t, err, tc.reason)
			require.Empty(t, stdout)
			require.NotContains(t, err.Error()+stderr, "PRIVATE_")
		})
	}
}

func TestShowConfigEffectiveReplaySettingsAndApplicability(t *testing.T) {
	isolatedShowConfig(t)
	viper.AutomaticEnv()
	t.Setenv("HUNTER.OFFLINE.REPEAT_COUNT", "9")
	t.Setenv("HUNTER.OFFLINE.PACE", "true")
	check := func(source, passes, passSource, paceSource string, pace bool) {
		t.Helper()
		before := viper.AllSettings()
		stdout, stderr, err := executeShowConfig(t, "--effective", "--source", source)
		require.NoError(t, err)
		require.Empty(t, stderr)
		require.NotContains(t, stdout, "PRIVATE_REPLAY_FILE_NAME")
		report, rows := decodeShowResources(t, stdout)
		require.Equal(t, source, report.Source)
		for _, want := range []struct {
			key, unit, scope, provenance string
			value                        any
		}{
			{"hunter.offline.repeat_count", "passes", "offline_replay_run", passSource, json.Number(passes)},
			{"hunter.offline.pace", "boolean", "offline_replay_pacing", paceSource, pace},
		} {
			row := rows[want.key]
			require.Equal(t, want.value, row["requested"])
			require.Equal(t, want.unit, row["requested_unit"])
			require.Equal(t, want.unit, row["unit"])
			require.Equal(t, want.scope, row["scope"])
			require.Equal(t, want.provenance, row["source"])
			require.NotContains(t, row, "backend")
			if source == "offline" {
				require.Equal(t, "active", row["status"])
				require.Equal(t, want.value, row["effective"])
			} else {
				require.Equal(t, "inapplicable", row["status"])
				require.Nil(t, row["effective"])
			}
		}
		require.Equal(t, before, viper.AllSettings())
	}
	check("offline", "1", "default", "default", false)
	loadShowConfig(t, `hunter:
  offline:
    files: [PRIVATE_REPLAY_FILE_NAME]
    repeat_count: 3
    pace: true
`)
	check("offline", "3", "viper", "configuration", true)
	t.Setenv("LIPPYCAT_HUNTER_OFFLINE_REPEAT_COUNT", "007")
	t.Setenv("LIPPYCAT_HUNTER_OFFLINE_PACE", "false")
	check("offline", "7", "environment", "environment", false)
	check("live", "7", "environment", "environment", false)
}

func TestShowConfigEffectiveReplayRejectsInvalidSelectedValues(t *testing.T) {
	for _, tc := range []struct{ name, key, env, value string }{
		{"zero count", "hunter.offline.repeat_count", "LIPPYCAT_HUNTER_OFFLINE_REPEAT_COUNT", "0"},
		{"oversized count", "hunter.offline.repeat_count", "LIPPYCAT_HUNTER_OFFLINE_REPEAT_COUNT", "4294967296"},
		{"malformed count", "hunter.offline.repeat_count", "LIPPYCAT_HUNTER_OFFLINE_REPEAT_COUNT", "PRIVATE_INVALID_COUNT"},
		{"malformed pace", "hunter.offline.pace", "LIPPYCAT_HUNTER_OFFLINE_PACE", "PRIVATE_INVALID_PACE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolatedShowConfig(t)
			loadShowConfig(t, "hunter:\n  offline:\n    files: [PRIVATE_REPLAY_FILE_NAME]\n    repeat_count: 2\n    pace: true\n")
			t.Setenv(tc.env, tc.value)
			stdout, stderr, err := executeShowConfig(t, "--effective", "--source", "offline")
			require.ErrorContains(t, err, tc.key)
			require.Empty(t, stdout)
			require.NotContains(t, err.Error()+stderr, "PRIVATE_")
		})
	}
}

func TestShowConfigEffectiveResolvesSelectedLayersSentinelsAndUnits(t *testing.T) {
	isolatedShowConfig(t)
	diskPath := filepath.Join(t.TempDir(), "must-not-open")
	loadShowConfig(t, "api_key: PRIVATE_EFFECTIVE_CREDENTIAL\nunknown_selector: PRIVATE_SELECTOR\npcap_buffer_size: -1\npcap_timeout_ms: 0\nhunter:\n  buffer_size: 11\n  sip_buffer_size: 0\n  batch_timeout_ms: 250\n  batch_queue_size: 0\n  slow_interval_ms: 120\n  capture:\n    snaplen: 1024\n  capture_payload_bytes: 65536\n  forwarding_payload_bytes: 131072\n  disk_buffer:\n    enabled: true\n    max_mb: 0\n    dir: "+diskPath+"\n")
	t.Setenv("LIPPYCAT_HUNTER_BUFFER_SIZE", "42")
	t.Setenv("LIPPYCAT_HUNTER_CAPTURE_PAYLOAD_BYTES", "262144")
	viper.Set("unknown_runtime_object", make(chan string))
	before := viper.AllSettings()
	stdout, stderr, err := executeShowConfig(t, "--effective")
	require.NoError(t, err)
	require.Empty(t, stderr)
	report, rows := decodeShowResources(t, stdout)
	require.Equal(t, "live", report.Source)
	for _, tc := range []struct{ key, requested, effective, requestedUnit, unit, source string }{
		{"hunter.buffer_size", "42", "42", "packets", "packets", "environment"},
		{"hunter.sip_buffer_size", "0", "42", "packets", "packets", "viper"},
		{"hunter.batch_size", "64", "64", "packet_products", "packet_products", "default"},
		{"hunter.batch_timeout_ms", "250", "250", "milliseconds", "milliseconds", "viper"},
		{"hunter.batch_queue_size", "0", "1000", "batches", "batches", "viper"},
		{"pcap_buffer_size", "-1", "16777216", "bytes", "bytes", "viper"},
		{"pcap_timeout_ms", "0", "200", "milliseconds", "milliseconds", "viper"},
		{"hunter.capture_payload_bytes", "262144", "262144", "bytes", "bytes", "environment"},
		{"hunter.disk_buffer.max_mb", "0", "1073741824", "MiB", "bytes", "viper"},
	} {
		row := rows[tc.key]
		require.Equal(t, json.Number(tc.requested), row["requested"], tc.key)
		require.Equal(t, json.Number(tc.effective), row["effective"], tc.key)
		require.Equal(t, tc.requestedUnit, row["requested_unit"], tc.key)
		require.Equal(t, tc.unit, row["unit"], tc.key)
		require.Equal(t, tc.source, row["source"], tc.key)
		require.Equal(t, "active", row["status"], tc.key)
	}
	require.Equal(t, true, rows["hunter.disk_buffer.enabled"]["requested"])
	for _, key := range []string{"hunter.capture.snaplen", "pcap_buffer_size", "pcap_timeout_ms"} {
		require.Equal(t, map[string]any{"availability": "unavailable", "reason": "capture_not_started"}, rows[key]["backend"])
	}
	for _, secret := range []string{"PRIVATE_EFFECTIVE_CREDENTIAL", "PRIVATE_SELECTOR", diskPath, "api_key", "unknown_selector"} {
		require.NotContains(t, stdout+stderr, secret)
	}
	_, err = os.Stat(diskPath)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Equal(t, before, viper.AllSettings(), "effective diagnostics cannot mutate global configuration or install resource bindings")
	require.Equal(t, 0, viper.GetInt("hunter.sip_buffer_size"), "inherited effective capacity cannot overwrite the configured sentinel")
}

func TestShowConfigEffectiveEnvironmentOnlyValuesDoNotInstallGlobalBindings(t *testing.T) {
	isolatedShowConfig(t)
	viper.Set("ordinary", "visible")
	t.Setenv("LIPPYCAT_PCAP_TIMEOUT_MS", "17")
	t.Setenv("LIPPYCAT_HUNTER_CAPTURE_PAYLOAD_BYTES", "65537")
	t.Setenv("LIPPYCAT_HUNTER_FORWARDING_PAYLOAD_BYTES", "131073")
	before := viper.AllSettings()
	stdout, stderr, err := executeShowConfig(t, "--effective")
	require.NoError(t, err)
	require.Empty(t, stderr)
	_, rows := decodeShowResources(t, stdout)
	for key, value := range map[string]string{"pcap_timeout_ms": "17", "hunter.capture_payload_bytes": "65537", "hunter.forwarding_payload_bytes": "131073"} {
		require.Equal(t, json.Number(value), rows[key]["requested"], key)
		require.Equal(t, json.Number(value), rows[key]["effective"], key)
		require.Equal(t, "environment", rows[key]["source"], key)
		require.Nil(t, viper.Get(key), "diagnostic-only environment selection cannot add bindings to global Viper")
	}
	require.Equal(t, before, viper.AllSettings())
}

func TestShowConfigEffectiveOfflineApplicabilityAndFreshFlags(t *testing.T) {
	isolatedShowConfig(t)
	stdout, stderr, err := executeShowConfig(t, "--effective", "--source", "offline")
	require.NoError(t, err)
	require.Empty(t, stderr)
	report, rows := decodeShowResources(t, stdout)
	require.Equal(t, "offline", report.Source)
	for _, key := range []string{"hunter.capture.snaplen", "pcap_buffer_size", "pcap_timeout_ms"} {
		require.Equal(t, "inapplicable", rows[key]["status"])
		require.Nil(t, rows[key]["effective"])
		require.Equal(t, map[string]any{"availability": "inapplicable", "reason": "offline_source"}, rows[key]["backend"])
	}
	require.Equal(t, "inactive", rows["hunter.disk_buffer.max_mb"]["status"], "disabled disk overflow has no active byte capacity")
	require.Nil(t, rows["hunter.disk_buffer.max_mb"]["effective"])
	require.Equal(t, "active", rows["hunter.buffer_size"]["status"])
	require.Equal(t, "active", rows["hunter.capture_payload_bytes"]["status"])
	stdout, stderr, err = executeShowConfig(t, "--effective")
	require.NoError(t, err)
	require.Empty(t, stderr)
	report, _ = decodeShowResources(t, stdout)
	require.Equal(t, "live", report.Source, "fresh commands must not inherit earlier diagnostic flags")
}

func TestShowConfigEffectiveDiskOverflowMatchesPacketDelivery(t *testing.T) {
	const replayConflict = "best-effort file replay uses a memory queue and does not support disk overflow"
	const reliableConflict = "reliable raw packets cannot use legacy destructive disk overflow; preserve/migrate it explicitly"
	for _, tc := range []struct{ source, profile, conflict string }{
		{"live", "best-effort", ""},
		{"offline", "best-effort", replayConflict},
		{"live", "reliable", reliableConflict},
		{"offline", "reliable", reliableConflict},
	} {
		t.Run(tc.source+"/"+tc.profile, func(t *testing.T) {
			isolatedShowConfig(t)
			loadShowConfig(t, "hunter:\n  packets:\n    delivery_profile: "+tc.profile+"\n  disk_buffer:\n    enabled: true\n    max_mb: 7\n")
			stdout, stderr, err := executeShowConfig(t, "--effective", "--source", tc.source)
			if tc.conflict != "" {
				require.EqualError(t, err, tc.conflict)
				require.Empty(t, stdout)
			} else {
				require.NoError(t, err)
				require.Empty(t, stderr)
				_, rows := decodeShowResources(t, stdout)
				require.Equal(t, true, rows["hunter.disk_buffer.enabled"]["effective"])
				require.Equal(t, json.Number("7340032"), rows["hunter.disk_buffer.max_mb"]["effective"])
			}

			t.Setenv("LIPPYCAT_HUNTER_DISK_BUFFER_ENABLED", "false")
			stdout, stderr, err = executeShowConfig(t, "--effective", "--source", tc.source)
			require.NoError(t, err)
			require.Empty(t, stderr)
			_, rows := decodeShowResources(t, stdout)
			enabled, size := rows["hunter.disk_buffer.enabled"], rows["hunter.disk_buffer.max_mb"]
			require.Equal(t, false, enabled["requested"])
			require.Equal(t, "environment", enabled["source"])
			if tc.conflict != "" {
				require.Equal(t, "inactive", enabled["status"])
				require.Nil(t, enabled["effective"])
			} else {
				require.Equal(t, "active", enabled["status"])
				require.Equal(t, false, enabled["effective"])
			}
			require.Equal(t, json.Number("7"), size["requested"])
			require.Equal(t, "inactive", size["status"])
			require.Nil(t, size["effective"])
		})
	}
}

func TestShowConfigEffectiveDiskOverflowIsHunterScoped(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, "hunter:\n  packets:\n    delivery_profile: reliable\ntap:\n  disk_buffer:\n    enabled: true\n")
	stdout, _, err := executeShowConfig(t, "--effective")
	require.NoError(t, err)
	report, rows := decodeShowResources(t, stdout)
	require.Equal(t, "hunter", report.Role)
	require.Equal(t, "default", rows["hunter.disk_buffer.enabled"]["source"])
	require.Nil(t, rows["hunter.disk_buffer.enabled"]["effective"])
	stdout, _, err = executeShowConfig(t, "--effective", "--source", "tap")
	require.EqualError(t, err, "--source must be live or offline")
	require.Empty(t, stdout)
}

func TestShowConfigEffectiveValidationDoesNotEchoInvalidResourceOrSecrets(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, "api_key: PRIVATE_FAILURE_CREDENTIAL\nhunter:\n  batch_size: 12\n")
	t.Setenv("LIPPYCAT_HUNTER_BATCH_SIZE", "PRIVATE_INVALID_RESOURCE")
	stdout, stderr, err := executeShowConfig(t, "--effective")
	require.Error(t, err)
	require.Empty(t, stdout)
	require.Contains(t, err.Error(), "hunter.batch_size")
	require.NotContains(t, stderr+err.Error(), "PRIVATE_")
}

func TestShowConfigEffectiveMarksProgrammaticViperProvenanceAsUncertain(t *testing.T) {
	isolatedShowConfig(t)
	viper.SetDefault("hunter.batch_size", 73)
	viper.Set("hunter.batch_queue_size", 7)
	before := viper.AllSettings()
	stdout, stderr, err := executeShowConfig(t, "--effective")
	require.NoError(t, err)
	require.Empty(t, stderr)
	_, rows := decodeShowResources(t, stdout)
	for key, value := range map[string]string{"hunter.batch_size": "73", "hunter.batch_queue_size": "7"} {
		require.Equal(t, json.Number(value), rows[key]["requested"])
		require.Equal(t, "viper", rows[key]["source"], "Viper cannot distinguish a programmatic default from override")
	}
	require.Equal(t, before, viper.AllSettings())
}

func TestShowConfigEffectiveFileAndProgrammaticOverrideCannotClaimFileProvenance(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, "hunter:\n  batch_size: 7\n  capture_payload_bytes: 65536\n")
	viper.Set("hunter.batch_size", 99)
	viper.Set("hunter.capture_payload_bytes", uint64(131072))
	before := viper.AllSettings()
	stdout, stderr, err := executeShowConfig(t, "--effective")
	require.NoError(t, err)
	require.Empty(t, stderr)
	_, rows := decodeShowResources(t, stdout)
	for key, value := range map[string]string{"hunter.batch_size": "99", "hunter.capture_payload_bytes": "131072"} {
		require.Equal(t, json.Number(value), rows[key]["requested"], key)
		require.Equal(t, json.Number(value), rows[key]["effective"], key)
		require.Equal(t, "viper", rows[key]["source"], "file presence cannot prove that its value won over Viper.Set")
	}
	require.Equal(t, before, viper.AllSettings())
}

func TestShowConfigEffectivePreservesExactUint64ByteValues(t *testing.T) {
	isolatedShowConfig(t)
	const payload uint64 = 9007199254740993 // First integer above float64's exact range.
	viper.Set("hunter.capture_payload_bytes", payload)
	stdout, stderr, err := executeShowConfig(t, "--effective")
	require.NoError(t, err)
	require.Empty(t, stderr)
	_, rows := decodeShowResources(t, stdout)
	require.Equal(t, json.Number("9007199254740993"), rows["hunter.capture_payload_bytes"]["requested"])
	require.Equal(t, json.Number("9007199254740993"), rows["hunter.capture_payload_bytes"]["effective"])
	require.Equal(t, payload, viper.Get("hunter.capture_payload_bytes"))
}

func TestShowConfigRegularInputPayloadLimitBeforeCapture(t *testing.T) {
	for _, tc := range []struct{ total, regular string }{
		{"1", "0"}, {"7", "5"}, {"18446744073709551615", "13835058055282163711"},
	} {
		t.Run(tc.total, func(t *testing.T) {
			loadShowConfig(t, "")
			t.Setenv("LIPPYCAT_HUNTER_CAPTURE_PAYLOAD_BYTES", tc.total)
			for _, source := range []string{"live", "offline"} {
				out, _, err := executeShowConfig(t, "--effective", "--source", source)
				require.NoError(t, err)
				_, rows := decodeShowResources(t, out)
				require.Equal(t, json.Number(tc.regular), rows["hunter.capture_payload_bytes"]["regular_input_payload_limit_bytes"])
				require.NotContains(t, rows["hunter.forwarding_payload_bytes"], "regular_input_payload_limit_bytes")
			}
		})
	}
}

func effectiveResourceRow(t *testing.T, key, source string) map[string]any {
	t.Helper()
	out, _, err := executeShowConfig(t, "--effective", "--source", source)
	require.NoError(t, err)
	_, rows := decodeShowResources(t, out)
	return rows[key]
}

func TestShowConfigEffectiveEventSpoolBytes(t *testing.T) {
	isolatedShowConfig(t)
	const key = "hunter.events.spool.max_bytes"
	const env = "LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_BYTES"
	row := effectiveResourceRow(t, key, "live")
	require.Equal(t, map[string]any{
		"key": key, "requested": json.Number("1073741824"), "effective": nil,
		"requested_unit": "bytes", "unit": "bytes", "scope": "hunter_event_spool",
		"status": "inactive", "source": "default",
	}, row)

	loadShowConfig(t, "hunter:\n  forward_mode: EVENTS\nevents:\n  spool:\n    max_bytes: 18446744073709551615\n")
	for _, source := range []string{"live", "offline"} {
		row = effectiveResourceRow(t, key, source)
		require.Equal(t, "active", row["status"])
		require.Equal(t, "viper", row["source"])
		require.Equal(t, json.Number("18446744073709551615"), row["requested"])
		require.Equal(t, row["requested"], row["effective"])
	}
	t.Setenv(env, "0")
	row = effectiveResourceRow(t, key, "offline")
	require.Equal(t, "environment", row["source"])
	require.Equal(t, json.Number("0"), row["requested"])
	require.Equal(t, row["requested"], row["effective"], "zero is an active unlimited byte limit")

	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "packets")
	row = effectiveResourceRow(t, key, "live")
	require.Equal(t, "inactive", row["status"])
	require.Equal(t, json.Number("0"), row["requested"])
	require.Nil(t, row["effective"])
	for _, invalid := range []string{"18446744073709551616", "PRIVATE_INVALID_COUNT"} {
		t.Setenv(env, invalid)
		out, stderr, err := executeShowConfig(t, "--effective")
		require.ErrorContains(t, err, key)
		require.Empty(t, out)
		require.NotContains(t, stderr+err.Error(), invalid, "startup also validates unused event capacity")
	}
}

func TestShowConfigEffectiveEventSpoolAge(t *testing.T) {
	isolatedShowConfig(t)
	const key = "hunter.events.spool.max_age"
	const env = "LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_AGE"
	row := effectiveResourceRow(t, key, "live")
	require.Equal(t, map[string]any{
		"key": key, "requested": "24h0m0s", "effective": nil,
		"requested_unit": "Go_duration", "unit": "nanoseconds", "scope": "hunter_event_spool",
		"status": "inactive", "source": "default",
	}, row)
	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "events")
	row = effectiveResourceRow(t, key, "live")
	require.Equal(t, json.Number("86400000000000"), row["effective"])
	require.Equal(t, "active", row["status"])

	loadShowConfig(t, "events:\n  spool:\n    max_age: 9223372036854775807ns\n")
	t.Setenv("LIPPYCAT_EVENTS_SPOOL_MAX_AGE", "3m")
	for _, source := range []string{"live", "offline"} {
		row = effectiveResourceRow(t, key, source)
		require.Equal(t, "viper", row["source"])
		require.Equal(t, "2562047h47m16.854775807s", row["requested"])
		require.Equal(t, json.Number("9223372036854775807"), row["effective"])
	}
	t.Setenv(env, "0.0s")
	row = effectiveResourceRow(t, key, "offline")
	require.Equal(t, "environment", row["source"])
	require.Equal(t, "0s", row["requested"])
	require.Equal(t, json.Number("0"), row["effective"], "zero keeps the age limit unlimited")
	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "packets")
	for _, invalid := range []string{"0.5ns", "-0s", durationfixture.Overflow(), "PRIVATE_INVALID_DURATION"} {
		t.Setenv(env, invalid)
		out, stderr, err := executeShowConfig(t, "--effective")
		require.ErrorContains(t, err, key)
		require.Empty(t, out)
		require.NotContains(t, stderr+err.Error(), invalid)
	}
}

func TestShowConfigEffectiveEventSpoolExhaustionPolicy(t *testing.T) {
	isolatedShowConfig(t)
	viper.AutomaticEnv()
	t.Setenv("HUNTER.EVENTS.SPOOL.EXHAUSTION_POLICY", "PRIVATE-invalid")
	t.Setenv("LIPPYCAT_HUNTER.EVENTS.SPOOL.EXHAUSTION_POLICY", "PRIVATE-invalid")
	const key = "hunter.events.spool.exhaustion_policy"
	const env = "LIPPYCAT_HUNTER_EVENTS_SPOOL_EXHAUSTION_POLICY"
	require.Equal(t, map[string]any{
		"key": key, "requested": "drop_oldest", "effective": nil,
		"requested_unit": "policy", "unit": "policy", "scope": "hunter_event_spool",
		"status": "inactive", "source": "default",
	}, effectiveResourceRow(t, key, "live"))

	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "events")
	loadShowConfig(t, "events:\n  delivery_profile: memory_only\n  spool:\n    exhaustion_policy: DrOp_NeW\n")
	t.Setenv("LIPPYCAT_EVENTS_SPOOL_EXHAUSTION_POLICY", "invalid-alias-environment")
	for _, source := range []string{"live", "offline"} {
		row := effectiveResourceRow(t, key, source)
		require.Equal(t, "viper", row["source"])
		require.Equal(t, "active", row["status"])
		require.Equal(t, "DrOp_NeW", row["requested"])
		require.Equal(t, "drop_new", row["effective"])
	}
	t.Setenv(env, "")
	row := effectiveResourceRow(t, key, "live")
	require.Equal(t, "environment", row["source"])
	require.Equal(t, "", row["requested"])
	require.Equal(t, "drop_oldest", row["effective"])
	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "packets")
	t.Setenv(env, "DROP_NEW")
	row = effectiveResourceRow(t, key, "offline")
	require.Equal(t, "inactive", row["status"])
	require.Equal(t, "DROP_NEW", row["requested"])
	require.Nil(t, row["effective"])
}

func TestShowConfigEffectiveRejectsInvalidEventSpoolExhaustionPolicy(t *testing.T) {
	for _, yaml := range []string{"null", "true", "[drop_new]", "'drop-new'", "' DROP_NEW'", "'PRIVATE_INVALID_POLICY'"} {
		t.Run(yaml, func(t *testing.T) {
			isolatedShowConfig(t)
			loadShowConfig(t, "hunter:\n  events:\n    spool:\n      exhaustion_policy: "+yaml+"\n")
			out, stderr, err := executeShowConfig(t, "--effective")
			require.ErrorContains(t, err, "hunter.events.spool.exhaustion_policy")
			require.Empty(t, out)
			require.NotContains(t, stderr+err.Error(), "PRIVATE_")
		})
	}
}

func TestShowConfigEffectiveRejectsExplicitZeroAndNullPositiveResources(t *testing.T) {
	for _, value := range []string{"0", "null"} {
		t.Run(value, func(t *testing.T) {
			isolatedShowConfig(t)
			loadShowConfig(t, "api_key: PRIVATE_INVALID_FILE_CREDENTIAL\nhunter:\n  buffer_size: "+value+"\n")
			stdout, stderr, err := executeShowConfig(t, "--effective")
			require.ErrorContains(t, err, "hunter.buffer_size")
			require.Empty(t, stdout)
			require.NotContains(t, stderr+err.Error(), "PRIVATE_")
		})
	}
}

func executeShowConfig(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	command := newConfigCommand()
	var stdout, stderr bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&stderr)
	command.SilenceUsage = true
	command.SetArgs(args)
	err := command.Execute()
	return stdout.String(), stderr.String(), err
}

func loadShowConfig(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(text), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
	return path
}

func TestShowConfigDefaultRedactsSelectedFileAndEnvironmentWithoutMutation(t *testing.T) {
	isolatedShowConfig(t)
	const fileSecret = "PRIVATE_FILE_API_CREDENTIAL"
	const envSecret = "PRIVATE_ENV_API_CREDENTIAL"
	const keyPath = "keys/client.key"
	loadShowConfig(t, "api_key: "+fileSecret+"\npassword: "+fileSecret+"\ntls_key: "+keyPath+"\nordinary:\n  name: visible\n  count: 7\n")
	t.Setenv("LIPPYCAT_TEST_SHOW_API_KEY", envSecret)
	require.NoError(t, viper.BindEnv("api_key", "LIPPYCAT_TEST_SHOW_API_KEY"))
	require.Equal(t, envSecret, viper.GetString("api_key"))
	before := viper.AllSettings()
	stdout, stderr, err := executeShowConfig(t)
	require.NoError(t, err)
	require.Empty(t, stderr)
	var settings map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &settings), "JSON must use Cobra's output writer")
	require.Equal(t, map[string]any{"name": "visible", "count": float64(7)}, settings["ordinary"])
	for _, secret := range []string{fileSecret, envSecret} {
		require.NotContains(t, stdout+stderr, secret)
	}
	require.Equal(t, before, viper.AllSettings())
	require.Equal(t, envSecret, viper.GetString("api_key"))
	require.Equal(t, keyPath, viper.GetString("tls_key"))
	require.Equal(t, keyPath, settings["tls_key"], "a configured key-file path is configuration, not inline key material")
}

func TestShowConfigDefaultRedactsMalformedCredentialBeforeJSONEncoding(t *testing.T) {
	isolatedShowConfig(t)
	malformed := make(chan string)
	viper.Set("api_key", malformed)
	viper.Set("ordinary", "visible")
	stdout, stderr, err := executeShowConfig(t)
	require.NoError(t, err, "secret values must be redacted before the JSON encoder sees them")
	require.Empty(t, stderr)
	var settings map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &settings))
	require.Equal(t, "visible", settings["ordinary"])
	require.Equal(t, malformed, viper.Get("api_key"), "redaction cannot replace the application's configured credential")
}

func TestShowConfigDefaultEncodingFailureUsesCobraErrorPath(t *testing.T) {
	isolatedShowConfig(t)
	viper.Set("ordinary", make(chan string))
	stdout, _, err := executeShowConfig(t)
	require.Error(t, err)
	require.Empty(t, stdout, "JSON encoding failure must not emit a successful-looking result or fmt stdout error")
}

func TestShowConfigRejectsDiagnosticArgumentsWithoutEcho(t *testing.T) {
	for _, args := range [][]string{
		{"--effective", "--source", "PRIVATE_INVALID_SOURCE"},
		{"--source", "PRIVATE_SOURCE_WITHOUT_EFFECTIVE"},
		{"--source", "live"},
		{"--effective", "--PRIVATE_UNKNOWN_FLAG=PRIVATE_FLAG_VALUE"},
		{"--effective=PRIVATE_INVALID_BOOLEAN"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			isolatedShowConfig(t)
			stdout, stderr, err := executeShowConfig(t, args...)
			require.Error(t, err)
			require.Empty(t, stdout)
			require.NotContains(t, stderr+err.Error(), "PRIVATE_")
		})
	}
}

type showConfigFailedWriter struct{ err error }

func (w showConfigFailedWriter) Write([]byte) (int, error) { return 0, w.err }

func TestShowConfigOutputFailureUsesRedactedCobraErrorPath(t *testing.T) {
	isolatedShowConfig(t)
	viper.Set("ordinary", "visible")
	command := newConfigCommand()
	var stderr bytes.Buffer
	command.SetOut(showConfigFailedWriter{err: errors.New("PRIVATE_OUTPUT_WRITER_CAUSE")})
	command.SetErr(&stderr)
	command.SilenceUsage = true
	command.SetArgs(nil)
	err := command.Execute()
	require.ErrorContains(t, err, "cannot write configuration diagnostics")
	require.NotContains(t, stderr.String()+err.Error(), "PRIVATE_")
}

func TestShowConfigEffectivePromiscuousAndEmptySelection(t *testing.T) {
	isolatedShowConfig(t)
	viper.AutomaticEnv()
	t.Setenv("HUNTER.NO_FILTER_POLICY", "allow")
	t.Setenv("LIPPYCAT_HUNTER.NO_FILTER_POLICY", "allow")
	check := func(mode string, policy string, policySource string, promisc bool, promiscSource string) {
		t.Helper()
		stdout, stderr, err := executeShowConfig(t, "--effective", "--source", mode)
		require.NoError(t, err)
		require.Empty(t, stderr)
		_, rows := decodeShowResources(t, stdout)
		require.Equal(t, map[string]any{
			"key": "hunter.no_filter_policy", "requested": policy, "effective": policy,
			"requested_unit": "policy", "unit": "policy", "scope": "empty_application_selection",
			"status": "active", "source": policySource,
		}, rows["hunter.no_filter_policy"])
		row := rows["promiscuous"]
		require.Equal(t, promisc, row["requested"])
		require.Equal(t, promiscSource, row["source"])
		require.Equal(t, "boolean", row["requested_unit"])
		require.Equal(t, "boolean", row["unit"])
		require.Equal(t, "per_live_capture_handle", row["scope"])
		if mode == "live" {
			require.Equal(t, promisc, row["effective"])
			require.Equal(t, "active", row["status"])
			require.Equal(t, map[string]any{"availability": "unavailable", "reason": "capture_not_started"}, row["backend"])
		} else {
			require.Nil(t, row["effective"])
			require.Equal(t, "inapplicable", row["status"])
			require.Equal(t, map[string]any{"availability": "inapplicable", "reason": "offline_source"}, row["backend"])
		}
	}
	check("live", "deny", "default", false, "default")
	loadShowConfig(t, "promiscuous: true\nhunter:\n  no_filter_policy: allow\n")
	check("live", "allow", "viper", true, "configuration")
	check("offline", "allow", "viper", true, "configuration")
	t.Setenv("LIPPYCAT_PROMISCUOUS", "false")
	t.Setenv("LIPPYCAT_HUNTER_NO_FILTER_POLICY", "deny")
	check("live", "deny", "environment", false, "environment")
}

func TestShowConfigEffectiveBatchSizeUsesOnlyCanonicalEnvironment(t *testing.T) {
	isolatedShowConfig(t)
	viper.AutomaticEnv()
	t.Setenv("HUNTER.BATCH_SIZE", "79")
	t.Setenv("LIPPYCAT_HUNTER.BATCH_SIZE", "80")
	t.Setenv("HUNTER_BATCH_SIZE", "81")
	check := func(value, source string) {
		t.Helper()
		out, stderr, err := executeShowConfig(t, "--effective", "--source", "live")
		require.NoError(t, err)
		require.Empty(t, stderr)
		_, rows := decodeShowResources(t, out)
		row := rows["hunter.batch_size"]
		require.Equal(t, json.Number(value), row["requested"])
		require.Equal(t, json.Number(value), row["effective"])
		require.Equal(t, source, row["source"])
	}
	check("64", "default")
	loadShowConfig(t, "hunter:\n  batch_size: 32\n")
	check("32", "viper")
	t.Setenv("LIPPYCAT_HUNTER_BATCH_SIZE", "40")
	check("40", "environment")
}

func TestShowConfigEffectiveLiveCaptureSettingsIgnoreBareEnvironment(t *testing.T) {
	isolatedShowConfig(t)
	viper.AutomaticEnv()
	t.Setenv("PROMISCUOUS", "PRIVATE-invalid")
	t.Setenv("PCAP_BUFFER_SIZE", "PRIVATE-invalid")
	check := func(promisc bool, size json.Number, boolSource, sizeSource string) {
		t.Helper()
		before := viper.AllSettings()
		for _, mode := range []string{"live", "offline"} {
			out, stderr, err := executeShowConfig(t, "--effective", "--source", mode)
			require.NoError(t, err)
			require.Empty(t, stderr)
			_, rows := decodeShowResources(t, out)
			for _, want := range []struct {
				key, source string
				value       any
			}{
				{"promiscuous", boolSource, promisc}, {"pcap_buffer_size", sizeSource, size},
			} {
				row := rows[want.key]
				require.Equal(t, want.value, row["requested"])
				require.Equal(t, want.source, row["source"])
				if mode == "live" {
					require.Equal(t, want.value, row["effective"])
					require.Equal(t, "active", row["status"])
				} else {
					require.Nil(t, row["effective"])
					require.Equal(t, "inapplicable", row["status"])
				}
			}
			require.NotContains(t, out, "PRIVATE")
		}
		require.Equal(t, before, viper.AllSettings())
		require.Equal(t, "", viper.GetEnvPrefix())
	}
	check(false, json.Number("16777216"), "default", "default")
	loadShowConfig(t, "promiscuous: true\npcap_buffer_size: 32768\n")
	check(true, json.Number("32768"), "configuration", "viper")
	t.Setenv("LIPPYCAT_PROMISCUOUS", "false")
	t.Setenv("LIPPYCAT_PCAP_BUFFER_SIZE", "65536")
	check(false, json.Number("65536"), "environment", "environment")
}

func TestShowConfigEffectiveInvalidEmptySelectionAndPromiscuousAreRedacted(t *testing.T) {
	for _, key := range []string{"hunter.no_filter_policy", "promiscuous"} {
		t.Run(key, func(t *testing.T) {
			isolatedShowConfig(t)
			viper.Set(key, "PRIVATE_INVALID_VALUE")
			stdout, stderr, err := executeShowConfig(t, "--effective")
			require.ErrorContains(t, err, key)
			require.Empty(t, stdout)
			require.NotContains(t, stderr+err.Error(), "PRIVATE_INVALID_VALUE")
		})
	}
}

func TestShowConfigEffectivePacketSpool(t *testing.T) {
	isolatedShowConfig(t)
	const prefix = "hunter.packets.spool."
	for _, mode := range []string{"packets", "events"} {
		t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", mode)
		for _, source := range []string{"live", "offline"} {
			out, _, err := executeShowConfig(t, "--effective", "--source", source)
			require.NoError(t, err)
			_, rows := decodeShowResources(t, out)
			for name, row := range rows {
				if strings.HasPrefix(name, prefix) {
					require.Equal(t, "inactive", row["status"])
					require.Equal(t, "default", row["source"])
					require.Nil(t, row["effective"])
				}
			}
		}
	}
	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "packets")
	loadShowConfig(t, "packets:\n  delivery_profile: RELIABLE\n  trusted_cert: PRIVATE_CERT\n  spool:\n    dir: PRIVATE_DIR\n    max_record_bytes: 20971520\n    max_records: 0\n    max_age: 2m\n    max_bytes: null\n    keys: PRIVATE_KEY\n")
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_BYTES", "18446744073709551615")
	for _, source := range []string{"live", "offline"} {
		out, stderr, err := executeShowConfig(t, "--effective", "--source", source)
		require.NoError(t, err)
		require.NotContains(t, out+stderr, "PRIVATE")
		_, rows := decodeShowResources(t, out)
		for _, tt := range []struct {
			name                        string
			requested                   any
			effective                   json.Number
			requestedUnit, unit, origin string
		}{
			{"max_bytes", json.Number("18446744073709551615"), "18446744073709551615", "bytes", "bytes", "environment"},
			{"max_record_bytes", json.Number("20971520"), "20971520", "bytes", "bytes", "viper"},
			{"max_read_bytes", json.Number("0"), "20971520", "bytes", "bytes", "default"},
			{"max_age", "2m0s", "120000000000", "Go_duration", "nanoseconds", "viper"},
			{"max_records", json.Number("0"), "4096", "records", "records", "viper"},
			{"max_loss_ranges", json.Number("0"), "4096", "ranges", "ranges", "default"},
		} {
			require.Equal(t, map[string]any{"key": prefix + tt.name, "requested": tt.requested, "effective": tt.effective, "requested_unit": tt.requestedUnit, "unit": tt.unit, "scope": "hunter_packet_spool", "status": "active", "source": tt.origin}, rows[prefix+tt.name])
		}
	}
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_BYTES", "0")
	require.Equal(t, json.Number("0"), effectiveResourceRow(t, prefix+"max_bytes", "live")["effective"])
	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "events")
	out, _, err := executeShowConfig(t, "--effective")
	require.ErrorContains(t, err, "require packet mode")
	require.Empty(t, out)
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE", "best-effort")
	out, _, err = executeShowConfig(t, "--effective")
	require.ErrorContains(t, err, "require reliable")
	require.Empty(t, out)
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_BYTES", "PRIVATE_BAD")
	out, stderr, err := executeShowConfig(t, "--effective")
	require.ErrorContains(t, err, prefix+"max_bytes")
	require.Empty(t, out)
	require.NotContains(t, stderr+err.Error(), "PRIVATE")
}

func TestShowConfigEffectiveForwardModeAndDeliveryProfiles(t *testing.T) {
	isolatedShowConfig(t)
	viper.AutomaticEnv()
	const mode, packet, event = "hunter.forward_mode", "hunter.packets.delivery_profile", "hunter.events.delivery_profile"
	for _, key := range []string{mode, packet, event} {
		t.Setenv(strings.ToUpper(key), "PRIVATE-invalid")
		t.Setenv("LIPPYCAT_"+strings.ToUpper(key), "PRIVATE-invalid")
	}
	row := func(key string, requested string, effective any, unit, scope, status, origin string) map[string]any {
		return map[string]any{"key": key, "requested": requested, "effective": effective, "requested_unit": unit, "unit": unit, "scope": scope, "status": status, "source": origin}
	}
	check := func(expected ...map[string]any) {
		t.Helper()
		for _, source := range []string{"live", "offline"} {
			out, stderr, err := executeShowConfig(t, "--effective", "--source", source)
			require.NoError(t, err)
			require.Empty(t, stderr)
			require.NotContains(t, out, "PRIVATE")
			_, rows := decodeShowResources(t, out)
			for _, want := range expected {
				require.Equal(t, want, rows[want["key"].(string)])
			}
		}
	}
	check(
		row(mode, "packets", "packets", "mode", "hunter_forwarding", "active", "default"),
		row(packet, "best-effort", "best_effort", "profile", "hunter_packet_forwarding", "active", "default"),
		row(event, "reliable", nil, "profile", "hunter_event_forwarding", "inactive", "default"),
	)
	loadShowConfig(t, "hunter:\n  forward_mode: EVENTS\nevents:\n  delivery_profile: MEMORY-ONLY\n  spool:\n    dir: PRIVATE_DIRECTORY\npackets:\n  delivery_profile: BEST-EFFORT\n  trusted_cert: PRIVATE_CERT\n")
	check(
		row(mode, "EVENTS", "events", "mode", "hunter_forwarding", "active", "viper"),
		row(packet, "BEST-EFFORT", nil, "profile", "hunter_packet_forwarding", "inactive", "viper"),
		row(event, "MEMORY-ONLY", "memory_only", "profile", "hunter_event_forwarding", "active", "viper"),
	)
	t.Setenv("LIPPYCAT_HUNTER_EVENTS_DELIVERY_PROFILE", "")
	check(row(event, "", "reliable", "profile", "hunter_event_forwarding", "active", "environment"))
	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "")
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE", "RELIABLE")
	check(
		row(mode, "", "packets", "mode", "hunter_forwarding", "active", "environment"),
		row(packet, "RELIABLE", "reliable", "profile", "hunter_packet_forwarding", "active", "environment"),
		row(event, "", nil, "profile", "hunter_event_forwarding", "inactive", "environment"),
	)
	// An invalid dormant profile is rejected by the same enum validator as startup.
	t.Setenv("LIPPYCAT_HUNTER_EVENTS_DELIVERY_PROFILE", "PRIVATE_INVALID_PROFILE")
	out, stderr, err := executeShowConfig(t, "--effective")
	require.ErrorContains(t, err, event)
	require.Empty(t, out)
	require.NotContains(t, stderr+err.Error(), "PRIVATE")
}

func TestShowConfigEffectivePacketAckScope(t *testing.T) {
	isolatedShowConfig(t)
	viper.AutomaticEnv()
	const key, environment = "hunter.packets.ack_scope", "LIPPYCAT_HUNTER_PACKETS_ACK_SCOPE"
	t.Setenv("HUNTER.PACKETS.ACK_SCOPE", "PRIVATE-invalid")
	check := func(requested string, effective any, status, provenance string) {
		t.Helper()
		for _, source := range []string{"live", "offline"} {
			row := effectiveResourceRow(t, key, source)
			require.Equal(t, map[string]any{
				"key": key, "requested": requested, "effective": effective,
				"requested_unit": "receipt_scope", "unit": "receipt_scope", "scope": "hunter_reliable_packet_custody",
				"status": status, "source": provenance,
			}, row)
		}
	}
	check("", nil, "inactive", "default")
	loadShowConfig(t, "hunter:\n  packets:\n    delivery_profile: reliable\n")
	check("", "receiver", "active", "default")
	loadShowConfig(t, "hunter:\n  packets:\n    delivery_profile: reliable\n    ack_scope: central\n")
	check("central", "central", "active", "viper")
	t.Setenv(environment, "")
	check("", "receiver", "active", "environment")
	t.Setenv(environment, "PRIVATE-invalid")
	out, stderr, err := executeShowConfig(t, "--effective")
	require.ErrorContains(t, err, key)
	require.Empty(t, out)
	require.NotContains(t, stderr+err.Error(), "PRIVATE-invalid")
	loadShowConfig(t, "hunter:\n  forward_mode: events\n  events:\n    delivery_profile: memory-only\n")
	t.Setenv(environment, "")
	check("", nil, "inactive", "environment")
	t.Setenv(environment, "receiver")
	out, _, err = executeShowConfig(t, "--effective")
	require.ErrorContains(t, err, "require reliable packet delivery")
	require.Empty(t, out)
}

func TestShowConfigEffectiveProcessorConnectionLimits(t *testing.T) {
	isolatedShowConfig(t)
	const timeout = "hunter.failover.attempt_timeout"
	const reconnect = "hunter.failover.reconnect_attempts"
	check := func(duration, nanos, count, timeoutSource, countSource string) {
		t.Helper()
		for _, source := range []string{"live", "offline"} {
			out, stderr, err := executeShowConfig(t, "--effective", "--source", source)
			require.NoError(t, err)
			require.Empty(t, stderr)
			require.NotContains(t, out, "PRIVATE")
			_, rows := decodeShowResources(t, out)
			require.Equal(t, map[string]any{
				"key": timeout, "requested": duration, "effective": json.Number(nanos),
				"requested_unit": "Go_duration", "unit": "nanoseconds", "scope": "processor_connection_attempt",
				"status": "active", "source": timeoutSource,
			}, rows[timeout])
			require.Equal(t, map[string]any{
				"key": reconnect, "requested": json.Number(count), "effective": json.Number(count),
				"requested_unit": "attempts", "unit": "attempts", "scope": "active_processor_reconnect",
				"status": "active", "source": countSource,
			}, rows[reconnect])
		}
	}
	check("10s", "10000000000", "1", "default", "default")
	loadShowConfig(t, "hunter:\n  processors:\n    - address: PRIVATE_ENDPOINT\n      tls_server_name: PRIVATE_IDENTITY\n  failover:\n    attempt_timeout: 1000001ns\n    reconnect_attempts: 3\n")
	check("1.000001ms", "1000001", "3", "viper", "viper")
	t.Setenv("LIPPYCAT_HUNTER_FAILOVER_RECONNECT_ATTEMPTS", "0")
	check("1.000001ms", "1000001", "0", "viper", "environment")
	t.Setenv("LIPPYCAT_HUNTER_FAILOVER_ATTEMPT_TIMEOUT", "9223372036854775807ns")
	check("2562047h47m16.854775807s", "9223372036854775807", "0", "environment", "environment")
	t.Setenv("LIPPYCAT_HUNTER_FAILOVER_ATTEMPT_TIMEOUT", "PRIVATE_INVALID")
	out, stderr, err := executeShowConfig(t, "--effective")
	require.ErrorContains(t, err, timeout)
	require.Empty(t, out)
	require.NotContains(t, stderr+err.Error(), "PRIVATE")
}

func TestShowConfigEffectiveProcessorCooldown(t *testing.T) {
	isolatedShowConfig(t)
	check := func(source, initial, initialNS, initialSource, maximum, maxNS, maxSource string) {
		t.Helper()
		out, stderr, err := executeShowConfig(t, "--effective", "--source", source)
		require.NoError(t, err)
		require.Empty(t, stderr)
		_, rows := decodeShowResources(t, out)
		for _, want := range []struct{ key, duration, nanos, source string }{
			{"hunter.failover.retry_initial", initial, initialNS, initialSource},
			{"hunter.failover.retry_max", maximum, maxNS, maxSource},
		} {
			require.Equal(t, map[string]any{
				"key": want.key, "requested": want.duration, "effective": json.Number(want.nanos),
				"requested_unit": "Go_duration", "unit": "nanoseconds", "scope": "per_processor_cooldown",
				"status": "active", "source": want.source,
			}, rows[want.key])
		}
	}
	check("live", "1s", "1000000000", "default", "1m0s", "60000000000", "default")
	loadShowConfig(t, "hunter:\n  failover:\n    retry_initial: 2ms\n    retry_max: 3ms\n")
	check("offline", "2ms", "2000000", "viper", "3ms", "3000000", "viper")
	t.Setenv("LIPPYCAT_HUNTER_FAILOVER_RETRY_MAX", "2000001ns")
	check("live", "2ms", "2000000", "viper", "2.000001ms", "2000001", "environment")
	t.Setenv("LIPPYCAT_HUNTER_FAILOVER_RETRY_INITIAL", "2.1ms")
	out, _, err := executeShowConfig(t, "--effective")
	require.ErrorContains(t, err, "retry")
	require.Empty(t, out)
}

func TestShowConfigEffectiveDetectorLimits(t *testing.T) {
	isolatedShowConfig(t)
	type count struct {
		value  string
		unit   string
		source string
	}
	check := func(flows, entries, pairs count) {
		t.Helper()
		for _, mode := range []string{"live", "offline"} {
			out, stderr, err := executeShowConfig(t, "--effective", "--source", mode)
			require.NoError(t, err)
			require.Empty(t, stderr)
			require.NotContains(t, out, "PRIVATE_")
			_, rows := decodeShowResources(t, out)
			for field, want := range map[string]count{"max_flows": flows, "max_cache_entries": entries, "max_sip_ip_pairs": pairs} {
				key := "detector." + field
				require.Equal(t, map[string]any{
					"key": key, "requested": json.Number(want.value), "effective": json.Number(want.value),
					"requested_unit": want.unit, "unit": want.unit, "status": "active",
					"scope": "protocol_detector", "source": want.source,
				}, rows[key], "%s in %s", key, mode)
			}
		}
	}
	check(count{"100000", "flows", "default"}, count{"100000", "entries", "default"}, count{"100000", "ip_pairs", "default"})
	loadShowConfig(t, "detector:\n  max_flows: 13\n  max_cache_entries: '17'\n  max_sip_ip_pairs: [PRIVATE_invalid]\n")
	for _, mode := range []string{"live", "offline"} {
		out, stderr, err := executeShowConfig(t, "--effective", "--source", mode)
		require.ErrorContains(t, err, "detector.max_sip_ip_pairs")
		require.Empty(t, out)
		require.NotContains(t, err.Error()+stderr, "PRIVATE_invalid")
	}
	t.Setenv("LIPPYCAT_DETECTOR_MAX_SIP_IP_PAIRS", "19")
	check(count{"13", "flows", "viper"}, count{"17", "entries", "viper"}, count{"19", "ip_pairs", "environment"})
	t.Setenv("LIPPYCAT_DETECTOR_MAX_FLOWS", "0")
	out, _, err := executeShowConfig(t, "--effective")
	require.ErrorContains(t, err, "detector.max_flows")
	require.Empty(t, out)
}

func TestShowConfigEffectiveSIPRetention(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, "voip:\n  sip_retained_payload_bytes: '13'\n  sip_retained_metadata_bytes: [PRIVATE_invalid]\n")
	stdout, stderr, err := executeShowConfig(t, "--effective")
	require.ErrorContains(t, err, "voip.sip_retained_metadata_bytes")
	require.Empty(t, stdout)
	require.NotContains(t, err.Error()+stderr, "PRIVATE_invalid")
	t.Setenv("LIPPYCAT_VOIP_SIP_RETAINED_METADATA_BYTES", "18446744073709551615")
	for _, source := range []string{"live", "offline"} {
		stdout, stderr, err := executeShowConfig(t, "--effective", "--source", source)
		require.NoError(t, err)
		require.Empty(t, stderr)
		require.NotContains(t, stdout, "PRIVATE_invalid")
		_, rows := decodeShowResources(t, stdout)
		for _, want := range []struct{ key, bytes, source string }{
			{"voip.sip_retained_payload_bytes", "13", "viper"},
			{"voip.sip_retained_metadata_bytes", "18446744073709551615", "environment"},
		} {
			require.Equal(t, map[string]any{
				"key": want.key, "requested": json.Number(want.bytes), "effective": json.Number(want.bytes),
				"requested_unit": "bytes", "unit": "bytes", "status": "active",
				"scope": "producer_sip_retention", "source": want.source,
			}, rows[want.key])
		}
	}
}

func TestShowConfigEffectiveFragmentOriginals(t *testing.T) {
	isolatedShowConfig(t)
	const key = "hunter.voip.preserve_fragment_originals"
	loadShowConfig(t, "hunter:\n  voip:\n    preserve_fragment_originals: true\n")
	check := func(mode, status, source string, requested, effective any) {
		t.Helper()
		stdout, _, err := executeShowConfig(t, "--effective", "--protocol", "voip", "--source", mode)
		require.NoError(t, err)
		_, rows := decodeShowResources(t, stdout)
		require.Equal(t, requested, rows[key]["requested"])
		require.Equal(t, effective, rows[key]["effective"])
		require.Equal(t, status, rows[key]["status"])
		require.Equal(t, source, rows[key]["source"])
	}
	check("live", "active", "viper", true, true)
	check("offline", "active", "viper", true, true)
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE", "reliable")
	check("live", "active", "viper", true, true)
	check("offline", "active", "viper", true, true)
	t.Setenv("LIPPYCAT_HUNTER_VOIP_PRESERVE_FRAGMENT_ORIGINALS", "false")
	check("offline", "active", "environment", false, false)
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE", "best_effort")
	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "events")
	check("offline", "inactive", "environment", false, nil)
}

func TestShowConfigEffectiveLiveFragmentDiskOverflow(t *testing.T) {
	const fragments = "hunter.voip.preserve_fragment_originals"
	const disk = "hunter.disk_buffer.enabled"
	for _, tc := range []struct {
		name      string
		fragments bool
		disk      bool
	}{
		{name: "defaults"},
		{name: "fragment originals", fragments: true},
		{name: "disk overflow", disk: true},
		{name: "incompatible", fragments: true, disk: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolatedShowConfig(t)
			if tc.fragments {
				t.Setenv("LIPPYCAT_HUNTER_VOIP_PRESERVE_FRAGMENT_ORIGINALS", "true")
			}
			if tc.disk {
				t.Setenv("LIPPYCAT_HUNTER_DISK_BUFFER_ENABLED", "true")
			}
			stdout, _, err := executeShowConfig(t, "--effective", "--protocol", "voip", "--source", "live")
			if tc.fragments && tc.disk {
				require.EqualError(t, err, "live best-effort fragment originals require memory-only forwarding")
				require.Empty(t, stdout)
				return
			}
			require.NoError(t, err)
			_, rows := decodeShowResources(t, stdout)
			require.Equal(t, tc.fragments, rows[fragments]["requested"])
			require.Equal(t, tc.disk, rows[disk]["requested"])
			if tc.fragments {
				require.Equal(t, "inactive", rows[disk]["status"])
				require.Nil(t, rows[disk]["effective"])
			} else {
				require.Equal(t, tc.disk, rows[disk]["effective"])
			}
			if tc.disk {
				require.Equal(t, "inactive", rows[fragments]["status"])
				require.Nil(t, rows[fragments]["effective"])
			} else {
				require.Equal(t, tc.fragments, rows[fragments]["effective"])
			}
		})
	}
}

func TestShowConfigEffectiveTCPOriginals(t *testing.T) {
	isolatedShowConfig(t)
	const key = "hunter.voip.preserve_tcp_originals"
	loadShowConfig(t, "hunter:\n  voip:\n    preserve_tcp_originals: true\n")
	check := func(mode, status, source string, requested, effective any) {
		t.Helper()
		stdout, _, err := executeShowConfig(t, "--effective", "--protocol", "voip", "--source", mode)
		require.NoError(t, err)
		_, rows := decodeShowResources(t, stdout)
		require.Equal(t, requested, rows[key]["requested"])
		require.Equal(t, effective, rows[key]["effective"])
		require.Equal(t, status, rows[key]["status"])
		require.Equal(t, source, rows[key]["source"])
	}
	check("live", "active", "viper", true, true)
	check("offline", "active", "viper", true, true)
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE", "reliable")
	check("live", "active", "viper", true, true)
	check("offline", "active", "viper", true, true)
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE", "best_effort")
	t.Setenv("LIPPYCAT_HUNTER_VOIP_PRESERVE_TCP_ORIGINALS", "false")
	check("offline", "active", "environment", false, false)
}

func TestShowConfigEffectiveOriginalsAreUnsupportedOutsideVoIP(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, "hunter:\n  voip:\n    preserve_fragment_originals: true\n    preserve_fragmented_tcp_originals: true\n")
	t.Setenv("LIPPYCAT_HUNTER_VOIP_PRESERVE_TCP_ORIGINALS", "true")
	t.Setenv("LIPPYCAT_HUNTER_VOIP_PRESERVE_FRAGMENTED_TCP_ORIGINALS", "false")
	for _, protocol := range []string{"common", "dns", "http", "tls", "email", "radius"} {
		for _, mode := range []string{"live", "offline"} {
			t.Run(protocol+"/"+mode, func(t *testing.T) {
				args := []string{"--effective", "--source", mode}
				if protocol != "common" {
					args = append(args, "--protocol", protocol)
				}
				stdout, _, err := executeShowConfig(t, args...)
				require.NoError(t, err)
				_, rows := decodeShowResources(t, stdout)
				for _, setting := range []struct {
					key, source string
					requested   bool
				}{
					{"hunter.voip.preserve_fragment_originals", "viper", true},
					{"hunter.voip.preserve_tcp_originals", "environment", true},
					{"hunter.voip.preserve_fragmented_tcp_originals", "environment", false},
				} {
					row := rows[setting.key]
					require.Equal(t, setting.requested, row["requested"], setting.key)
					require.Equal(t, setting.source, row["source"], setting.key)
					require.Equal(t, "unsupported", row["status"], setting.key)
					require.Nil(t, row["effective"], setting.key)
					require.NotContains(t, row, "backend", setting.key)
				}
			})
		}
	}
}

func TestShowConfigEffectiveFragmentedTCPOriginals(t *testing.T) {
	isolatedShowConfig(t)
	const key = "hunter.voip.preserve_fragmented_tcp_originals"
	const legacy = "hunter.voip.preserve_tcp_originals"
	loadShowConfig(t, "hunter:\n  voip:\n    preserve_fragmented_tcp_originals: true\n    preserve_tcp_originals: true\n")
	check := func(mode, status, source string, requested, effective any) map[string]any {
		t.Helper()
		stdout, _, err := executeShowConfig(t, "--effective", "--protocol", "voip", "--source", mode)
		require.NoError(t, err)
		_, rows := decodeShowResources(t, stdout)
		require.Equal(t, requested, rows[key]["requested"])
		require.Equal(t, effective, rows[key]["effective"])
		require.Equal(t, status, rows[key]["status"])
		require.Equal(t, source, rows[key]["source"])
		if mode == "live" {
			require.Equal(t, "voip_tcp_live_capture", rows[key]["scope"])
			if status == "active" {
				require.Equal(t, map[string]any{"availability": "unavailable", "reason": "capture_not_started"}, rows[key]["backend"])
			}
		} else {
			require.Equal(t, "voip_tcp_file_replay", rows[key]["scope"])
		}
		return rows[legacy]
	}
	require.Nil(t, check("offline", "active", "viper", true, true)["effective"])
	check("live", "active", "viper", true, true)
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE", "reliable")
	check("offline", "active", "viper", true, true)
	check("live", "active", "viper", true, true)
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE", "best_effort")
	t.Setenv("LIPPYCAT_HUNTER_VOIP_PRESERVE_FRAGMENTED_TCP_ORIGINALS", "false")
	require.Equal(t, true, check("offline", "active", "environment", false, false)["effective"])
}

func TestShowConfigEffectiveReassemblyBudget(t *testing.T) {
	isolatedShowConfig(t)
	const key = "events.reassembly.max_retained_bytes"
	check := func(value, source string) {
		t.Helper()
		stdout, _, err := executeShowConfig(t, "--effective")
		require.NoError(t, err)
		_, rows := decodeShowResources(t, stdout)
		row := rows[key]
		require.Equal(t, json.Number(value), row["requested"])
		require.Equal(t, json.Number(value), row["effective"])
		require.Equal(t, "bytes", row["requested_unit"])
		require.Equal(t, "bytes", row["unit"])
		require.Equal(t, "shared_event_reassembly", row["scope"])
		require.Equal(t, "active", row["status"])
		require.Equal(t, source, row["source"])
	}
	check("67108864", "default")
	loadShowConfig(t, "events:\n  reassembly:\n    max_retained_bytes: 4194304\n")
	check("4194304", "viper")
	t.Setenv("LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES", "8388608")
	check("8388608", "environment")
	for _, value := range []string{"0", "many", "18446744073709551616"} {
		t.Setenv("LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES", value)
		stdout, _, err := executeShowConfig(t, "--effective")
		require.ErrorContains(t, err, key)
		require.Empty(t, stdout)
	}
}

func TestEffectiveTransportPolicyValuesAndSources(t *testing.T) {
	isolatedShowConfig(t)
	viper.AutomaticEnv()
	t.Setenv("HUNTER.INSECURE", "true")
	t.Setenv("HUNTER.TLS.SKIP_VERIFY", "PRIVATE-unbound")

	check := func(input string) map[string]map[string]any {
		t.Helper()
		before := viper.AllSettings()
		out, stderr, err := executeShowConfig(t, "--effective", "--source", input)
		require.NoError(t, err)
		require.Empty(t, stderr)
		require.NotContains(t, out, "PRIVATE")
		require.Equal(t, before, viper.AllSettings())
		_, rows := decodeShowResources(t, out)
		return rows
	}
	expect := func(row map[string]any, requested bool, effective any, origin, status, scope string) {
		t.Helper()
		require.Equal(t, requested, row["requested"])
		require.Equal(t, effective, row["effective"])
		require.Equal(t, origin, row["source"])
		require.Equal(t, status, row["status"])
		require.Equal(t, scope, row["scope"])
		require.Equal(t, "boolean", row["requested_unit"])
		require.Equal(t, "boolean", row["unit"])
	}
	rows := check("live")
	expect(rows["LIPPYCAT_PRODUCTION"], false, false, "default", "active", "hunter_transport_policy")
	expect(rows["hunter.insecure"], false, false, "default", "active", "hunter_processor_transport")
	expect(rows["hunter.tls.skip_verify"], false, false, "default", "active", "hunter_processor_tls_server_verification")

	// The root alias is file-only.
	loadShowConfig(t, "insecure: true\n")
	rows = check("live")
	expect(rows["hunter.insecure"], true, true, "configuration", "active", "hunter_processor_transport")
	expect(rows["hunter.tls.skip_verify"], false, nil, "default", "inactive", "hunter_processor_tls_server_verification")
	// Inspecting TLS policy neither opens the CA file nor publishes the API key.
	loadShowConfig(t, "insecure: true\nhunter:\n  api_key: PRIVATE-key\n  tls:\n    ca_file: /PRIVATE/not-a-file\n")
	t.Setenv("LIPPYCAT_HUNTER_INSECURE", "false")
	t.Setenv("LIPPYCAT_HUNTER_TLS_SKIP_VERIFY", "false")
	t.Setenv("LIPPYCAT_PRODUCTION", " TrUe ")
	rows = check("offline")
	expect(rows["LIPPYCAT_PRODUCTION"], true, true, "environment", "active", "hunter_transport_policy")
	expect(rows["hunter.insecure"], false, false, "environment", "active", "hunter_processor_transport")
	expect(rows["hunter.tls.skip_verify"], false, false, "environment", "active", "hunter_processor_tls_server_verification")
	t.Setenv("LIPPYCAT_PRODUCTION", " ")
	t.Setenv("LIPPYCAT_HUNTER_TLS_SKIP_VERIFY", "true")
	rows = check("live")
	expect(rows["LIPPYCAT_PRODUCTION"], false, false, "environment", "active", "hunter_transport_policy")
	expect(rows["hunter.tls.skip_verify"], true, true, "environment", "active", "hunter_processor_tls_server_verification")

	// A memory-only event pass does not acquire a reliable destination.
	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "events")
	t.Setenv("LIPPYCAT_HUNTER_EVENTS_DELIVERY_PROFILE", "memory_only")
	rows = check("offline")
	expect(rows["hunter.tls.skip_verify"], true, true, "environment", "active", "hunter_processor_tls_server_verification")
}

func TestEffectiveTransportRejectsContradictionsAndRedacts(t *testing.T) {
	for _, tc := range []struct{ name, mode, yaml, production, reason string }{
		{"plain with verification override", "live", "hunter:\n  insecure: true\n  tls:\n    skip_verify: true", "", "TLS settings require TLS"},
		{"alias conflict", "live", "insecure: false\nhunter:\n  insecure: true", "", "conflict"},
		{"malformed bool", "live", "hunter:\n  tls:\n    skip_verify: PRIVATE-invalid", "", "hunter.tls.skip_verify must be true or false"},
		{"malformed production", "live", "{}", "PRIVATE-invalid", "LIPPYCAT_PRODUCTION must be true or false"},
		{"production plaintext", "live", "hunter:\n  insecure: true", "true", "does not allow --insecure"},
		{"production skip", "live", "hunter:\n  tls:\n    skip_verify: true", "true", "does not allow --tls-skip-verify"},
		{"reliable raw", "live", "hunter:\n  insecure: true\n  packets:\n    delivery_profile: reliable", "", "reliable raw packets require verified mutual TLS"},
		{"file packets", "offline", "hunter:\n  tls:\n    skip_verify: true", "", "best-effort file replay requires verified mutual TLS"},
		{"reliable event", "live", "hunter:\n  forward_mode: events\n  tls:\n    skip_verify: true", "", "reliable event destinations require verified mutual TLS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolatedShowConfig(t)
			loadShowConfig(t, tc.yaml+"\n")
			t.Setenv("LIPPYCAT_PRODUCTION", tc.production)
			out, stderr, err := executeShowConfig(t, "--effective", "--source", tc.mode)
			require.ErrorContains(t, err, tc.reason)
			require.Empty(t, out)
			require.NotContains(t, stderr+err.Error(), "PRIVATE")
		})
	}
}

func TestShowConfigEffectiveBufferedTCPSIP(t *testing.T) {
	isolatedShowConfig(t)
	viper.AutomaticEnv()
	t.Setenv("VOIP.TCP_SIP_IDLE_TIMEOUT", "PRIVATE-unprefixed")
	t.Setenv("VOIP.MAX_STREAMS", "PRIVATE-unprefixed")
	defaults, _, err := executeShowConfig(t, "--effective", "--protocol", "voip")
	require.NoError(t, err)
	report, rows := decodeShowResources(t, defaults)
	require.Equal(t, "voip", report.Protocol)
	idle, limit := rows["voip.tcp_sip_idle_timeout"], rows["voip.max_streams"]
	require.Equal(t, false, rows["hunter.voip.udp_only"]["effective"])
	require.Equal(t, "default", rows["hunter.voip.udp_only"]["source"])
	require.Equal(t, "0s", idle["requested"])
	require.Equal(t, json.Number("120000000000"), idle["effective"])
	require.Equal(t, "default", idle["source"])
	require.Equal(t, "active", idle["status"])
	require.Equal(t, json.Number("0"), limit["effective"])
	require.Equal(t, "default", limit["source"])
	require.Equal(t, "active", limit["status"])

	loadShowConfig(t, "voip:\n  max_streams: 9\n  tcp_sip_idle_timeout: 7s\n")
	before := viper.AllSettings()
	for _, source := range []string{"live", "offline"} {
		stdout, stderr, err := executeShowConfig(t, "--effective", "--protocol", "voip", "--source", source)
		require.NoError(t, err)
		require.Empty(t, stderr)
		_, rows := decodeShowResources(t, stdout)
		limit, idle := rows["voip.max_streams"], rows["voip.tcp_sip_idle_timeout"]
		require.Equal(t, "connections", limit["unit"])
		require.Equal(t, json.Number("9"), limit["effective"])
		require.Equal(t, "viper", limit["source"])
		require.Equal(t, "7s", idle["requested"])
		require.Equal(t, "nanoseconds", idle["unit"])
		require.Equal(t, "viper", idle["source"])
		require.NotContains(t, idle, "backend")
		if source == "offline" {
			require.Equal(t, "inapplicable", idle["status"])
			require.Nil(t, idle["effective"])
		} else {
			require.Equal(t, json.Number("7000000000"), idle["effective"])
		}
	}
	require.Equal(t, before, viper.AllSettings())

	t.Setenv("LIPPYCAT_VOIP_TCP_SIP_IDLE_TIMEOUT", "0")
	t.Setenv("LIPPYCAT_VOIP_MAX_STREAMS", "0")
	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "events")
	t.Setenv("LIPPYCAT_HUNTER_VOIP_UDP_ONLY", "true")
	stdout, _, err := executeShowConfig(t, "--effective", "--protocol", "voip")
	require.NoError(t, err)
	_, rows = decodeShowResources(t, stdout)
	for _, key := range []string{"voip.tcp_sip_idle_timeout", "voip.max_streams"} {
		require.Equal(t, "environment", rows[key]["source"])
		require.Equal(t, "inactive", rows[key]["status"])
		require.Nil(t, rows[key]["effective"])
	}
	t.Setenv("LIPPYCAT_HUNTER_VOIP_UDP_ONLY", "false")
	stdout, _, err = executeShowConfig(t, "--effective", "--protocol", "voip")
	require.NoError(t, err)
	_, rows = decodeShowResources(t, stdout)
	require.Equal(t, json.Number("120000000000"), rows["voip.tcp_sip_idle_timeout"]["effective"])
	require.Equal(t, json.Number("0"), rows["voip.max_streams"]["effective"])
}

func TestShowConfigEffectiveVoIPTransportAndTCPReaders(t *testing.T) {
	isolatedShowConfig(t)
	viper.AutomaticEnv()
	const udpOnly = "LIPPYCAT_HUNTER_VOIP_UDP_ONLY"
	t.Setenv("LIPPYCAT_TAP_VOIP_UDP_ONLY", "true")
	t.Setenv("LIPPYCAT_HUNTER.VOIP.UDP_ONLY", "PRIVATE")
	t.Setenv("HUNTER.VOIP.UDP_ONLY", "PRIVATE")
	loadShowConfig(t, "hunter:\n  voip:\n    udp_only: true\nvoip:\n  max_streams: 9\n  tcp_sip_idle_timeout: 7s\n")
	check := func(source, limitStatus, idleStatus string, udp bool, provenance string) {
		t.Helper()
		out, _, err := executeShowConfig(t, "--effective", "--protocol", "voip", "--source", source)
		require.NoError(t, err)
		_, rows := decodeShowResources(t, out)
		transport := rows["hunter.voip.udp_only"]
		require.Equal(t, udp, transport["requested"])
		require.Equal(t, udp, transport["effective"])
		require.Equal(t, "boolean", transport["unit"])
		require.Equal(t, "active", transport["status"])
		require.Equal(t, provenance, transport["source"])
		limit, idle := rows["voip.max_streams"], rows["voip.tcp_sip_idle_timeout"]
		require.Equal(t, "active", rows["voip.call_expiration_time"]["status"])
		require.Equal(t, limitStatus, limit["status"])
		require.Equal(t, idleStatus, idle["status"])
		require.Equal(t, json.Number("9"), limit["requested"])
		require.Equal(t, "7s", idle["requested"])
		if limitStatus == "active" {
			require.Equal(t, json.Number("9"), limit["effective"])
		} else {
			require.Nil(t, limit["effective"])
		}
		if idleStatus == "active" {
			require.Equal(t, json.Number("7000000000"), idle["effective"])
		} else {
			require.Nil(t, idle["effective"])
		}
	}
	t.Setenv(udpOnly, "")
	require.NoError(t, os.Unsetenv(udpOnly))
	check("live", "active", "active", true, "viper")
	check("offline", "active", "inapplicable", true, "viper")
	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "events")
	for _, profile := range []string{"memory-only", "reliable"} {
		t.Setenv("LIPPYCAT_HUNTER_EVENTS_DELIVERY_PROFILE", profile)
		require.NoError(t, os.Unsetenv(udpOnly))
		check("live", "inactive", "inactive", true, "viper")
		check("offline", "inactive", "inapplicable", true, "viper")
		t.Setenv(udpOnly, "false")
		check("live", "active", "active", false, "environment")
		check("offline", "active", "inapplicable", false, "environment")
	}
	t.Setenv(udpOnly, "PRIVATE")
	out, _, err := executeShowConfig(t, "--effective", "--protocol", "voip")
	require.ErrorContains(t, err, "hunter.voip.udp_only")
	require.NotContains(t, err.Error(), "PRIVATE")
	require.Empty(t, out)
	out, _, err = executeShowConfig(t, "--effective", "--protocol", "common")
	require.NoError(t, err)
	_, rows := decodeShowResources(t, out)
	require.NotContains(t, rows, "voip.max_streams")
	require.NotContains(t, rows, "voip.call_expiration_time")
	require.NotContains(t, rows, "hunter.voip.udp_only")
	require.NotContains(t, rows, "voip.tcp_sip_idle_timeout")
}

func TestShowConfigEffectiveHunterPattern(t *testing.T) {
	isolatedShowConfig(t)
	viper.AutomaticEnv()
	t.Setenv("VOIP.PATTERN_ALGORITHM", "PRIVATE-invalid")
	t.Setenv("LIPPYCAT_VOIP.PATTERN_ALGORITHM", "PRIVATE-invalid")
	check := func(protocol, source, algorithm, algorithmSource string, budget any, budgetSource string) {
		t.Helper()
		out, stderr, err := executeShowConfig(t, "--effective", "--protocol", protocol, "--source", source)
		require.NoError(t, err)
		require.Empty(t, stderr)
		require.NotContains(t, out, "PRIVATE")
		_, rows := decodeShowResources(t, out)
		require.Equal(t, map[string]any{
			"key": "voip.pattern_algorithm", "requested": algorithm, "effective": algorithm,
			"requested_unit": "algorithm", "unit": "algorithm", "scope": "hunter_sip_pattern_matching",
			"source": algorithmSource, "status": "active",
		}, rows["voip.pattern_algorithm"])
		require.Equal(t, map[string]any{
			"key": "voip.pattern_buffer_mb", "requested": budget, "effective": nil,
			"requested_unit": "MiB", "unit": "bytes", "scope": "hunter_sip_pattern_matching",
			"source": budgetSource, "status": "unsupported",
		}, rows["voip.pattern_buffer_mb"])
	}

	check("common", "live", "auto", "default", json.Number("64"), "default")
	loadShowConfig(t, "voip:\n  pattern_algorithm: aho-corasick\n  pattern_buffer_mb: 0\n")
	check("voip", "offline", "aho-corasick", "viper", json.Number("0"), "viper")
	loadShowConfig(t, "voip:\n  pattern_algorithm: auto\n  pattern_buffer_mb: [PRIVATE]\n")
	check("common", "live", "auto", "viper", nil, "viper")
	loadShowConfig(t, "voip:\n  pattern_algorithm: auto\n  pattern_buffer_mb: null\n")
	check("common", "live", "auto", "viper", nil, "configuration")
	t.Setenv("LIPPYCAT_VOIP_PATTERN_ALGORITHM", "linear")
	t.Setenv("LIPPYCAT_VOIP_PATTERN_BUFFER_MB", "128")
	check("common", "live", "linear", "environment", json.Number("128"), "environment")
	t.Setenv("LIPPYCAT_VOIP_PATTERN_BUFFER_MB", "PRIVATE")
	check("voip", "offline", "linear", "environment", nil, "environment")
	t.Setenv("LIPPYCAT_VOIP_PATTERN_ALGORITHM", "PRIVATE")
	out, stderr, err := executeShowConfig(t, "--effective")
	require.ErrorContains(t, err, "voip.pattern_algorithm")
	require.NotContains(t, err.Error(), "PRIVATE")
	require.NotContains(t, stderr, "PRIVATE")
	require.Empty(t, out)
}

func TestShowConfigVoIPStreamErrorsAreScopedAndPrivate(t *testing.T) {
	isolatedShowConfig(t)
	for _, key := range []string{"max_streams", "tcp_sip_idle_timeout"} {
		t.Run(key, func(t *testing.T) {
			loadShowConfig(t, "voip:\n  "+key+": PRIVATE-value\n")
			out, _, err := executeShowConfig(t, "--effective", "--protocol", "voip")
			require.ErrorContains(t, err, "voip."+key)
			require.NotContains(t, err.Error(), "PRIVATE")
			require.Empty(t, out)
			out, _, err = executeShowConfig(t, "--effective")
			require.NoError(t, err)
			report, rows := decodeShowResources(t, out)
			require.Empty(t, report.Protocol)
			require.NotContains(t, rows, "voip."+key)
		})
	}
	_, _, err := executeShowConfig(t, "--protocol", "voip")
	require.ErrorContains(t, err, "--protocol requires --effective")
	_, _, err = executeShowConfig(t, "--effective", "--protocol", "PRIVATE-unknown")
	require.ErrorContains(t, err, "--protocol must be")
	require.NotContains(t, err.Error(), "PRIVATE")
}

func TestShowConfigEffectiveFilterPolicyMode(t *testing.T) {
	isolatedShowConfig(t)
	const key = "hunter.filter_policy.mode"
	assertMode := func(mode, source string) {
		t.Helper()
		for _, capture := range []string{"offline", "live"} {
			stdout, stderr, err := executeShowConfig(t, "--effective", "--source", capture)
			require.NoError(t, err)
			require.Empty(t, stderr)
			require.NotContains(t, stdout, "PRIVATE")
			_, rows := decodeShowResources(t, stdout)
			require.Equal(t, map[string]any{
				"key": key, "requested": mode, "effective": mode, "unit": "mode", "requested_unit": "mode",
				"scope": "hunter_filter_authority", "status": "active", "source": source,
			}, rows[key])
		}
	}
	assertMode("processor", "default")
	loadShowConfig(t, "hunter:\n  filter_policy:\n    mode: ' SHARED '\n    domain: PRIVATE-domain\n    authority: PRIVATE-authority\n    trusted_cert: /PRIVATE/cert\n    state_file: /PRIVATE/state\n")
	assertMode("shared", "viper")
	viper.Set("hunter.filter_policy", map[string]any{})
	assertMode("processor", "viper")
	viper.Set("hunter.filter_policy", map[string]any{"mode": "PRIVATE-invalid"})
	stdout, stderr, err := executeShowConfig(t, "--effective")
	require.ErrorContains(t, err, "hunter.filter_policy")
	require.Empty(t, stdout)
	require.NotContains(t, err.Error()+stderr, "PRIVATE")
}

func TestShowConfigEffectiveShutdownTimersAndDiskEnvironment(t *testing.T) {
	isolatedShowConfig(t)
	viper.AutomaticEnv()
	const drain = "hunter.shutdown_drain_timeout_ms"
	const total = "hunter.shutdown_timeout_ms"
	const disk = "hunter.disk_buffer.enabled"
	for _, key := range []string{drain, total, disk} {
		raw := strings.ToUpper(key)
		t.Setenv(raw, "PRIVATE-invalid")
		t.Setenv("LIPPYCAT_"+raw, "PRIVATE-invalid")
	}
	check := func(wantDrain, wantTotal string, wantDisk bool, source string) {
		t.Helper()
		out, stderr, err := executeShowConfig(t, "--effective")
		require.NoError(t, err)
		require.Empty(t, stderr)
		_, rows := decodeShowResources(t, out)
		for key, value := range map[string]any{drain: json.Number(wantDrain), total: json.Number(wantTotal), disk: wantDisk} {
			require.Equal(t, value, rows[key]["requested"], key)
			require.Equal(t, value, rows[key]["effective"], key)
			require.Equal(t, source, rows[key]["source"], key)
		}
	}
	check("5000", "10000", false, "default")
	loadShowConfig(t, "hunter:\n  disk_buffer:\n    enabled: true\n")
	t.Setenv("LIPPYCAT_HUNTER_SHUTDOWN_DRAIN_TIMEOUT_MS", "10")
	t.Setenv("LIPPYCAT_HUNTER_SHUTDOWN_TIMEOUT_MS", "20")
	t.Setenv("LIPPYCAT_HUNTER_DISK_BUFFER_ENABLED", "false")
	check("10", "20", false, "environment")
}

//go:build cli || all

package show

import (
	"encoding/json"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestShowConfigEffectiveEmailResources(t *testing.T) {
	isolatedShowConfig(t)
	viper.AutomaticEnv()
	loadShowConfig(t, "hunter:\n  email:\n    protocol: all\n    smtp_ports: '2525,2587'\n    imap_ports: '2143'\n    capture_body: true\n    max_body_size: 4096\n    keywords: PRIVATE-message-selector\n")
	t.Setenv("HUNTER.EMAIL.PROTOCOL", "invalid")
	t.Setenv("HUNTER.EMAIL.IMAP_PORTS", "invalid")
	t.Setenv("HUNTER.EMAIL.POP3_PORTS", "invalid")
	t.Setenv("HUNTER.EMAIL.MAX_BODY_SIZE", "1")
	t.Setenv("LIPPYCAT_HUNTER_EMAIL_SMTP_PORTS", "3025")
	t.Setenv("LIPPYCAT_HUNTER_EMAIL_CAPTURE_BODY", "false")
	for _, source := range []string{"live", "offline"} {
		out, _, err := executeShowConfig(t, "--effective", "--protocol", "email", "--source", source)
		require.NoError(t, err)
		require.NotContains(t, out, "PRIVATE-message-selector")
		report, rows := decodeShowResources(t, out)
		require.Equal(t, "email", report.Protocol)
		require.Equal(t, source, report.Source)
		check := func(key string, requested, effective any, status, unit, source string) {
			t.Helper()
			row := rows["hunter.email."+key]
			require.Equal(t, requested, row["requested"])
			require.Equal(t, effective, row["effective"])
			require.Equal(t, status, row["status"])
			require.Equal(t, unit, row["unit"])
			require.Equal(t, unit, row["requested_unit"])
			require.Equal(t, source, row["source"])
		}
		check("protocol", "all", "all", "active", "protocol", "viper")
		check("smtp_ports", []any{json.Number("3025")}, []any{json.Number("3025")}, "active", "ports", "environment")
		check("imap_ports", []any{json.Number("2143")}, []any{json.Number("2143")}, "active", "ports", "viper")
		check("pop3_ports", []any{json.Number("110")}, []any{json.Number("110")}, "active", "ports", "default")
		check("capture_body", false, false, "active", "boolean", "environment")
		check("max_body_size", json.Number("4096"), nil, "inactive", "bytes", "viper")
	}
}

func TestShowConfigEffectiveEmailReportsDormantResourcesAndRejectsUnsupportedModes(t *testing.T) {
	isolatedShowConfig(t)
	loadShowConfig(t, "hunter:\n  email:\n    protocol: imap\n    capture_body: true\n")
	out, _, err := executeShowConfig(t, "--effective", "--protocol", "email")
	require.NoError(t, err)
	_, rows := decodeShowResources(t, out)
	for _, key := range []string{"smtp_ports", "pop3_ports", "capture_body", "max_body_size"} {
		row := rows["hunter.email."+key]
		require.Nil(t, row["effective"])
		require.Equal(t, "inactive", row["status"])
	}
	require.Equal(t, []any{json.Number("143")}, rows["hunter.email.imap_ports"]["effective"])

	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "events")
	out, _, err = executeShowConfig(t, "--effective", "--protocol", "email")
	require.ErrorContains(t, err, "support packet forwarding only")
	require.Empty(t, out)
	t.Setenv("LIPPYCAT_HUNTER_EMAIL_PROTOCOL", "smtp")
	t.Setenv("LIPPYCAT_HUNTER_EVENTS_FALLBACK_TO_PACKETS", "true")
	out, _, err = executeShowConfig(t, "--effective", "--protocol", "email")
	require.ErrorContains(t, err, "SMTP event selection does not support packet fallback")
	require.Empty(t, out)
	t.Setenv("LIPPYCAT_HUNTER_EVENTS_FALLBACK_TO_PACKETS", "false")
	t.Setenv("LIPPYCAT_HUNTER_EMAIL_MAX_BODY_SIZE", "2147483647")
	out, _, err = executeShowConfig(t, "--effective", "--protocol", "email")
	require.ErrorContains(t, err, "SMTP preview size")
	require.Empty(t, out)
}

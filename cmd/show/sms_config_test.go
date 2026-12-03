//go:build cli || all

package show

import (
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/smsconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestEffectiveVoIPSMSResources(t *testing.T) {
	isolatedShowConfig(t)
	// Complete binaries register hunt and tap before show executes.
	require.NoError(t, smsconfig.RegisterFlags(&cobra.Command{}, viper.GetViper(), "hunter.voip.sms"))
	require.NoError(t, smsconfig.RegisterFlags(&cobra.Command{}, viper.GetViper(), "tap.voip.sms"))
	const prefix = "hunter.voip.sms."
	rowsFor := func(input string) map[string]map[string]any {
		t.Helper()
		out, stderr, err := executeShowConfig(t, "--effective", "--protocol", "voip", "--source", input)
		require.NoError(t, err)
		require.Empty(t, stderr)
		require.NotContains(t, out, "PRIVATE")
		require.NotContains(t, out, "keywords_file")
		_, rows := decodeShowResources(t, out)
		return rows
	}
	defaults := rowsFor("live")
	for _, field := range []struct{ key, unit, value string }{
		{"max_assemblies", "assemblies", "1024"}, {"max_bytes", "bytes", "4194304"},
		{"max_segments", "segments", "255"}, {"lifetime", "nanoseconds", "300000000000"},
	} {
		row := defaults[prefix+field.key]
		require.Equal(t, "active", row["status"])
		require.Equal(t, "default", row["source"])
		require.Equal(t, json.Number(field.value), row["effective"])
		require.Equal(t, field.unit, row["unit"])
	}
	checkPending := func(rows map[string]map[string]any, status string) {
		t.Helper()
		for _, field := range []struct{ key, unit, value string }{
			{"max_pending_messages", "messages", "4096"}, {"max_pending_bytes", "bytes", "16777216"},
		} {
			row := rows[prefix+field.key]
			require.Equal(t, status, row["status"])
			require.Equal(t, "default", row["source"])
			require.Equal(t, field.unit, row["unit"])
			require.Equal(t, json.Number(field.value), row["requested"])
			if status == "active" {
				require.Equal(t, row["requested"], row["effective"])
			} else {
				require.Nil(t, row["effective"])
			}
		}
	}
	checkPending(defaults, "inactive")
	loadShowConfig(t, "voip: {sms: {max_bytes: 4096, lifetime: null, keywords: ['  '], keywords_file: /missing/PRIVATE-keywords}}")
	t.Setenv("LIPPYCAT_HUNTER_VOIP_SMS_LIFETIME", "7s")
	t.Setenv("LIPPYCAT_HUNTER_VOIP_UDP_ONLY", "true")
	for _, mode := range []string{"packets", "events"} {
		t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", mode)
		for _, input := range []string{"live", "offline"} {
			rows := rowsFor(input)
			checkPending(rows, "conditional")
			require.Equal(t, json.Number("4096"), rows[prefix+"max_bytes"]["effective"])
			require.Equal(t, "viper", rows[prefix+"max_bytes"]["source"])
			require.Equal(t, "7s", rows[prefix+"lifetime"]["requested"])
			require.Equal(t, "environment", rows[prefix+"lifetime"]["source"])
			require.Equal(t, json.Number("7000000000"), rows[prefix+"lifetime"]["effective"])
		}
	}
	viper.Set(prefix+"keywords", []string{"PRIVATE-inline"})
	checkPending(rowsFor("live"), "active")
	t.Setenv("LIPPYCAT_HUNTER_VOIP_SIGNALLING_POLICY", "none")
	disabled := rowsFor("offline")
	checkPending(disabled, "inactive")
	for _, key := range []string{"max_assemblies", "max_bytes", "max_segments", "lifetime"} {
		require.Equal(t, "inactive", disabled[prefix+key]["status"])
		require.Nil(t, disabled[prefix+key]["effective"])
	}
	t.Setenv("LIPPYCAT_HUNTER_VOIP_SMS_LIFETIME", "PRIVATE-invalid")
	out, stderr, err := executeShowConfig(t, "--effective", "--protocol", "voip")
	require.ErrorContains(t, err, prefix+"lifetime")
	require.Empty(t, out)
	require.NotContains(t, err.Error()+stderr, "PRIVATE")
}

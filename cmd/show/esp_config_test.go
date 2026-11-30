//go:build cli || all

package show

import (
	"encoding/json"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestShowConfigEffectiveESP(t *testing.T) {
	isolatedShowConfig(t)
	type setting struct {
		requested any
		effective any
		source    string
	}
	check := func(explicit, heuristic, icv setting) {
		t.Helper()
		before := viper.AllSettings()
		for _, mode := range []string{"live", "offline"} {
			out, stderr, err := executeShowConfig(t, "--effective", "--source", mode)
			require.NoError(t, err)
			require.Empty(t, stderr)
			require.NotContains(t, out, "PRIVATE_")
			report, rows := decodeShowResources(t, out)
			require.Equal(t, mode, report.Source)
			for key, want := range map[string]setting{"esp_null": explicit, "esp_heuristic": heuristic, "esp_icv_size": icv} {
				status, unit := "active", "boolean"
				if want.effective == nil {
					status = "inactive"
				}
				if key == "esp_icv_size" {
					unit = "bytes"
				}
				require.Equal(t, map[string]any{
					"key": key, "requested": want.requested, "effective": want.effective,
					"source": want.source, "scope": "capture_esp_normalization",
					"requested_unit": unit, "unit": unit, "status": status,
				}, rows[key], "%s source, %s", mode, key)
			}
		}
		require.Equal(t, before, viper.AllSettings())
	}
	// Use root-style automatic environment lookup. An unprefixed ICV variable
	// must not displace the hunter default or a selected configuration file.
	viper.AutomaticEnv()
	t.Setenv("ESP_ICV_SIZE", "PRIVATE_UNPREFIXED_ICV")
	check(setting{false, false, "default"}, setting{false, false, "default"}, setting{json.Number("-1"), nil, "default"})

	loadShowConfig(t, "esp_heuristic: true\nesp_icv_size: 12\napi_key: PRIVATE_ESP_CREDENTIAL\n")
	check(setting{false, false, "default"}, setting{true, true, "configuration"}, setting{json.Number("12"), json.Number("12"), "viper"})

	t.Setenv("LIPPYCAT_ESP_NULL", "true")
	t.Setenv("LIPPYCAT_ESP_ICV_SIZE", "0")
	check(setting{true, true, "environment"}, setting{true, nil, "configuration"}, setting{json.Number("0"), json.Number("0"), "environment"})

	t.Setenv("LIPPYCAT_ESP_NULL", "false")
	t.Setenv("LIPPYCAT_ESP_HEURISTIC", "false")
	check(setting{false, false, "environment"}, setting{false, false, "environment"}, setting{json.Number("0"), nil, "environment"})
}

func TestShowConfigEffectiveRejectsInvalidESPWithoutPartialOutput(t *testing.T) {
	for _, tc := range []struct {
		name, key, config string
	}{
		{"invalid ICV with both switches off", "esp_icv_size", "esp_icv_size: PRIVATE_INVALID_ICV\n"},
		{"explicit null ICV", "esp_icv_size", "esp_icv_size: null\n"},
		{"invalid heuristic shadowed by explicit mode", "esp_heuristic", "esp_null: true\nesp_heuristic: PRIVATE_INVALID_HEURISTIC\n"},
		{"mistyped explicit mode", "esp_null", "esp_null: [PRIVATE_INVALID_EXPLICIT]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolatedShowConfig(t)
			loadShowConfig(t, tc.config+"api_key: PRIVATE_ESP_CREDENTIAL\n")
			out, stderr, err := executeShowConfig(t, "--effective")
			require.ErrorContains(t, err, tc.key)
			require.Empty(t, out)
			require.NotContains(t, stderr+err.Error(), "PRIVATE_")
		})
	}
	t.Run("environment overrides invalid file", func(t *testing.T) {
		isolatedShowConfig(t)
		loadShowConfig(t, "esp_null: true\nesp_icv_size: null\n")
		t.Setenv("LIPPYCAT_ESP_ICV_SIZE", "-1")
		row := effectiveResourceRow(t, "esp_icv_size", "offline")
		require.Equal(t, "environment", row["source"])
		require.Equal(t, "active", row["status"])
		require.Equal(t, json.Number("-1"), row["effective"])
		t.Setenv("LIPPYCAT_ESP_ICV_SIZE", "")
		out, stderr, err := executeShowConfig(t, "--effective", "--source", "offline")
		require.ErrorContains(t, err, "esp_icv_size")
		require.Empty(t, out)
		require.NotContains(t, stderr, "PRIVATE_")
	})
}

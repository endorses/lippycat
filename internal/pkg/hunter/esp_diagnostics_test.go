//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestESPDiagnosticsPreserveAvailabilityAndConfiguredMeaning(t *testing.T) {
	legacy := (&Hunter{}).CaptureESPDiagnostics()
	require.Nil(t, legacy.Enabled)
	require.Nil(t, legacy.ConfiguredICVBytes)
	require.Equal(t, "unavailable", legacy.Mode)
	require.Equal(t, "legacy-global", legacy.Status)
	for _, test := range []struct {
		name         string
		config       capture.OfflineESPConfig
		mode, policy string
	}{
		{"disabled-auto", capture.OfflineESPConfig{ICVSize: -1}, "disabled", "automatic"},
		{"disabled-fixed", capture.OfflineESPConfig{ICVSize: 12}, "disabled", "fixed"},
		{"heuristic", capture.OfflineESPConfig{Enabled: true, ICVSize: -1}, "content-heuristic", "automatic"},
		{"explicit", capture.OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 0}, "explicit-null", "fixed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := &Hunter{config: Config{ESPConfig: &test.config}}
			result := h.CaptureESPDiagnostics()
			require.Equal(t, test.config.Enabled, *result.Enabled)
			require.Equal(t, test.config.ICVSize, *result.ConfiguredICVBytes)
			require.Equal(t, test.mode, result.Mode)
			require.Equal(t, test.policy, result.ICVPolicy)
			require.Equal(t, "bytes", result.Units)
			require.Equal(t, "capture-normalization", result.Scope)
			require.Equal(t, "configured", result.Status)
		})
	}
}

func TestESPDiagnosticsDetachOwnedConfiguration(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	config := capture.OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12}
	h, err := New(Config{HunterID: "esp-diagnostics", ProcessorAddr: "processor:55555", ESPConfig: &config})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	config.Enabled, config.ICVSize = false, 16
	result := h.CaptureESPDiagnostics()
	*result.Enabled, *result.ConfiguredICVBytes = false, 8
	// Neither caller mutation nor ambient configuration changes the owned policy.
	viper.Set("esp_icv_size", 0)
	current := h.CaptureESPDiagnostics()
	require.True(t, *current.Enabled)
	require.Equal(t, 12, *current.ConfiguredICVBytes)
	require.Equal(t, "explicit-null", current.Mode)
}

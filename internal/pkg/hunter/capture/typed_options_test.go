//go:build hunter || all

package capture

import (
	"testing"

	corecapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestHunterCaptureOwnsTypedConfiguration(t *testing.T) {
	promiscuous := false
	esp := corecapture.OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12}
	manager := New(Config{Promiscuous: &promiscuous, ESPConfig: &esp}, t.Context())
	promiscuous, esp.Enabled, esp.ICVSize = true, false, 0
	require.NotSame(t, &promiscuous, manager.captureOptions.Promiscuous)
	require.NotSame(t, &esp, manager.captureOptions.ESPConfig)
	require.False(t, *manager.captureOptions.Promiscuous)
	require.Equal(t, corecapture.OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12}, *manager.captureOptions.ESPConfig)
	legacy := New(Config{}, t.Context())
	require.Nil(t, legacy.captureOptions.Promiscuous)
	require.Nil(t, legacy.captureOptions.ESPConfig)
}

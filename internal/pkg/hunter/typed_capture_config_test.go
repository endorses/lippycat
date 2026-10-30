//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestHunterOwnsTypedCaptureConfiguration(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	promiscuous := false
	esp := capture.OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12}
	h, err := New(Config{HunterID: "typed-edge", ProcessorAddr: "processor:55555", BufferSize: 8, Promiscuous: &promiscuous, ESPConfig: &esp})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	promiscuous, esp.Enabled, esp.ICVSize = true, false, 0
	require.NotSame(t, &promiscuous, h.config.Promiscuous)
	require.NotSame(t, &esp, h.config.ESPConfig)
	require.False(t, *h.config.Promiscuous)
	require.Equal(t, capture.OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12}, *h.config.ESPConfig)
}

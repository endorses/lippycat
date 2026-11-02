//go:build hunter || all

package dns

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestLegacyDNSProcessorTrackerStopsWithCaptureOwner(t *testing.T) {
	processor, err := NewProcessor(nil, ProcessorConfig{TrackQueries: true})
	require.NoError(t, err)
	t.Cleanup(processor.Stop)
	q, _ := trackerPacket(t, false, false, 42000, []string{"local.test"}, time.Unix(50, 0))
	require.True(t, processor.ProcessPacket(capture.PacketInfo{Packet: q, Interface: "eth0"}))
	require.Equal(t, 1, processor.Stats().PendingQueries)
	processor.Stop()
	require.Zero(t, processor.Stats().PendingQueries)
	require.True(t, processor.ProcessPacket(capture.PacketInfo{Packet: q, Interface: "eth0"}))
	require.Zero(t, processor.Stats().PendingQueries, "late callbacks cannot resurrect stopped tracker state")
}

func TestLegacyDNSProcessorIdleExpiryUsesExplicitCaptureClock(t *testing.T) {
	processor, err := NewProcessor(nil, ProcessorConfig{TrackQueries: true})
	require.NoError(t, err)
	t.Cleanup(processor.Stop)
	at := time.Unix(80, 0)
	q, _ := trackerPacket(t, false, false, 42000, []string{"idle.test"}, at)
	require.True(t, processor.ProcessPacket(capture.PacketInfo{Packet: q, Interface: "eth0"}))
	require.Equal(t, 1, processor.Stats().PendingQueries)
	processor.Advance(at.Add(DefaultTrackerConfig().MaxAge))
	require.Zero(t, processor.Stats().PendingQueries)
}

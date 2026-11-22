//go:build hunter || all

package connection

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/stretchr/testify/require"
)

func TestPacketQueueTelemetryHeartbeatReusesCaptureObservation(t *testing.T) {
	buffer := capture.NewPacketBuffer(t.Context(), 2)
	defer buffer.Close()
	provider := &counterCaptureProvider{}
	provider.active.Store(buffer)
	c := stats.New()
	var calls int
	c.SetPacketQueueProvider(func(observed *capture.PacketBufferSnapshot) *packetqueuetelemetry.Snapshot {
		calls++
		if observed == nil {
			return nil
		}
		return observed.PacketQueueSnapshot()
	})
	m := &Manager{ctx: t.Context(), statsCollector: c, captureManager: provider, filterManager: &mockFilterManager{}}
	hb := m.heartbeatReport(heartbeatOwner{}, 1)
	require.Equal(t, 1, calls)
	q := hb.Stats.PacketQueues.Capture
	require.NotNil(t, q)
	require.Equal(t, hb.Stats.CaptureBufferRegularLen, q.RegularLen)
	require.Equal(t, hb.Stats.CaptureBufferRegularCapacity, q.RegularCapacity)
	require.Equal(t, hb.Stats.CaptureBufferSipLen, q.SipLen)
	require.Equal(t, hb.Stats.CaptureBufferSipCapacity, q.SipCapacity)
	require.Equal(t, hb.Stats.CaptureBufferOutputLen, q.OutputLen)
	require.Equal(t, hb.Stats.CaptureBufferOutputCapacity, q.OutputCapacity)
	buffer.Close()
	provider.active.Store(nil)
	require.Nil(t, m.heartbeatReport(heartbeatOwner{}, 2).Stats.PacketQueues.Capture)
	require.Nil(t, stats.New().ToProto(0).PacketQueues, "legacy collector without owner sampler is unavailable")
}

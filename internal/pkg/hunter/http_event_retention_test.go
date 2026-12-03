//go:build hunter || all

package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestHTTPEventRetentionRefusalReportsAnalysisWithoutPacketLoss(t *testing.T) {
	h, _ := eventCaptureAdmissionHunter(t)
	config := httpEventConfigFixture()
	config.MaxHeaderBytes = 1 << 20
	config.MaxSessions = 1000
	workspace, err := eventanalysis.HTTPFramingReservation(*config.parserConfig(nil))
	require.NoError(t, err)
	config.MaxRetainedBytes = 2*uint64(workspace) + 1<<20
	h.config.HTTPEvents = config
	h.httpEventSelector = &httpEventSelector{hunter: h}
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 32})
	require.NoError(t, err)
	require.NoError(t, dispatcher.Start(h.ctx))
	runtime, err := eventanalysis.New(eventanalysis.Config{Dispatcher: dispatcher, HTTP: config.parserConfig(h.httpEventSelector), MaxReassemblyStreams: config.MaxSessions})
	require.NoError(t, err)
	h.eventRuntime = runtime
	t.Cleanup(func() { runtime.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	// Each distinct admitted TCP connection owns its configured parser workspace.
	// Saturate the aggregate byte limit while the session-count limit has room.
	for i := 0; i < 10; i++ {
		info, err := eventfixture.SSHSegment(true, layers.TCP{SrcPort: layers.TCPPort(42000 + i), DstPort: 18080, Seq: 100, SYN: true}, nil, time.Now())
		require.NoError(t, err)
		h.analyzeEventPacket(eventFixtureInActiveCapture(t, h, info))
	}
	retained := runtime.HTTPRetentionStats()
	require.Positive(t, retained.WorkspaceRejected)
	require.LessOrEqual(t, retained.Used, retained.Limit)
	stats := h.statsCollector.ToProto(0)
	require.Nil(t, stats.PacketAnalysisLostOriginalRecords)
	require.Equal(t, retained.Rejected, stats.AnalysisLosses, "reservation refusals count analysis opportunities, not invented message counts")
	require.Zero(t, h.statsCollector.GetDropped(), "connection observations survived; this is not captured packet loss")
	runtime.Close()
	require.Zero(t, runtime.HTTPRetentionStats().Used)
}

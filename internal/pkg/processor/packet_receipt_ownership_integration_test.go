//go:build processor || tap || all

package processor

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	huntermanager "github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestProcessingRetainedPacketsDoesNotRefreshNetworkRegistration(t *testing.T) {
	for _, scenario := range []struct {
		name                string
		historical, replace bool
	}{
		{name: "historical replay", historical: true},
		{name: "restored custody work"},
		{name: "queued old stream after registration replacement", replace: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			// An idle processor and isolated manager require no background owners.
			p := &Processor{hunterManager: huntermanager.NewManager("receipt-ownership", 0, nil)}
			first, _, err := p.hunterManager.Register("edge", "old", nil, nil, huntermanager.ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, HeartbeatGenerationVersion: heartbeat.Version})
			require.NoError(t, err)
			completed := 0
			// The idle processing path intentionally accepts the existing no-output
			// envelope shape; processing accounting/lifecycle still run. No network
			// receipt is being admitted by this retained/restored work.
			batch := &source.PacketBatch{SourceID: "edge", HistoricalReplay: scenario.historical, TimestampNs: 123,
				Envelopes: []*pipeline.PacketEnvelope{nil}, AfterProcess: []func(){func() { completed++ }},
			}
			current := first
			if scenario.replace {
				current, _, err = p.hunterManager.Register("edge", "replacement", nil, nil, huntermanager.ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, HeartbeatGenerationVersion: heartbeat.Version})
				require.NoError(t, err)
				require.NotEqual(t, first.HeartbeatGeneration(), current.HeartbeatGeneration())
			}
			// No heartbeat or capture workers access this registration in the
			// fixture. A fixed sentinel proves exact preservation without a
			// wall/capture-time heuristic.
			current.LastHeartbeat = -7
			current.PacketsReceived = 19
			before := p.hunterManager.GetAll("edge")[0]
			processedBefore := p.packetsReceived.Load()
			require.NoError(t, p.processBatchChecked(batch))
			require.Equal(t, before, p.hunterManager.GetAll("edge")[0], "processing is not current peer contact or registration-owned received packets")
			require.Equal(t, processedBefore+1, p.packetsReceived.Load(), "raw processor work is still accounted independently")
			require.Equal(t, 1, completed)
		})
	}
}

func TestDirectNetworkReceiptPrecedesDelayedProcessingAndFencesSuccessor(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "receipt-before-work", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	first, _, err := p.hunterManager.Register("edge", "first", nil, nil, huntermanager.ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	input := monitorModeDNSBatch(t)
	input.SourceID = "edge"
	wire, err := input.ToProtoBatchE()
	require.NoError(t, err)
	wire.Sequence = 1
	second := proto.Clone(wire).(*data.PacketBatch)
	second.Sequence = 2
	stream := &mockStreamPacketsServer{ctx: context.Background(), recvBatches: []*data.PacketBatch{wire, second}}
	// The handler's receipt boundary precedes wantsEventAnalysis in processing.
	// Hold that existing lock to delay work without delaying network admission.
	p.eventAnalysisMu.Lock()
	locked := true
	defer func() {
		if locked {
			p.eventAnalysisMu.Unlock()
		}
	}()
	done := make(chan error, 1)
	go func() { done <- p.StreamPackets(stream) }()
	require.Eventually(t, func() bool { return p.hunterManager.GetAll("edge")[0].PacketsReceived == 1 }, 5*time.Second, time.Millisecond)
	accepted := p.hunterManager.GetAll("edge")[0]
	require.EqualValues(t, 1, accepted.PacketsReceived, "registration-owned receipt occurs before the processing barrier")
	require.Zero(t, p.packetsReceived.Load(), "processor work has not passed the barrier")
	_, _, err = p.hunterManager.Register("edge", "successor", nil, nil, huntermanager.ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	before := p.hunterManager.GetAll("edge")[0]
	locked = false
	p.eventAnalysisMu.Unlock()
	select {
	case err := <-done:
		require.Equal(t, codes.FailedPrecondition, status.Code(err), "old stream's next batch cannot claim replacement ownership")
	case <-time.After(5 * time.Second):
		t.Fatal("packet handler did not retire after replacement")
	}
	require.Equal(t, before, p.hunterManager.GetAll("edge")[0], "delayed old work must not refresh/count the successor")
	require.EqualValues(t, 1, p.packetsReceived.Load(), "the previously accepted original still reaches processor work")
	require.EqualValues(t, 1, first.PacketsReceived)
	require.Len(t, stream.sentControls, 1)
	require.EqualValues(t, 1, stream.sentControls[0].AckSequence)
}

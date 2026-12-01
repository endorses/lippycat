//go:build hunter || all

package hunter

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/stretchr/testify/require"
)

func TestRawDestinationDecisionKeepsStorageFaultsSeparate(t *testing.T) {
	blocked := destinationaccess.State{Mode: destinationaccess.Blocked}
	for _, tc := range []struct {
		name   string
		state  packetspool.Status
		denied bool
		want   packetProductionDecision
	}{
		{name: "enabled", want: packetProductionAllowed},
		{name: "saved block", state: packetspool.Status{DestinationAccess: blocked}, want: packetProductionDestinationRefused},
		{name: "pending block", state: packetspool.Status{DestinationAccessPending: true}, want: packetProductionDestinationRefused},
		{name: "local denial", denied: true, want: packetProductionDestinationRefused},
		{name: "closed store behind block", state: packetspool.Status{Closed: true, DestinationAccess: blocked}, want: packetProductionUnavailable},
		{name: "uncertain store after local denial", state: packetspool.Status{DurabilityUncertain: true}, denied: true, want: packetProductionUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := new(hunterPacketDestinationAccess)
			owner.denied.Store(tc.denied)
			h := &Hunter{packetDestinationAccess: owner}
			require.Equal(t, tc.want, h.packetDestinationStateDecision(tc.state))
			require.Equal(t, tc.want == packetProductionAllowed, h.packetDestinationStateAllowed(tc.state))
			require.NoError(t, h.terminalError(), "inspecting a state snapshot does not latch a fault")
		})
	}
}

func TestRawDestinationRefusalCountsAtEachGateBeforeAssignment(t *testing.T) {
	cfg := packetspool.Config{
		Directory: filepath.Join(t.TempDir(), "raw"), SourceID: "edge",
		DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private,
	}
	require.NoError(t, packetspool.Initialize(cfg))
	spool, err := packetspool.Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	h := &Hunter{
		ctx: t.Context(), config: Config{HunterID: "edge", PreserveFragmentOriginals: true, OfflineFiles: []string{"source.pcap"}},
		packetSpool: spool, statsCollector: stats.New(), captureManager: huntercapture.New(huntercapture.Config{}, t.Context()),
		forwardingPayloadPool: payloadbudget.New(1024),
	}
	h.filterManager = filtering.New("edge", h.captureManager, h)
	h.statsCollector.EnableRawDestinationRefusalCounters()
	producer, err := h.newReliablePacketProducer()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, producer.CloseForShutdown()) })
	require.NoError(t, h.retainPacketBatch(terminalFaultBatch()))
	require.Zero(t, h.statsCollector.ToProto(0).GetRawDestinationRefusedPacketProducts())
	require.True(t, h.packetDestinationProductionAllowed())
	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	before := spool.Status()
	pending, err := spool.PendingLosses()
	require.NoError(t, err)
	selected := terminalFaultBatch().Packets[0]
	released := 0
	selected.ReleaseCaptureSelection = func() { released++ }
	require.ErrorIs(t, producer.PublishDetachedRetainedPacket(t.Context(), selected, nil), forwarding.ErrCaptureProvenance)
	require.Equal(t, 1, released)
	require.EqualValues(t, 1, h.statsCollector.ToProto(0).GetRawDestinationRefusedPacketProducts())
	require.Zero(t, h.forwardingPayloadPool.Snapshot().Bytes)

	require.NoError(t, h.retainPacketBatch(terminalFaultBatch()))
	require.EqualValues(t, 2, h.statsCollector.ToProto(0).GetRawDestinationRefusedPacketProducts())
	// Another product was already admitted when the block committed. Its
	// atomic spool refusal is independent of the earlier gate refusals.
	require.NoError(t, h.retainAdmittedPacketBatch(terminalFaultBatch()))
	got := h.statsCollector.ToProto(0)
	require.EqualValues(t, 3, got.GetRawDestinationRefusedPacketProducts())
	require.Zero(t, got.GetShutdownDiscardedPacketProducts())
	require.Zero(t, got.GetCaptureQueueRetiredPacketProducts())
	require.Zero(t, got.GetSelectedPacketProducts(), "selected-product telemetry starts after seal-time selection")
	require.Zero(t, got.GetPacketsDropped())
	require.Zero(t, got.GetPacketsForwarded())
	after := spool.Status()
	require.Equal(t, before.LastSequence, after.LastSequence)
	require.Equal(t, before.Identity, after.Identity)
	require.Equal(t, before.PendingRecords, after.PendingRecords)
	afterLosses, err := spool.PendingLosses()
	require.NoError(t, err)
	require.Equal(t, pending, afterLosses)
	require.NoError(t, h.terminalError())

	require.NoError(t, spool.Close())
	require.ErrorIs(t, h.retainPacketBatch(terminalFaultBatch()), packetspool.ErrClosed)
	got = h.statsCollector.ToProto(0)
	require.EqualValues(t, 3, got.GetRawDestinationRefusedPacketProducts())
	require.Zero(t, got.GetShutdownDiscardedPacketProducts())
}

func TestReliableProducerCountsSealedProductsAtShutdownBeforeAssignment(t *testing.T) {
	for _, cutoff := range []string{"drain deadline", "early abort"} {
		t.Run(cutoff, func(t *testing.T) {
			cfg := packetspool.Config{Directory: filepath.Join(t.TempDir(), "raw"), SourceID: "edge", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private}
			require.NoError(t, packetspool.Initialize(cfg))
			spool, err := packetspool.Open(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			clock := manualclock.New()
			coordinator, err := huntershutdown.New(huntershutdown.Limits{DrainTimeout: time.Second, Timeout: 2 * time.Second}, clock)
			require.NoError(t, err)
			t.Cleanup(coordinator.Complete)
			h := &Hunter{
				ctx: t.Context(), config: Config{HunterID: "edge", BatchSize: 8}, packetSpool: spool,
				statsCollector: stats.New(), captureManager: huntercapture.New(huntercapture.Config{}, t.Context()),
				forwardingPayloadPool: payloadbudget.New(1024),
			}
			h.shutdown.Store(&hunterShutdownState{coordinator: coordinator})
			h.filterManager = filtering.New("edge", h.captureManager, h)
			h.statsCollector.EnableRawDestinationRefusalCounters()
			producer, err := h.newReliablePacketProducer()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, producer.CloseForShutdown()) })

			coordinator.Stop()
			shutdownTestTimers(t, clock)
			clock.Advance(time.Second - time.Nanosecond)
			producer.AddPacketToBatch(terminalFaultBatch().Packets[0])
			producer.SendBatch()
			before := spool.Status()
			require.EqualValues(t, 1, before.PendingRecords)
			require.EqualValues(t, 1, before.LastSequence)

			current := true
			released := 0
			for i := range 3 {
				p := terminalFaultBatch().Packets[0]
				if i == 2 {
					p.CurrentCaptureSelection = func() bool { return current }
				}
				p.ReleaseCaptureSelection = func() {
					released++
					// All three selection decisions have been made. Close publication
					// here so the reliable sink itself observes the cutoff.
					if released == 1 {
						if cutoff == "early abort" {
							coordinator.Abort()
						} else {
							clock.Advance(time.Nanosecond)
						}
					}
				}
				producer.AddPacketToBatch(p)
			}
			require.Positive(t, h.forwardingPayloadPool.Snapshot().Bytes)
			if cutoff == "early abort" {
				// Shutdown takes precedence when the destination is also blocked.
				require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
			}
			current = false
			producer.SendBatch()
			producer.SendBatch()

			got := h.statsCollector.ToProto(0)
			require.EqualValues(t, 2, got.GetShutdownDiscardedPacketProducts())
			require.EqualValues(t, 1, got.GetSelectionRevalidationRejectedPacketProducts())
			require.EqualValues(t, 3, got.GetSelectedPacketProducts())
			require.EqualValues(t, 1, got.GetPacketsDropped())
			require.EqualValues(t, 1, got.GetBatchChannelDrops())
			require.Zero(t, got.GetRetirementDiscards())
			require.Zero(t, got.GetManagerRetirementDiscardedPacketProducts())
			require.Zero(t, got.GetRawDestinationRefusedPacketProducts())
			require.Equal(t, 3, released)
			require.Zero(t, h.forwardingPayloadPool.Snapshot().Bytes)
			after := spool.Status()
			require.Equal(t, before.Identity, after.Identity)
			require.Equal(t, before.LastSequence, after.LastSequence)
			require.Equal(t, before.PendingRecords, after.PendingRecords)
			losses, err := spool.PendingLosses()
			require.NoError(t, err)
			require.Empty(t, losses)
			require.NoError(t, h.terminalError())
		})
	}
}

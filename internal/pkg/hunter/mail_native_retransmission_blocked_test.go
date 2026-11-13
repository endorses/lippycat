//go:build hunter || all

package hunter

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestMailNativeConflictingOverlapOfBlockedPublishedOriginal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	collector := stats.New()
	buffer := capture.NewPacketBuffer(ctx, 64)
	entered := make(chan *pipeline.PacketBatch, 1)
	released := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(released) }) }
	published := make(chan *pipeline.PacketBatch, 64)
	manager := forwarding.New(forwarding.Config{HunterID: "native-shared", BatchSize: 1, BatchTimeout: time.Hour, RequireCaptureProvenance: true, CaptureAllowed: func(time.Time) bool { return true }, ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true }, InitialCapturePolicy: []byte("native-shared-lifetime"), BatchSink: func(batch *pipeline.PacketBatch) error {
		if len(batch.Packets) == 1 && batch.Packets[0].Source.LogicalSequence == 3 {
			entered <- batch
			<-released
		}
		published <- batch
		return nil
	}}, collector, mailForwardingBufferProvider{buffer}, ctx, nil)
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{nativeSharedSubjectRule("subject", "selected-*")}))
	h := &Hunter{config: Config{HunterID: "native-shared"}, packetProducer: manager, applicationFilter: af, statsCollector: collector}
	processor, err := email.NewEmailPacketProcessorChecked(ctx, h, nil, email.SMTPStreamFactoryConfig{})
	require.NoError(t, err)
	processed := make(chan struct{}, 64)
	manager.SetPacketProcessor(selectedMailPathProcessor{processor, processed})
	var workers sync.WaitGroup
	workers.Add(1)
	go manager.ForwardPackets(&workers)
	t.Cleanup(func() {
		unblock()
		cancel()
		workers.Wait()
		processor.Close()
		buffer.Close()
		require.NoError(t, manager.Close())
		af.Close()
	})
	owner := &nativeSharedMailHarness{buffer: buffer, processor: processor, manager: manager, batches: published, processed: processed, filter: af}
	originals, _ := nativeSharedMailOriginals(t, []string{"selected-a", "selected-b"})
	command := originals[3]
	conflict := nativeMailRetransmission(t, command, 0, len(command.Packet.TransportLayer().(*layers.TCP).Payload), true)
	originals = nativeMailInsertRetransmission(originals, 6, conflict)
	owner.feed(t, originals[:6])
	var admitted *pipeline.PacketBatch
	select {
	case admitted = <-entered:
	case <-time.After(time.Second):
		t.Fatal("A's original command did not enter the external producer sink")
	}
	require.Len(t, admitted.Packets, 1)
	require.Equal(t, originals[3].Packet.Data(), admitted.Packets[0].Data)
	// The parser committed A before selecting it. The command is in the blocked
	// external call, and A's captured approval is detached behind it in the
	// global publication frontier. Both raw leases remain charged; the shared
	// A/B body original is still unresolved.
	require.Eventually(t, func() bool { return processor.GetBufferStats().InFlightPackets == 2 }, time.Second, time.Millisecond)
	blocked := processor.GetBufferStats()
	require.Equal(t, 2, blocked.InFlightPackets)
	require.Positive(t, blocked.InFlightBytes)
	require.Positive(t, blocked.InFlightSelectionBytes)
	require.Greater(t, blocked.RetainedMetadataBytes, blocked.RetainedSessionBytes)
	require.Greater(t, blocked.RetainedBytes, blocked.RetainedSessionBytes)
	owner.feed(t, originals[6:7])
	require.Eventually(t, func() bool { return processor.GetBufferStats().AbortedSessions == 1 }, time.Second, time.Millisecond, "native preflight must compare the externally leased source after reader commit")
	aborted := processor.GetBufferStats()
	require.EqualValues(t, 1, aborted.RejectedPackets, "the conflicting observation was rejected before raw admission")
	require.Equal(t, blocked.LostPackets+uint64(blocked.TotalPackets-1)+1, aborted.LostPackets, "only the active external call is already admitted; count parked, queued and rejected incoming originals once")
	require.Equal(t, blocked.InFlightPackets, aborted.InFlightPackets)
	require.Equal(t, blocked.InFlightBytes, aborted.InFlightBytes, "abort must not free the external call's raw source")
	require.Equal(t, blocked.InFlightSelectionBytes, aborted.InFlightSelectionBytes)
	require.Greater(t, aborted.RetainedMetadataBytes, aborted.RetainedSessionBytes)
	require.Empty(t, published, "external publication remains blocked at a concrete sink barrier")
	owner.feed(t, originals[7:])
	closeStarted, closeDone := make(chan struct{}), make(chan struct{})
	go func() { close(closeStarted); processor.Close(); close(closeDone) }()
	<-closeStarted
	duringClose := processor.GetBufferStats()
	require.GreaterOrEqual(t, duringClose.InFlightPackets, 1, "close must retain the active external call even if it discards the parked successor")
	require.LessOrEqual(t, duringClose.InFlightPackets, blocked.InFlightPackets)
	require.GreaterOrEqual(t, duringClose.InFlightBytes, uint64(len(originals[3].Packet.Data())))
	require.Greater(t, duringClose.RetainedBytes, duringClose.RetainedSessionBytes)
	require.Greater(t, duringClose.RetainedMetadataBytes, duringClose.RetainedSessionBytes)
	// Returning the admitted sink call is the explicit lifetime boundary. Abort
	// cannot retract this batch; it only prevents subsequent contaminated work.
	unblock()
	select {
	case <-closeDone:
	case <-time.After(time.Second):
		t.Fatal("native close did not drain after external producer returned")
	}
	manager.SendBatch()
	var packets []*pipeline.PacketEnvelope
	for len(published) > 0 {
		packets = append(packets, (<-published).Packets...)
	}
	seen := assertNativeSharedOriginalFacts(t, originals, packets)
	require.Len(t, seen, 1)
	assertNativeMailRetransmissionSelection(t, seen[3], []string{"subject"}, false)
	final := processor.GetBufferStats()
	require.EqualValues(t, 1, final.AbortedSessions)
	require.Zero(t, final.InFlightPackets)
	require.Zero(t, final.InFlightBytes)
	require.Zero(t, final.InFlightSelectionBytes)
	require.Zero(t, final.RetainedBytes)
	require.Zero(t, final.RetainedSelectionBytes)
	require.Zero(t, final.RetainedMetadataBytes)
	require.Zero(t, final.ActiveBuffers)
}

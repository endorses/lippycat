//go:build (processor || tap || all) && li && linux

package processor

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/li/delivery"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestLICustodyCallbackCompositionRollsBackOnCaptureRefusal(t *testing.T) {
	p := &Processor{liStorage: &liStoragePreparation{}}
	// Keep the existing native pass active so a different pass must refuse.
	releaseNative, err := p.liStorage.captureCallbacks.admit("replay/original")
	require.NoError(t, err)
	owner := newRawConsumerOwner(nil)
	_, err = p.admitLICaptureCallback(&types.PacketDisplay{DeferredConsumerAdmission: owner.Admit, ReplayPass: 1, CaptureScope: "replay/foreign"})
	require.Error(t, err)
	require.True(t, owner.SealAndReady(), "failed composition must return its custody admission")
	releaseNative()
	require.NoError(t, p.liStorage.captureCallbacks.join(context.Background(), "replay/original"))
}

func TestLICustodyPendingResponseSnapshotJoinsOnCancellation(t *testing.T) {
	p, _, filters, streams := responseWaitProcessor(t, 1)
	t.Cleanup(p.cancel)
	released := make(chan struct{}, 1)
	var wakes atomic.Int32
	owner := newRawConsumerOwner(func() { wakes.Add(1); released <- struct{}{} })
	invite := responseWaitLeg("custody-pending-response", 1, time.Now().UTC())
	response := responseWaitTrying(invite)
	response.DeferredConsumerAdmission = owner.Admit
	before := p.getLIEncodingStats()
	raw := liTestSIPFrame(t, response.VoIPData.RawSIP, false)
	meta := response.VoIPData
	packet := &data.CapturedPacket{Data: raw, TimestampNs: response.Timestamp.UnixNano(), LinkType: uint32(layers.LinkTypeEthernet), CaptureLength: uint32(len(raw)), OriginalLength: uint32(len(raw)), MatchedFilterIds: filters, DirectMatchedFilterIds: filters,
		Metadata: &data.PacketMetadata{Protocol: "SIP", SrcIp: response.SrcIP, DstIp: response.DstIP, SrcPort: 5060, DstPort: 5060, Transport: "udp", Sip: &data.SIPMetadata{CallId: meta.CallID, ResponseCode: uint32(meta.Status), CseqMethod: meta.CSeqMethod, CseqNumber: meta.CSeqNumber, ViaBranch: meta.ViaBranch, FromUri: meta.From, ToUri: meta.To, FromTag: meta.FromTag, ToTag: meta.ToTag}}}
	batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: "ordinary-producer", ProducerSessionId: "session", CaptureEpoch: "epoch", Sequence: 1, Packets: []*data.CapturedPacket{packet}})
	require.NoError(t, err)
	batch.DeferredConsumerAdmission = owner.Admit
	p.processBatchLIPacket(batch, 0, packet, nil)
	require.Equal(t, 1, p.liStorage.correlation.Stats().PendingPackets)
	require.False(t, owner.SealAndReady(), "deferred response snapshot owns the original ordinary ingress")
	require.Zero(t, response.ReplayPass, "custody admission must not classify ordinary traffic as replay")
	require.Empty(t, response.CaptureScope)
	p.cancel()
	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Fatal("canceled LI snapshot leaked its custody lease")
	}
	require.True(t, owner.SealAndReady())
	require.EqualValues(t, 1, wakes.Load())
	require.Equal(t, before, p.getLIEncodingStats())
	select {
	case product := <-streams[0]:
		t.Fatalf("canceled response emitted product: %+v", product.Header)
	default:
	}
}

func TestLICustodyOrderingRetainsTransferredEntryAfterCallbackReturns(t *testing.T) {
	p, xid, filter, products := orderedLIProcessor(t, false)
	task, err := p.liManager.GetTaskDetails(xid)
	require.NoError(t, err)
	buffer := delivery.NewBudgetedCallAwareReorderBuffer(func(entry delivery.ReorderEntry) { p.emitOrderedX3(xid, task.ActivationGeneration, entry) }, time.Hour, liReorderBudget, recordBufferedX3Discard)
	require.NotNil(t, buffer)
	buffer.SetWorkerGroup(liReorderWorkers)
	liReorderBuffers.Store(liOrderedBufferKey(xid, task.ActivationGeneration), buffer)
	// An earlier observation establishes RTP order; the newly retiring producer
	// owns the later gap entry without changing the logical call or task.
	p.processLIPacketWithProvenance(orderedRTP(10, 42, "earlier-producer"), nil, []string{filter})
	for _, stream := range products {
		receiveProduct(t, stream)
	}
	owner := newRawConsumerOwner(nil)
	callback, err := owner.Admit()
	require.NoError(t, err)
	require.False(t, owner.SealAndReady())
	packet := orderedRTP(12, 42, "retiring-producer")
	packet.DeferredConsumerAdmission = owner.Admit
	p.processLIPacketWithProvenance(packet, nil, []string{filter})
	callback()
	require.False(t, owner.SealAndReady(), "callback completion does not settle its accepted reorder child")
	buffer.Stop()
	buffer.Wait()
	require.True(t, owner.SealAndReady())
	for _, stream := range products {
		receiveProduct(t, stream)
	}
	require.Zero(t, packet.ReplayPass)
	require.Empty(t, packet.CaptureScope)
}

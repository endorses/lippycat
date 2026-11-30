//go:build all

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type filePassSender struct {
	data.DataService_StreamPacketsClient
	batches  chan *data.PacketBatch
	finished chan struct{}
}

func (*filePassSender) CloseSend() error                 { return nil }
func (*filePassSender) OfflineProvenanceVersion() uint32 { return packetwire.OfflineProvenanceVersion }
func (*filePassSender) PacketViewProfile() uint32        { return packetwire.OriginalPacketViewProfile }
func (s *filePassSender) Send(batch *data.PacketBatch) error {
	s.batches <- batch
	return nil
}
func (s *filePassSender) FinishReplaySend(context.Context) error {
	close(s.finished)
	return nil
}

func TestFiniteBestEffortHunterProducerReadsAndSealsRealFile(t *testing.T) {
	records := finiteNTPPackets(t)
	input := filepath.Join(t.TempDir(), "best-effort.pcap")
	path, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(path)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	physical := []time.Time{time.Unix(70, 33).UTC(), time.Unix(60, 12).UTC()}
	for i, record := range records {
		ci := record.Packet.Metadata().CaptureInfo
		ci.Timestamp = physical[i]
		require.NoError(t, writer.WritePacket(ci, record.Packet.Data()))
	}
	require.NoError(t, path.Close())
	_, certificate, key, _ := rawIntegrationCertificate(t)
	h, err := New(Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:55555", OfflineFiles: []string{input},
		TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, NoFilterPolicy: "allow",
		BatchSize: 1, BatchQueueSize: 1, BufferSize: 2})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	h.ctx, h.cancel = ctx, cancel
	t.Cleanup(func() {
		cancel()
		h.captureManager.Stop()
		h.wg.Wait()
		require.NoError(t, h.Close())
	})
	require.NotNil(t, h.bestEffortReplay)
	require.Nil(t, h.packetSpool)
	h.captureManager.SetOriginalRecordHandler(h.statsCollector.IncrementCaptured)
	require.NoError(t, h.captureManager.PrepareBuffer())
	require.NoError(t, h.startPacketProducer())
	producer := h.packetProducerForCallback()
	require.NotNil(t, producer)
	identity, err := h.bestEffortReplayOffer()()
	require.NoError(t, err)
	require.NotEmpty(t, identity.ProducerSessionID)
	require.NotEmpty(t, identity.CaptureEpoch)
	stream := &filePassSender{batches: make(chan *data.PacketBatch, len(records)), finished: make(chan struct{})}
	sender, err := h.CreateForwardingManagerChecked(ctx, stream)
	require.NoError(t, err)
	t.Cleanup(func() { cancel(); sender.Wait(); require.NoError(t, sender.Close()) })
	require.NotSame(t, producer, sender)
	sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
	sender.ReleaseAdmission()
	require.NoError(t, h.startCaptureAfterPolicy())
	require.Eventually(t, func() bool { return len(h.batchQueue) == 1 }, time.Second, time.Millisecond)
	require.Empty(t, stream.batches)
	require.False(t, h.bestEffortReplay.queue.Incomplete())
	sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
	require.NoError(t, h.captureManager.Completion().Wait(ctx))
	select {
	case <-producer.ProductionDone():
	case <-ctx.Done():
		t.Fatal("file producer did not join")
	}
	require.NoError(t, producer.FreezeFinitePass(ctx))
	require.NoError(t, sender.FinishReplayDelivery(ctx))
	select {
	case <-stream.finished:
	default:
		t.Fatal("sender did not confirm EOF")
	}
	require.Len(t, stream.batches, len(records))
	for i, original := range records {
		batch := <-stream.batches
		require.EqualValues(t, i+1, batch.Sequence)
		require.Len(t, batch.Packets, 1)
		wire := batch.Packets[0]
		facts, err := packetwire.ValidateOfflinePacketProvenance(wire)
		require.NoError(t, err)
		require.Equal(t, original.Packet.Data(), wire.Data)
		require.Equal(t, physical[i], facts.Packet.OriginalCapture.Timestamp)
		require.Equal(t, h.captureManager.ActiveCaptureEpoch(), wire.OfflineProvenance.CaptureEpoch)
		require.NotEqual(t, identity.CaptureEpoch, wire.OfflineProvenance.CaptureEpoch)
	}
	require.EqualValues(t, len(records), h.statsCollector.GetCaptured())
	require.Zero(t, h.GetStatsCollector().GetDropped())
	require.Zero(t, h.ForwardingPayloadSnapshot().Bytes)
}

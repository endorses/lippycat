//go:build all

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/testutil/radiusfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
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
	replayTwoPacketFile(t, finiteNTPPackets(t), [2]time.Time{time.Unix(70, 33).UTC(), time.Unix(60, 12).UTC()}, Config{NoFilterPolicy: "allow"}, nil)
}

func TestFiniteBestEffortRADIUSRetainsRequestAndResponseEvidence(t *testing.T) {
	file, err := os.Open(filepath.Join(radiusfixture.Write(t), "acceptance.pcap"))
	require.NoError(t, err)
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	var records []capture.PacketInfo
	for range 2 {
		raw, info, err := reader.ReadPacketData()
		require.NoError(t, err)
		packet := gopacket.NewPacket(raw, reader.LinkType(), gopacket.Default)
		packet.Metadata().CaptureInfo = info
		records = append(records, capture.PacketInfo{Packet: packet, LinkType: reader.LinkType()})
	}
	require.NoError(t, file.Close())
	rules := []*management.Filter{{Id: "radius-user", Enabled: true, Revision: 1,
		Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "alice@example.test"}}
	wire := replayTwoPacketFile(t, records, [2]time.Time{records[0].Packet.Metadata().Timestamp, records[1].Packet.Metadata().Timestamp}, Config{RADIUSOnly: true, NoFilterPolicy: "deny"}, rules)
	request, response := wire[0].GetRadius(), wire[1].GetRadius()
	require.Equal(t, string(radius.AssociationRequest), request.GetAssociationStatus())
	require.Len(t, request.GetDirect(), 1)
	require.Len(t, request.Direct[0].GetCriteria(), 1)
	require.Equal(t, "radius-user", request.Direct[0].Criteria[0].GetFilterId())
	require.Equal(t, string(radius.AssociationUnique), response.GetAssociationStatus())
	require.Len(t, response.GetInherited(), 1)
	require.True(t, proto.Equal(request.Direct[0], response.Inherited[0]))
	require.True(t, proto.Equal(request.RequestInstanceId, response.RequestInstanceId))
}

func replayTwoPacketFile(t *testing.T, records []capture.PacketInfo, physical [2]time.Time, config Config, rules []*management.Filter) []*data.CapturedPacket {
	t.Helper()
	require.Len(t, records, 2)
	input := filepath.Join(t.TempDir(), "best-effort.pcap")
	path, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(path)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, record := range records {
		ci := record.Packet.Metadata().CaptureInfo
		ci.Timestamp = physical[i]
		require.NoError(t, writer.WritePacket(ci, record.Packet.Data()))
	}
	require.NoError(t, path.Close())
	_, certificate, key, _ := rawIntegrationCertificate(t)
	config.HunterID, config.ProcessorAddr, config.OfflineFiles = "edge", "127.0.0.1:55555", []string{input}
	config.TLSEnabled, config.TLSCAFile, config.TLSCertFile, config.TLSKeyFile = true, certificate, certificate, key
	config.BatchSize, config.BatchQueueSize, config.BufferSize = 1, 1, 2
	h, err := New(config)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	h.ctx, h.cancel = ctx, cancel
	t.Cleanup(func() {
		cancel()
		h.captureManager.Stop()
		h.wg.Wait()
		require.NoError(t, h.Close())
	})
	if len(rules) != 0 {
		filter, err := NewApplicationFilter(nil)
		require.NoError(t, err)
		t.Cleanup(filter.Close)
		h.applicationFilter = filter
		require.NoError(t, filter.SetSourceID(config.HunterID))
		filter.SetNoFilterPolicy(NoFilterPolicy(config.NoFilterPolicy))
		h.filterManager.SetApplicationFilterUpdater(filter)
		require.NoError(t, h.filterManager.SetInitialFilters(rules))
	}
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
	var packets []*data.CapturedPacket
	for i, original := range records {
		batch := <-stream.batches
		require.EqualValues(t, i+1, batch.Sequence)
		require.Len(t, batch.Packets, 1)
		wire := batch.Packets[0]
		packets = append(packets, wire)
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
	return packets
}

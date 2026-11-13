//go:build processor || tap || all

package processor

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestBPFFilterBatchPreservesImmutableIdentityAndFutureFacts(t *testing.T) {
	filter, err := NewBPFFilter("udp")
	require.NoError(t, err)
	first := &data.CapturedPacket{Data: []byte{1, 2, 3}, Metadata: &data.PacketMetadata{Transport: "UDP"}, OfflineProvenance: &data.OfflinePacketProvenance{Version: 1, InputFile: "capture.pcapng", CaptureEpoch: "physical-file-pass"}}
	skipped := &data.CapturedPacket{Data: []byte{4}, Metadata: &data.PacketMetadata{Transport: "TCP"}}
	last := &data.CapturedPacket{Data: []byte{5, 6}, Metadata: &data.PacketMetadata{Transport: "UDP"}}
	batch := &data.PacketBatch{
		HunterId: "origin", ProducerSessionId: "session", CaptureEpoch: "transport-epoch", Sequence: 7, TimestampNs: 123,
		SignedCapturePolicy: []byte("original-policy-proof"), LearnedEvidenceVersions: []uint32{1, 7}, Stats: &data.BatchStats{TotalCaptured: 19},
		MonitorEventAnalysis: data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_SERVER_PROVIDED, Packets: []*data.CapturedPacket{first, skipped, last},
	}
	unknown := protowire.AppendBytes(protowire.AppendTag(nil, 100, protowire.BytesType), []byte("future-profile-facts"))
	batch.ProtoReflect().SetUnknown(unknown)
	original := proto.Clone(batch)
	filtered := filter.FilterBatch(batch)
	require.NotSame(t, batch, filtered)
	require.Equal(t, []*data.CapturedPacket{first, last}, filtered.Packets)
	require.Same(t, first, filtered.Packets[0], "packet metadata and sidecar remain borrowed immutable facts")
	require.Same(t, last, filtered.Packets[1])
	require.Same(t, &first.Data[0], &filtered.Packets[0].Data[0], "filtering retains the existing raw payload owner")
	require.Same(t, first.OfflineProvenance, filtered.Packets[0].OfflineProvenance)
	require.Same(t, batch.Stats, filtered.Stats)
	require.Equal(t, batch.ProtoReflect().GetUnknown(), filtered.ProtoReflect().GetUnknown())
	expected := proto.Clone(batch).(*data.PacketBatch)
	expected.Packets = []*data.CapturedPacket{proto.Clone(first).(*data.CapturedPacket), proto.Clone(last).(*data.CapturedPacket)}
	require.True(t, proto.Equal(expected, filtered), "every batch field survives except the selected packet list")
	require.True(t, proto.Equal(original, batch))
	// The projection owns its list even though it borrows each packet. A caller
	// replacing list entries cannot overwrite the original batch's packet list.
	filtered.Packets[0] = nil
	require.Same(t, first, batch.Packets[0])
	require.Same(t, skipped, batch.Packets[1])
	require.True(t, proto.Equal(original, batch))
}

func TestBPFFilterBatchLegacyEmptyAndNoFilterBehavior(t *testing.T) {
	filter, err := NewBPFFilter("udp")
	require.NoError(t, err)
	batch := &data.PacketBatch{HunterId: "origin", Packets: []*data.CapturedPacket{{Metadata: &data.PacketMetadata{Transport: "TCP"}}}}
	require.Nil(t, filter.FilterBatch(batch))
	require.Nil(t, filter.FilterBatch(nil))
	var none *BPFFilter
	require.Same(t, batch, none.FilterBatch(batch))
}

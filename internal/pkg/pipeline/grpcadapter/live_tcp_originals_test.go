package grpcadapter

import (
	"bytes"
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func liveTCPBatch(t *testing.T) (*pipeline.PacketBatch, []byte, []byte) {
	t.Helper()
	batch, second, first := finiteTCPBatch(t)
	e := batch.Packets[0]
	scope, err := observationscope.New(observationscope.Facts{
		NodeID: batch.Source.NodeID, CaptureEpoch: "activation", InterfaceName: "eth0", LiveHandleIndexKnown: true,
	})
	require.NoError(t, err)
	e.Source = pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, NodeID: batch.Source.NodeID, InterfaceName: "eth0", ObservationScope: scope}
	e.LiveTCPProvenance = &packetview.LiveTCPProvenance{CaptureEpoch: scope.CaptureEpoch(), PolicyGeneration: 7, CompletionOrdinal: 5}
	return batch, second, first
}

func TestLiveTCPOriginalsRoundTripKeepsCaptureOrderAndExactTime(t *testing.T) {
	batch, second, first := liveTCPBatch(t)
	e := batch.Packets[0]
	// Distinct transport/capture identities and a time outside UnixNano's
	// representable interval remain exact. The completing sequence arrived first.
	at := time.Date(2390, time.February, 18, 19, 20, 21, 4321, time.UTC)
	e.CaptureTime = at
	for i, original := range e.TCPOriginals {
		info := original.CaptureInfo()
		info.Timestamp = at.Add(time.Duration(i) * time.Nanosecond)
		record, err := packetview.NewOriginalRecord(original.Data(), original.LinkType(), info, original.Recipe())
		require.NoError(t, err)
		e.TCPOriginals[i] = record
	}
	batch.SignedCapturePolicy = []byte("opaque shared capture snapshot")
	ordinary := &pipeline.PacketEnvelope{Data: []byte{1, 2, 3}, LinkType: layers.LinkTypeEthernet, CaptureLength: 3, OriginalLength: 3}
	batch.Packets = append(batch.Packets, ordinary)

	wire, err := ToPacketBatchWithLiveTCPOriginals(batch)
	require.NoError(t, err)
	require.Equal(t, batch.SignedCapturePolicy, wire.SignedCapturePolicy)
	require.Zero(t, wire.Packets[0].TimestampNs)
	require.Nil(t, wire.Packets[0].OfflineProvenance)
	require.Nil(t, wire.Packets[1].LiveTcpOriginals)
	group := wire.Packets[0].LiveTcpOriginals
	require.Equal(t, second, group.Records[0].Data)
	require.Equal(t, first, group.Records[1].Data)
	beforeVerification := proto.CloneOf(wire)
	require.NoError(t, VerifyPacketBatchWithLiveTCPOriginals(wire))
	require.True(t, proto.Equal(beforeVerification, wire), "transit verification preserves the wire batch")
	decoded, err := FromPacketBatchWithLiveTCPOriginals(wire)
	require.NoError(t, err)
	recovered := decoded.Packets[0]
	require.Equal(t, *e.LiveTCPProvenance, *recovered.LiveTCPProvenance)
	require.Equal(t, e.Data, recovered.Data)
	require.Equal(t, batch.Source.CaptureEpoch, recovered.Source.CaptureEpoch)
	require.Equal(t, "activation", recovered.Source.ObservationScope.CaptureEpoch())
	require.Equal(t, observationscope.IPv4, recovered.Source.ObservationScope.IPVersion())
	handle, known := recovered.Source.ObservationScope.LiveHandleIndex()
	require.True(t, known)
	require.Zero(t, handle)
	require.Equal(t, at, recovered.CaptureTime)
	require.Equal(t, []uint64{5, 6}, recovered.TCPOriginalOrdinals)
	require.Equal(t, second, recovered.TCPOriginals[0].Data())
	require.Equal(t, first, recovered.TCPOriginals[1].Data())
	require.Equal(t, at, recovered.TCPOriginals[0].CaptureInfo().Timestamp)
	require.Equal(t, ordinary.Data, decoded.Packets[1].Data)
	legacy, err := ToPacketBatchWithLogicalView(decoded)
	require.NoError(t, err)
	require.False(t, packetwire.HasLiveTCPOriginals(legacy))
	require.Zero(t, legacy.Packets[0].TimestampNs)
	require.Equal(t, at, recovered.CaptureTime)
	require.Empty(t, wire.Packets[0].Metadata.Transport, "received annotation stays detached")
	require.Empty(t, wire.Packets[0].Metadata.SrcIp)
	annotation := legacy.Packets[0].Metadata
	require.Equal(t, "TCP", annotation.Transport)
	require.Equal(t, "SIP", annotation.Protocol)
	require.Equal(t, "192.0.2.1", annotation.SrcIp)
	require.Equal(t, "192.0.2.2", annotation.DstIp)
	require.EqualValues(t, 5060, annotation.SrcPort)
	require.EqualValues(t, 5060, annotation.DstPort)
	group.Records[0].Data[0]++
	require.Equal(t, second, recovered.TCPOriginals[0].Data())
	require.Equal(t, second, e.TCPOriginals[0].Data())
}

func TestLiveTCPOriginalsRejectMalformedOrForgedGroups(t *testing.T) {
	batch, _, _ := liveTCPBatch(t)
	wire, err := ToPacketBatchWithLiveTCPOriginals(batch)
	require.NoError(t, err)
	for _, test := range []struct {
		name   string
		mutate func(*data.PacketBatch)
	}{
		{"future version", func(b *data.PacketBatch) { b.Packets[0].LiveTcpOriginals.Version++ }},
		{"zero policy generation", func(b *data.PacketBatch) { b.Packets[0].LiveTcpOriginals.PolicyGeneration = 0 }},
		{"absent epoch", func(b *data.PacketBatch) { b.Packets[0].LiveTcpOriginals.CaptureEpoch = "" }},
		{"ordered physical timestamps replace the completion", func(b *data.PacketBatch) {
			p := b.Packets[0]
			p.LiveTcpOriginals.CompletionOrdinal = 6
			at := p.LiveTcpOriginals.Records[1].Capture.Timestamp
			p.TimestampNs = time.Unix(at.Seconds, int64(at.Nanoseconds)).UnixNano()
		}},
		{"legacy timestamp contradiction", func(b *data.PacketBatch) { b.Packets[0].TimestampNs++ }},
		{"wrong directional tuple", func(b *data.PacketBatch) {
			b.Packets[0].LiveTcpOriginals.Records[1].Data = finiteTCPFrame(t, math.MaxUint32-10, 5061, finiteTCPMessage[:30])
		}},
		{"different SIP bytes", func(b *data.PacketBatch) {
			b.Packets[0].LiveTcpOriginals.Records[1].Data = finiteTCPFrame(t, math.MaxUint32-10, 5060, "X"+finiteTCPMessage[1:30])
		}},
		{"different SIP attribution", func(b *data.PacketBatch) { b.Packets[0].Metadata.Sip.CallId = "forged" }},
		{"different SIP source claim", func(b *data.PacketBatch) { b.Packets[0].Metadata.SrcIp = "192.0.2.7" }},
		{"different SIP transport claim", func(b *data.PacketBatch) { b.Packets[0].Metadata.Transport = "UDP" }},
		{"duplicate ordinal", func(b *data.PacketBatch) { b.Packets[0].LiveTcpOriginals.Records[1].PhysicalOrdinal = 5 }},
		{"unavailable timestamp", func(b *data.PacketBatch) { b.Packets[0].LiveTcpOriginals.Records[1].Capture.Timestamp = nil }},
		{"different interface index", func(b *data.PacketBatch) { b.Packets[0].LiveTcpOriginals.Records[1].Capture.InterfaceIndex = 99 }},
		{"unmarked observation domain", func(b *data.PacketBatch) { b.Packets[0].ObservationDomain = 1 }},
		{"unsigned inherited selection", func(b *data.PacketBatch) { b.Packets[0].InheritedMatchedFilterIds = []string{"inherited"} }},
		{"signed packet selection", func(b *data.PacketBatch) { b.Packets[0].CaptureSelectionProof = []byte{1} }},
		{"learned offer", func(b *data.PacketBatch) { b.LearnedEvidenceVersions = []uint32{1} }},
		{"finite TCP collision", func(b *data.PacketBatch) { b.Packets[0].OfflineTcpOriginals = &data.OfflineTCPOriginals{} }},
		{"live datagram collision", func(b *data.PacketBatch) { b.Packets[0].LiveFragmentOriginals = &data.LiveFragmentOriginals{} }},
		{"file profile in another packet", func(b *data.PacketBatch) {
			b.Packets = append(b.Packets, &data.CapturedPacket{OfflineProvenance: &data.OfflinePacketProvenance{}})
		}},
		{"shadow field", func(b *data.PacketBatch) {
			b.Packets[0].ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, packetwire.LiveTCPOriginalsFieldNumber, protowire.BytesType), nil))
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			in := proto.CloneOf(wire)
			test.mutate(in)
			require.Error(t, VerifyPacketBatchWithLiveTCPOriginals(in))
			got, err := FromPacketBatchWithLiveTCPOriginals(in)
			require.Error(t, err)
			require.Nil(t, got)
		})
	}
}

func TestLiveTCPOriginalsRefusedBeforeOtherProfilesAndProjectionIsExplicit(t *testing.T) {
	batch, _, _ := liveTCPBatch(t)
	wire, err := ToPacketBatchWithLiveTCPOriginals(batch)
	require.NoError(t, err)
	_, err = ToPacketBatch(batch)
	require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
	_, err = ToPacketBatchWithOfflineProvenance(batch)
	require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
	_, err = ToPacketBatchWithLiveFragmentOriginals(batch)
	require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
	legacy, err := ToPacketBatchWithLogicalView(batch)
	require.NoError(t, err)
	require.False(t, packetwire.HasLiveTCPOriginals(legacy))
	require.Equal(t, batch.Packets[0].Data, legacy.Packets[0].Data)

	_, err = FromPacketBatch(wire)
	require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
	_, err = FromPacketBatchWithLiveFragmentOriginals(wire)
	require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
	_, err = FromPacketBatchWithOfflineTCPOriginals(wire)
	require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
	require.ErrorIs(t, packetwire.ValidateDurablePacketBatchHeaders(wire, 1, 1, 1), packetwire.ErrLiveTCPOriginalsUnsupported)
	require.ErrorIs(t, packetwire.ValidateDurablePacketBatch(wire, 1, 1, 1), packetwire.ErrLiveTCPOriginalsUnsupported)

	// A malformed inner payload still fails at the disallowed raw field header,
	// before a legacy/durable reader attempts to allocate or decode its records.
	member := protowire.AppendTag(nil, packetwire.LiveTCPOriginalsFieldNumber, protowire.BytesType)
	member = protowire.AppendBytes(member, []byte{0xff})
	raw := protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), member)
	require.ErrorIs(t, packetwire.RejectOfflineProvenanceBatchWire(raw), packetwire.ErrLiveTCPOriginalsUnsupported)
	require.ErrorIs(t, packetwire.RejectOfflineProvenanceBatchReader(bytes.NewReader(raw), int64(len(raw))), packetwire.ErrLiveTCPOriginalsUnsupported)
	require.ErrorIs(t, packetwire.ValidateDurablePacketBatchWire(raw, 1, 1, 1), packetwire.ErrLiveTCPOriginalsUnsupported)
}

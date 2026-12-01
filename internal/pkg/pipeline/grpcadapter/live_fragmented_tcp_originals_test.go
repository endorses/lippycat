package grpcadapter_test

import (
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func useLiveTCPFixtureScope(t *testing.T, batch *pipeline.PacketBatch, completion uint64) {
	t.Helper()
	const iface, handle = 7, 3
	e := batch.Packets[0]
	scope, err := observationscope.New(observationscope.Facts{
		NodeID: batch.Source.NodeID, CaptureEpoch: "physical-activation", InterfaceName: "eth0",
		InterfaceIndex: iface, InterfaceIndexKnown: true, LiveHandleIndex: handle, LiveHandleIndexKnown: true,
	})
	require.NoError(t, err)
	e.Source = pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, NodeID: batch.Source.NodeID, InterfaceName: "eth0", InterfaceIndex: iface, ObservationScope: scope}
	e.LiveTCPProvenance = &packetview.LiveTCPProvenance{CaptureEpoch: scope.CaptureEpoch(), PolicyGeneration: 8, HandleIndex: handle, CompletionOrdinal: completion}
	for i, original := range e.TCPOriginals {
		ci := original.CaptureInfo()
		ci.InterfaceIndex = iface
		record, err := packetview.NewOriginalRecord(original.Data(), original.LinkType(), ci, original.Recipe())
		require.NoError(t, err)
		e.TCPOriginals[i] = record
	}
}

func TestDirectLiveTCPOriginalsRoundTripMixedFragments(t *testing.T) {
	for _, family := range []struct {
		name string
		ip   uint8
	}{{name: "IPv4", ip: observationscope.IPv4}, {name: "IPv6", ip: observationscope.IPv6}} {
		t.Run(family.name, func(t *testing.T) {
			batch := finiteFragmentedTCPBatch(t, family.ip == observationscope.IPv6)
			useLiveTCPFixtureScope(t, batch, 2)
			const version = packetwire.LiveTCPFragmentOriginalsVersion
			wire, err := grpcadapter.ToPacketBatchWithLiveTCPOriginalsForVersion(batch, version)
			require.NoError(t, err)
			group := wire.Packets[0].LiveTcpOriginals
			require.Equal(t, version, group.Version)
			require.Equal(t, proto.Uint64(4), group.Records[0].FragmentCompletionOrdinal)
			require.Equal(t, proto.Uint64(2), group.Records[1].FragmentCompletionOrdinal)
			require.Nil(t, group.Records[3].FragmentCompletionOrdinal)
			before := proto.CloneOf(wire)
			require.NoError(t, grpcadapter.VerifyPacketBatchWithLiveTCPOriginalsForVersion(wire, version))
			decoded, err := grpcadapter.FromPacketBatchWithLiveTCPOriginalsForVersion(wire, version)
			require.NoError(t, err)
			require.True(t, proto.Equal(before, wire))
			packet := decoded.Packets[0]
			original := batch.Packets[0]
			require.Equal(t, original.LiveTCPProvenance, packet.LiveTCPProvenance)
			require.Equal(t, original.Data, packet.Data)
			require.Equal(t, original.CaptureTime, packet.CaptureTime)
			require.Equal(t, original.TCPOriginalOrdinals, packet.TCPOriginalOrdinals)
			require.Equal(t, original.TCPOriginalFragmentCompletions, packet.TCPOriginalFragmentCompletions)
			require.Equal(t, batch.Source.CaptureEpoch, packet.Source.CaptureEpoch)
			require.Equal(t, "physical-activation", packet.Source.ObservationScope.CaptureEpoch())
			require.Equal(t, family.ip, packet.Source.ObservationScope.IPVersion())
			handle, known := packet.Source.ObservationScope.LiveHandleIndex()
			require.True(t, known)
			require.EqualValues(t, 3, handle)
			require.Len(t, packet.TCPOriginals, len(original.TCPOriginals))
			for i, want := range original.TCPOriginals {
				require.Equal(t, want.CaptureInfo(), packet.TCPOriginals[i].CaptureInfo())
				require.Equal(t, want.Data(), packet.TCPOriginals[i].Data())
			}
			group.Records[0].Data[0] ^= 0xff
			require.Equal(t, original.TCPOriginals[0].Data(), packet.TCPOriginals[0].Data())
		})
	}
}

func TestDirectLiveTCPOriginalsRejectChangedFragmentEvidence(t *testing.T) {
	const version = packetwire.LiveTCPFragmentOriginalsVersion
	batch := finiteFragmentedTCPBatch(t, false)
	useLiveTCPFixtureScope(t, batch, 2)
	wire, err := grpcadapter.ToPacketBatchWithLiveTCPOriginalsForVersion(batch, version)
	require.NoError(t, err)
	require.Error(t, grpcadapter.VerifyPacketBatchWithLiveTCPOriginals(wire))
	_, err = grpcadapter.FromPacketBatchWithLiveTCPOriginals(wire)
	require.Error(t, err)
	_, err = grpcadapter.ToPacketBatchWithLiveTCPOriginals(batch)
	require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
	for _, tc := range []struct {
		name   string
		mutate func(*data.CapturedPacket)
	}{
		{"another datagram completes the message", func(p *data.CapturedPacket) {
			p.LiveTcpOriginals.CompletionOrdinal = 4
			at := p.LiveTcpOriginals.Records[4].Capture.Timestamp
			p.TimestampNs = time.Unix(at.Seconds, int64(at.Nanoseconds)).UnixNano()
		}},
		{"fragment belongs to another group", func(p *data.CapturedPacket) {
			p.LiveTcpOriginals.Records[0].FragmentCompletionOrdinal = proto.Uint64(2)
		}},
		{"fragment's interface differs", func(p *data.CapturedPacket) { p.LiveTcpOriginals.Records[0].Capture.InterfaceIndex++ }},
		{"unrepresentable physical PCAP time", func(p *data.CapturedPacket) {
			p.LiveTcpOriginals.Records[0].Capture.Timestamp.Seconds = math.MaxUint32 + 1
		}},
		{"unavailable physical capture time", func(p *data.CapturedPacket) { p.LiveTcpOriginals.Records[0].Capture.Timestamp = nil }},
		{"truncated frame", func(p *data.CapturedPacket) { p.LiveTcpOriginals.Records[0].Capture.OriginalLength++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := proto.CloneOf(wire)
			tc.mutate(changed.Packets[0])
			require.Error(t, grpcadapter.VerifyPacketBatchWithLiveTCPOriginalsForVersion(changed, version))
			_, err := grpcadapter.FromPacketBatchWithLiveTCPOriginalsForVersion(changed, version)
			require.Error(t, err)
		})
	}
	batch.Packets[0].LiveTCPProvenance.HandleIndex++
	_, err = grpcadapter.ToPacketBatchWithLiveTCPOriginalsForVersion(batch, version)
	require.ErrorContains(t, err, "capture handle")
}

func TestDirectLiveTCPOriginalsKnownZeroAndLegacyDurableFence(t *testing.T) {
	logical := eventfixture.TCPFragmentFixtureWholeFrame(t, true, 0, 100, fragmentedTCPReplayMessage())
	atomic := atomicIPv6TCPFrame(logical)
	batch := finiteTCPBatchFromFrames(t, [][]byte{atomic}, []packetview.TCPFragmentCompletion{{Known: true}}, logical, 0)
	useLiveTCPFixtureScope(t, batch, 0)
	const version = packetwire.LiveTCPFragmentOriginalsVersion
	wire, err := grpcadapter.ToPacketBatchWithLiveTCPOriginalsForVersion(batch, version)
	require.NoError(t, err)
	require.Equal(t, proto.Uint64(0), wire.Packets[0].LiveTcpOriginals.Records[0].FragmentCompletionOrdinal)
	decoded, err := grpcadapter.FromPacketBatchWithLiveTCPOriginalsForVersion(wire, version)
	require.NoError(t, err)
	require.Equal(t, atomic, decoded.Packets[0].TCPOriginals[0].Data())
	require.Equal(t, []packetview.TCPFragmentCompletion{{Known: true}}, decoded.Packets[0].TCPOriginalFragmentCompletions)
	const legacy = packetwire.LiveTCPOriginalsVersion
	for _, groupVersion := range []uint32{version, legacy} {
		candidate := proto.CloneOf(wire)
		candidate.Packets[0].LiveTcpOriginals.Version = groupVersion
		raw, err := proto.Marshal(candidate)
		require.NoError(t, err)
		require.ErrorIs(t, packetwire.ValidateDurablePacketBatchWireWithOriginals(raw, 0, 0, 0, 0, legacy), packetwire.ErrLiveTCPOriginalsUnsupported)
		require.Error(t, packetwire.ValidateDurablePacketBatchHeadersWithOriginals(candidate, 0, 0, 0, 0, legacy))
	}
	// An ordinary v2 group also remains separate from the durable v1 profile.
	native := finiteTCPBatchFromFrames(t, [][]byte{logical}, nil, logical, 0)
	useLiveTCPFixtureScope(t, native, 0)
	ordinary, err := grpcadapter.ToPacketBatchWithLiveTCPOriginalsForVersion(native, version)
	require.NoError(t, err)
	require.Nil(t, ordinary.Packets[0].LiveTcpOriginals.Records[0].FragmentCompletionOrdinal)
	raw, err := proto.Marshal(ordinary)
	require.NoError(t, err)
	require.ErrorIs(t, packetwire.ValidateDurablePacketBatchWireWithOriginals(raw, 0, 0, 0, 0, legacy), packetwire.ErrLiveTCPOriginalsUnsupported)
	ordinary.Packets[0].LiveTcpOriginals.Version = legacy
	raw, err = proto.Marshal(ordinary)
	require.NoError(t, err)
	require.NoError(t, packetwire.ValidateDurablePacketBatchWireWithOriginals(raw, 0, 0, 0, 0, legacy))
}

package packetwire

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestConsumerCaptureExactTimes(t *testing.T) {
	for name, at := range map[string]time.Time{"epoch": time.Unix(0, 0), "go-zero": {}, "wide": time.Date(2500, 2, 3, 4, 5, 6, 7, time.UTC)} {
		t.Run(name, func(t *testing.T) {
			value, packet := offlineCodecFixture(t, at)
			before := proto.Clone(packet)
			got, err := PacketAnalysisTime(packet)
			require.NoError(t, err)
			require.True(t, at.Equal(got))
			ci, err := PacketOutputCaptureInfo(packet)
			require.NoError(t, err)
			require.True(t, at.Equal(ci.Timestamp))
			require.Equal(t, value.Packet.OriginalCapture.CaptureLength, ci.CaptureLength)
			require.Equal(t, value.Packet.OriginalCapture.Length, ci.Length)
			require.Equal(t, value.Packet.OriginalCapture.InterfaceIndex, ci.InterfaceIndex)
			require.True(t, proto.Equal(before, packet))
		})
	}
}

func TestConsumerCaptureMissingTimePreservesPhysicalFacts(t *testing.T) {
	value, packet := offlineCodecFixture(t, time.Time{})
	value.Packet.Context.TimestampMissing = true
	value.Packet.EffectiveCapture.Timestamp = time.Unix(20, 17).UTC()
	value.ObservationTime = time.Unix(30, 0).UTC()
	var err error
	packet.OfflineProvenance, err = OfflineProvenanceToProto(value)
	require.NoError(t, err)
	before := proto.Clone(packet)
	ci, err := PacketOutputCaptureInfo(packet)
	require.NoError(t, err)
	require.True(t, ci.Timestamp.Equal(value.Packet.EffectiveCapture.Timestamp))
	require.Equal(t, value.Packet.OriginalCapture.Length, ci.Length)
	require.Equal(t, value.Packet.OriginalCapture.InterfaceIndex, ci.InterfaceIndex)
	at, err := PacketAnalysisTime(packet)
	require.NoError(t, err)
	require.True(t, at.Equal(ci.Timestamp))
	_, known, err := PacketOriginalTimestamp(packet)
	require.NoError(t, err)
	require.False(t, known)
	require.True(t, proto.Equal(before, packet))
}

func TestConsumerCaptureRepresentationProjection(t *testing.T) {
	value, packet := offlineCodecFixture(t, time.Unix(10, 0).UTC())
	value.Packet.Derived = true
	value.Packet.EffectiveCapture.Timestamp = time.Unix(20, 0).UTC()
	value.ObservationTime = time.Unix(30, 0).UTC()
	value.Packet.EffectiveCapture.Length = len(packet.Data)
	value.Packet.EffectiveCapture.InterfaceIndex = 5
	value.Packet.EffectiveLinkType = layers.LinkTypeIPv4
	var err error
	packet.OfflineProvenance, err = OfflineProvenanceToProto(value)
	require.NoError(t, err)
	ci, err := PacketOutputCaptureInfo(packet)
	require.NoError(t, err)
	require.Equal(t, value.Packet.OriginalCapture, ci)
	at, err := PacketAnalysisTime(packet)
	require.NoError(t, err)
	require.True(t, value.Packet.EffectiveCapture.Timestamp.Equal(at))

	value.Representation = OfflineDerivedRepresentative
	packet.OfflineProvenance, err = OfflineProvenanceToProto(value)
	require.NoError(t, err)
	packet.TimestampNs = OfflineLegacyTimestamp(value.Packet.EffectiveCapture.Timestamp)
	packet.OriginalLength = uint32(value.Packet.EffectiveCapture.Length)
	packet.InterfaceIndex = uint32(value.Packet.EffectiveCapture.InterfaceIndex)
	packet.LinkType = uint32(value.Packet.EffectiveLinkType)
	ci, err = PacketOutputCaptureInfo(packet)
	require.NoError(t, err)
	require.Equal(t, value.Packet.EffectiveCapture, ci)
}

func TestConsumerCaptureRefusesMalformedFactsAndShadow(t *testing.T) {
	_, base := offlineCodecFixture(t, time.Unix(10, 0))
	for name, mutate := range map[string]func(*data.CapturedPacket){
		"header":         func(p *data.CapturedPacket) { p.OriginalLength++ },
		"effective time": func(p *data.CapturedPacket) { p.OfflineProvenance.EffectiveCapture.Timestamp = nil },
		"shadow": func(p *data.CapturedPacket) {
			p.ProtoReflect().SetUnknown(protowire.AppendTag(nil, OfflineProvenanceFieldNumber, protowire.BytesType))
		},
		"legacy shadow": func(p *data.CapturedPacket) {
			p.OfflineProvenance = nil
			p.ProtoReflect().SetUnknown(protowire.AppendTag(nil, OfflineProvenanceFieldNumber, protowire.BytesType))
		},
	} {
		t.Run(name, func(t *testing.T) {
			packet := proto.Clone(base).(*data.CapturedPacket)
			mutate(packet)
			_, err := PacketAnalysisTime(packet)
			require.Error(t, err)
			_, err = PacketOutputCaptureInfo(packet)
			require.Error(t, err)
		})
	}
	_, err := PacketAnalysisTime(nil)
	require.Error(t, err)
	_, err = PacketOutputCaptureInfo(nil)
	require.Error(t, err)
}

func TestConsumerCaptureLegacyZeroRemainsEpoch(t *testing.T) {
	packet := &data.CapturedPacket{CaptureLength: 3, OriginalLength: 5, InterfaceIndex: 2}
	at, err := PacketAnalysisTime(packet)
	require.NoError(t, err)
	require.True(t, at.Equal(time.Unix(0, 0)))
	ci, err := PacketOutputCaptureInfo(packet)
	require.NoError(t, err)
	require.True(t, ci.Timestamp.Equal(at))
	require.Equal(t, 3, ci.CaptureLength)
	require.Equal(t, 5, ci.Length)
	require.Equal(t, 2, ci.InterfaceIndex)
}

func TestPacketOutputPCAPInfoRefusesMalformedLiveNULLRecipe(t *testing.T) {
	recipe := &data.PacketViewRecipe{}
	packet := &data.CapturedPacket{LinkType: uint32(layers.LinkTypeNull), PacketViewRecipe: recipe}
	_, exact, err := PacketOutputPCAPInfo(packet)
	require.Error(t, err)
	require.False(t, exact)
	recipe.Version = 1
	recipe.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 7, protowire.VarintType), 1))
	_, exact, err = PacketOutputPCAPInfo(packet)
	require.Error(t, err)
	require.False(t, exact)
}

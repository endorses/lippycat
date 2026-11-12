package packetwire

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func offlineCodecFixture(t *testing.T, at time.Time) (OfflineProvenance, *data.CapturedPacket) {
	t.Helper()
	raw := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2}
	ci := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw) + 10, InterfaceIndex: 3}
	value := OfflineProvenance{CaptureEpoch: "native-epoch", ObservationTime: at, ObservationTimeKnown: true, Representation: OfflineOriginal, Packet: offline.PacketProvenance{
		Context:    offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureByteOrder(2), SectionID: 2, InterfaceID: 3, LinkType: uint32(layers.LinkTypeRaw), Snaplen: 65535, TimestampResolutionBase: 2, TimestampResolutionExponent: 10, TimestampOffset: -42},
		SourcePath: "duplicate.pcapng", SourceIndex: 4, PhysicalOrdinal: 17, LogicalSequence: 11, OriginalCapture: ci, EffectiveCapture: ci, OriginalLinkType: layers.LinkTypeRaw, EffectiveLinkType: layers.LinkTypeRaw}}
	sidecar, err := OfflineProvenanceToProto(value)
	require.NoError(t, err)
	packet := &data.CapturedPacket{Data: raw, TimestampNs: OfflineLegacyTimestamp(at), CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length), InterfaceIndex: 3, LinkType: uint32(layers.LinkTypeRaw), OfflineProvenance: sidecar}
	return value, packet
}

func TestOfflineProvenanceExactTimesAndIdentity(t *testing.T) {
	for name, at := range map[string]time.Time{"epoch": time.Unix(0, 0).UTC(), "go-zero": {}, "negative": time.Unix(-2, 123).UTC(), "year-zero": time.Date(0, 1, 1, 0, 0, 0, 7, time.UTC), "wide": time.Date(2500, 2, 3, 4, 5, 6, 987654321, time.UTC)} {
		t.Run(name, func(t *testing.T) {
			expected, packet := offlineCodecFixture(t, at)
			encoded, err := proto.Marshal(packet)
			require.NoError(t, err)
			var copy data.CapturedPacket
			require.NoError(t, proto.Unmarshal(encoded, &copy))
			decoded, got, err := AnalysisPacketWithOfflineProvenance(&copy)
			require.NoError(t, err)
			require.Equal(t, expected.Packet.Context, got.Packet.Context)
			require.Equal(t, expected.Packet.SourceIndex, got.Packet.SourceIndex)
			require.Equal(t, expected.Packet.PhysicalOrdinal, got.Packet.PhysicalOrdinal)
			require.Equal(t, expected.Packet.LogicalSequence, got.Packet.LogicalSequence)
			require.Equal(t, expected.Packet.SourcePath, got.Packet.SourcePath)
			require.Equal(t, expected.CaptureEpoch, got.CaptureEpoch)
			require.True(t, decoded.Metadata().Timestamp.Equal(at))
			require.Equal(t, expected.Packet.EffectiveCapture.Length, decoded.Metadata().Length)
			for _, access := range []func(*data.CapturedPacket) (time.Time, bool, error){PacketOriginalTimestamp, PacketEffectiveTimestamp, PacketObservationTimestamp} {
				gotAt, known, err := access(&copy)
				require.NoError(t, err)
				require.True(t, known)
				require.True(t, at.Equal(gotAt))
			}
			require.ErrorIs(t, RejectOfflineProvenancePacket(&copy), ErrOfflineProvenanceUnsupported)
			_, err = AnalysisPacket(&copy)
			require.ErrorIs(t, err, ErrOfflineProvenanceUnsupported)
		})
	}
}

func TestOfflineProvenanceMissingPhysicalAndBackwardEffective(t *testing.T) {
	value, packet := offlineCodecFixture(t, time.Time{})
	value.Packet.Context.TimestampMissing = true
	value.Packet.EffectiveCapture.Timestamp = time.Unix(10, 0).UTC()
	value.ObservationTime = time.Unix(20, 0).UTC()
	sidecar, err := OfflineProvenanceToProto(value)
	require.NoError(t, err)
	packet.OfflineProvenance = sidecar
	packet.TimestampNs = 0 // physical record is untimed; effective retention time is not substituted.
	_, got, err := AnalysisPacketWithOfflineProvenance(packet)
	require.NoError(t, err)
	require.True(t, got.Packet.OriginalCapture.Timestamp.IsZero())
	at, known, err := PacketOriginalTimestamp(packet)
	require.NoError(t, err)
	require.False(t, known)
	require.True(t, at.IsZero())
	at, known, err = PacketEffectiveTimestamp(packet)
	require.NoError(t, err)
	require.True(t, known)
	require.True(t, at.Equal(value.Packet.EffectiveCapture.Timestamp))
	at, known, err = PacketObservationTimestamp(packet)
	require.NoError(t, err)
	require.True(t, known)
	require.True(t, at.Equal(value.ObservationTime))
	value.ObservationTimeKnown = false
	value.CaptureEpoch = ""
	sidecar, err = OfflineProvenanceToProto(value)
	require.NoError(t, err)
	got, err = OfflineProvenanceFromProto(sidecar)
	require.NoError(t, err)
	require.False(t, got.ObservationTimeKnown)
	require.Empty(t, got.CaptureEpoch)
}

func TestOfflineProvenanceClosedValidation(t *testing.T) {
	_, base := offlineCodecFixture(t, time.Unix(1, 2).UTC())
	cases := map[string]func(*data.OfflinePacketProvenance){
		"version":         func(p *data.OfflinePacketProvenance) { p.Version++ },
		"unknown":         func(p *data.OfflinePacketProvenance) { p.ProtoReflect().SetUnknown([]byte{0x78, 0}) },
		"context unknown": func(p *data.OfflinePacketProvenance) { p.Context.ProtoReflect().SetUnknown([]byte{0x78, 0}) },
		"capture unknown": func(p *data.OfflinePacketProvenance) { p.EffectiveCapture.ProtoReflect().SetUnknown([]byte{0x78, 0}) },
		"time unknown": func(p *data.OfflinePacketProvenance) {
			p.EffectiveCapture.Timestamp.ProtoReflect().SetUnknown([]byte{0x78, 0})
		},
		"nanos":               func(p *data.OfflinePacketProvenance) { p.EffectiveCapture.Timestamp.Nanoseconds = 1e9 },
		"format":              func(p *data.OfflinePacketProvenance) { p.Context.Format = 0 },
		"byte order":          func(p *data.OfflinePacketProvenance) { p.Context.ByteOrder = 0 },
		"resolution":          func(p *data.OfflinePacketProvenance) { p.Context.TimestampResolutionExponent = 64 },
		"classic context":     func(p *data.OfflinePacketProvenance) { p.Context.Format = uint32(offline.CaptureFormatPCAP) },
		"missing with time":   func(p *data.OfflinePacketProvenance) { p.Context.TimestampMissing = true },
		"effective missing":   func(p *data.OfflinePacketProvenance) { p.EffectiveCapture.Timestamp = nil },
		"original missing":    func(p *data.OfflinePacketProvenance) { p.OriginalCapture.Timestamp = nil },
		"physical interface":  func(p *data.OfflinePacketProvenance) { p.OriginalCapture.InterfaceIndex++ },
		"effective interface": func(p *data.OfflinePacketProvenance) { p.EffectiveCapture.InterfaceIndex++ },
		"snaplen":             func(p *data.OfflinePacketProvenance) { p.Context.Snaplen = 1 },
		"link":                func(p *data.OfflinePacketProvenance) { p.Context.LinkType++ },
		"highwater":           func(p *data.OfflinePacketProvenance) { p.ObservationTime.Seconds-- },
		"representation":      func(p *data.OfflinePacketProvenance) { p.Representation = 0 },
		"false derived":       func(p *data.OfflinePacketProvenance) { p.Representation = uint32(OfflineDerivedRepresentative) },
		"length":              func(p *data.OfflinePacketProvenance) { p.EffectiveCapture.OriginalLength++ },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := proto.Clone(base.OfflineProvenance).(*data.OfflinePacketProvenance)
			mutate(p)
			_, err := OfflineProvenanceFromProto(p)
			require.Error(t, err)
		})
	}
}

func TestOfflineProvenanceHeaderValidationAndAccessors(t *testing.T) {
	_, base := offlineCodecFixture(t, time.Unix(1, 2).UTC())
	cases := map[string]func(*data.CapturedPacket){
		"timestamp": func(p *data.CapturedPacket) { p.TimestampNs++ },
		"length":    func(p *data.CapturedPacket) { p.OriginalLength++ },
		"capture":   func(p *data.CapturedPacket) { p.CaptureLength++ },
		"bytes":     func(p *data.CapturedPacket) { p.Data = p.Data[:1] },
		"interface": func(p *data.CapturedPacket) { p.InterfaceIndex++ },
		"link":      func(p *data.CapturedPacket) { p.LinkType++ },
		"shadow tag": func(p *data.CapturedPacket) {
			p.ProtoReflect().SetUnknown(protowire.AppendTag(nil, 19, protowire.VarintType))
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := proto.Clone(base).(*data.CapturedPacket)
			mutate(p)
			_, err := ValidateOfflinePacketProvenance(p)
			require.Error(t, err)
			for _, access := range []func(*data.CapturedPacket) (time.Time, bool, error){PacketOriginalTimestamp, PacketEffectiveTimestamp, PacketObservationTimestamp} {
				_, _, err := access(p)
				require.Error(t, err)
			}
		})
	}
	legacy := &data.CapturedPacket{}
	_, known, err := PacketOriginalTimestamp(legacy)
	require.NoError(t, err)
	require.False(t, known)
	legacy.TimestampNs = -1
	at, known, err := PacketEffectiveTimestamp(legacy)
	require.NoError(t, err)
	require.True(t, known)
	require.True(t, at.Equal(time.Unix(0, -1)))
}

func TestOfflineProvenanceRefusalIsAtomicForEveryWireKind(t *testing.T) {
	for _, kind := range []protowire.Type{protowire.VarintType, protowire.Fixed32Type, protowire.Fixed64Type, protowire.BytesType, protowire.StartGroupType, protowire.EndGroupType} {
		t.Run(kindName(kind), func(t *testing.T) {
			raw := protowire.AppendTag(nil, 19, kind) // deliberately omit value: reject presence before parsing.
			p := &data.CapturedPacket{}
			p.ProtoReflect().SetUnknown(raw)
			before := append([]byte(nil), raw...)
			require.ErrorIs(t, RejectOfflineProvenancePacket(p), ErrOfflineProvenanceUnsupported)
			batchRaw := protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), raw)
			require.ErrorIs(t, RejectOfflineProvenanceBatchWire(batchRaw), ErrOfflineProvenanceUnsupported)
			batch := &data.PacketBatch{Packets: []*data.CapturedPacket{p}}
			for _, profile := range []uint32{0, 1} {
				require.ErrorIs(t, ValidateBatchPacketViews(batch, profile), ErrOfflineProvenanceUnsupported)
			}
			require.Equal(t, before, []byte(p.ProtoReflect().GetUnknown()))
			batch = &data.PacketBatch{}
			batch.ProtoReflect().SetUnknown(batchRaw)
			require.ErrorIs(t, RejectOfflineProvenanceBatch(batch), ErrOfflineProvenanceUnsupported)
		})
	}
	empty := &data.CapturedPacket{OfflineProvenance: &data.OfflinePacketProvenance{}}
	require.ErrorIs(t, RejectOfflineProvenancePacket(empty), ErrOfflineProvenanceUnsupported)
	_, err := AnalysisCapturedPacket(empty)
	require.ErrorIs(t, err, ErrOfflineProvenanceUnsupported)
	for _, raw := range [][]byte{{0x80}, {0x22, 0xff}, {0x08}} {
		require.Error(t, RejectOfflineProvenanceBatchWire(raw))
	}
}
func kindName(kind protowire.Type) string { return string(rune('0' + kind)) }

func TestOfflineDerivedRepresentationDoesNotClaimSingleOriginal(t *testing.T) {
	value, packet := offlineCodecFixture(t, time.Unix(1, 0))
	value.Packet.Derived = true
	value.Representation = OfflineDerivedRepresentative
	value.Packet.OriginalCapture.CaptureLength = 10
	value.Packet.OriginalCapture.Length = 12
	value.Packet.OriginalCapture.Timestamp = time.Unix(0, 0)
	sidecar, err := OfflineProvenanceToProto(value)
	require.NoError(t, err)
	packet.OfflineProvenance = sidecar
	got, err := ValidateOfflinePacketProvenance(packet)
	require.NoError(t, err)
	require.Equal(t, OfflineDerivedRepresentative, got.Representation)
	packet.PacketViewRecipe = &data.PacketViewRecipe{Version: 1}
	_, err = ValidateOfflinePacketProvenance(packet)
	require.Error(t, err)
	// A truthful physical original may be marked Derived when it also supplies a recipe.
	value.Representation = OfflineOriginal
	value.Packet.OriginalCapture = value.Packet.EffectiveCapture
	sidecar, err = OfflineProvenanceToProto(value)
	require.NoError(t, err)
	packet.OfflineProvenance = sidecar
	_, err = ValidateOfflinePacketProvenance(packet)
	require.NoError(t, err)
}

func TestOfflineProvenanceStreamingFence(t *testing.T) {
	_, packet := offlineCodecFixture(t, time.Unix(1, 0))
	raw, err := proto.Marshal(&data.PacketBatch{Packets: []*data.CapturedPacket{packet}})
	require.NoError(t, err)
	require.ErrorIs(t, RejectOfflineProvenanceBatchReader(bytes.NewReader(raw), int64(len(raw))), ErrOfflineProvenanceUnsupported)
	packet.OfflineProvenance = nil
	packet.Data = make([]byte, 10000) // scanner skips payload using fixed scratch.
	raw, err = proto.Marshal(&data.PacketBatch{Packets: []*data.CapturedPacket{packet}})
	require.NoError(t, err)
	require.NoError(t, RejectOfflineProvenanceBatchReader(bytes.NewReader(raw), int64(len(raw))))
	require.Error(t, RejectOfflineProvenanceBatchReader(bytes.NewReader(raw[:len(raw)-1]), int64(len(raw))))
	require.Error(t, RejectOfflineProvenanceBatchReader(bytes.NewReader(raw), -1))
	require.Error(t, RejectOfflineProvenanceBatchReader(nil, 0))
	for _, kind := range []protowire.Type{protowire.VarintType, protowire.Fixed32Type, protowire.Fixed64Type, protowire.BytesType, protowire.StartGroupType, protowire.EndGroupType} {
		child := protowire.AppendTag(nil, 19, kind)
		raw := protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), child)
		require.ErrorIs(t, RejectOfflineProvenanceBatchReader(bytes.NewReader(raw), int64(len(raw))), ErrOfflineProvenanceUnsupported)
	}
	for _, raw := range [][]byte{{0x80}, {0x22, 0xff}, {0x08}, {0x0b}, {0x00}, {0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}} {
		require.Error(t, RejectOfflineProvenanceBatchReader(bytes.NewReader(raw), int64(len(raw))))
	}
	// The fence stops at the unknown tag, even if the opaque sidecar bytes are
	// unavailable or malicious; it never asks the source for those bytes.
	child := protowire.AppendTag(nil, 19, protowire.BytesType)
	prefix := protowire.AppendVarint(protowire.AppendTag(nil, 4, protowire.BytesType), uint64(len(child)+100))
	header := append(prefix, child...)
	require.ErrorIs(t, RejectOfflineProvenanceBatchReader(io.MultiReader(bytes.NewReader(header), alwaysFailReader{}), int64(len(header)+100)), ErrOfflineProvenanceUnsupported)
}

type alwaysFailReader struct{}

func (alwaysFailReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestOfflineOriginalRecipePreservesBothCaptureAxes(t *testing.T) {
	value, packet := offlineCodecFixture(t, time.Date(2500, 1, 1, 0, 0, 0, 3, time.UTC))
	ethernet := func(payload []byte, protocol layers.IPProtocol) []byte {
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv6}
		ip := &layers.IPv6{Version: 6, NextHeader: protocol, HopLimit: 64, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
		buf := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, eth, ip, gopacket.Payload(payload)))
		return buf.Bytes()
	}
	tcp := make([]byte, 20)
	tcp[12] = 5 << 4
	inner := ethernet(tcp, layers.IPProtocolTCP)
	udpVXLAN := make([]byte, 16+len(inner))
	binary.BigEndian.PutUint16(udpVXLAN[2:4], 4789)
	binary.BigEndian.PutUint16(udpVXLAN[4:6], uint16(len(udpVXLAN)))
	udpVXLAN[8] = 8
	copy(udpVXLAN[16:], inner)
	outer := ethernet(udpVXLAN, layers.IPProtocolUDP)
	value.Packet.Derived = true
	value.Packet.Context.LinkType = uint32(layers.LinkTypeEthernet)
	value.Packet.OriginalLinkType = layers.LinkTypeEthernet
	value.Packet.EffectiveLinkType = layers.LinkTypeEthernet
	value.Packet.OriginalCapture.CaptureLength = len(outer)
	value.Packet.OriginalCapture.Length = len(outer)
	value.Packet.EffectiveCapture.CaptureLength = len(inner)
	value.Packet.EffectiveCapture.Length = len(inner)
	sidecar, err := OfflineProvenanceToProto(value)
	require.NoError(t, err)
	recipe, err := RecipeToProto(packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN}}})
	require.NoError(t, err)
	packet.Data = outer
	packet.LinkType = uint32(layers.LinkTypeEthernet)
	packet.CaptureLength = uint32(len(outer))
	packet.OriginalLength = uint32(len(outer))
	packet.PacketViewRecipe = recipe
	packet.OfflineProvenance = sidecar
	decoded, got, err := AnalysisPacketWithOfflineProvenance(packet)
	require.NoError(t, err)
	require.Equal(t, inner, decoded.Data())
	require.Equal(t, outer, packet.Data)
	require.Equal(t, len(outer), got.Packet.OriginalCapture.CaptureLength)
	require.Equal(t, len(inner), got.Packet.EffectiveCapture.CaptureLength)
	require.NotNil(t, got.Packet.ViewRecipe)
	packet.OfflineProvenance.EffectiveCapture.OriginalLength++
	_, err = ValidateOfflinePacketProvenance(packet)
	require.Error(t, err)
}

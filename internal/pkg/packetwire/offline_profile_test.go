package packetwire

import (
	"bytes"
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func profileBytes(number protowire.Number, value []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, number, protowire.BytesType), value)
}

func profileVarint(number protowire.Number, value uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, number, protowire.VarintType), value)
}

func profileSidecarWire(value []byte) []byte {
	return profileBytes(4, profileBytes(19, value))
}

func TestOfflineProfileValidationSeparatesFramingFromSemantics(t *testing.T) {
	for _, at := range []time.Time{time.Time{}, time.Unix(0, 0), time.Unix(-42, 1), time.Date(2500, 1, 1, 0, 0, 0, 1, time.UTC)} {
		_, packet := offlineCodecFixture(t, at)
		batch := &data.PacketBatch{Packets: []*data.CapturedPacket{packet, proto.Clone(packet).(*data.CapturedPacket)}}
		raw, err := proto.Marshal(batch)
		require.NoError(t, err)
		require.NoError(t, ValidateOfflineProvenanceBatchWire(raw, 1))
		require.NoError(t, ValidateOfflineProvenanceBatch(batch, 1))
		require.ErrorIs(t, ValidateOfflineProvenanceBatchWire(raw, 0), ErrOfflineProvenanceUnsupported)
		require.ErrorIs(t, ValidateOfflineProvenanceBatch(batch, 0), ErrOfflineProvenanceUnsupported)
		packet.OfflineProvenance.OriginalCapture.Timestamp.Nanoseconds = 1_000_000_000
		raw, err = proto.Marshal(batch)
		require.NoError(t, err)
		// Framing does not decode or replace owner-provided semantic bounds.
		require.NoError(t, ValidateOfflineProvenanceBatchWire(raw, 1))
		require.Error(t, ValidateOfflineProvenanceBatch(batch, 1))
	}
	for _, version := range []uint32{2, math.MaxUint32} {
		require.Error(t, ValidateOfflineProvenanceBatchWire(nil, version))
		require.Error(t, ValidateOfflineProvenanceBatch(nil, version))
	}
	require.NoError(t, ValidateOfflineProvenanceBatch(nil, 1))
	require.NoError(t, ValidateOfflineProvenanceBatchWire(nil, 1))
}

func TestOfflineProfileWireClosedMessages(t *testing.T) {
	// Every known field is singular, including default-valued scalars and empty
	// messages. Exercise each fixed descendant rather than only the top sidecar.
	for _, message := range []struct {
		name   string
		wrap   func([]byte) []byte
		fields []protowire.Type
	}{
		{"sidecar", func(b []byte) []byte { return b }, []protowire.Type{0, 2, 0, 0, 0, 2, 2, 2, 0, 2, 0, 2, 0, 0}},
		{"context", func(b []byte) []byte { return profileBytes(7, b) }, []protowire.Type{0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		{"original", func(b []byte) []byte { return profileBytes(8, b) }, []protowire.Type{2, 0, 0, 0}},
		{"effective", func(b []byte) []byte { return profileBytes(10, b) }, []protowire.Type{2, 0, 0, 0}},
		{"original-time", func(b []byte) []byte { return profileBytes(8, profileBytes(1, b)) }, []protowire.Type{0, 0}},
		{"effective-time", func(b []byte) []byte { return profileBytes(10, profileBytes(1, b)) }, []protowire.Type{0, 0}},
		{"observation-time", func(b []byte) []byte { return profileBytes(12, b) }, []protowire.Type{0, 0}},
	} {
		t.Run(message.name, func(t *testing.T) {
			for i, kind := range message.fields {
				number := protowire.Number(i + 1)
				field := profileVarint(number, 0)
				wrong := profileBytes(number, nil)
				if kind == protowire.BytesType {
					field, wrong = wrong, field
				}
				require.NoError(t, ValidateOfflineProvenanceBatchWire(profileSidecarWire(message.wrap(field)), 1), "field %d", number)
				require.Error(t, ValidateOfflineProvenanceBatchWire(profileSidecarWire(message.wrap(append(field, field...))), 1), "duplicate field %d", number)
				require.Error(t, ValidateOfflineProvenanceBatchWire(profileSidecarWire(message.wrap(wrong)), 1), "wire kind field %d", number)
			}
			require.Error(t, ValidateOfflineProvenanceBatchWire(profileSidecarWire(message.wrap(profileVarint(protowire.Number(len(message.fields)+1), 0))), 1))
		})
	}
}

func TestOfflineProfileWireRejectsAmbiguousEncodings(t *testing.T) {
	cases := map[string][]byte{
		"duplicate sidecar":           profileBytes(4, append(profileBytes(19, nil), profileBytes(19, nil)...)),
		"packet wrong kind":           profileVarint(4, 0),
		"sidecar wrong kind":          profileBytes(4, profileVarint(19, 0)),
		"sidecar noncanonical tag":    profileBytes(4, []byte{0x9a, 0x81, 0, 0}),
		"sidecar noncanonical length": profileBytes(4, []byte{0x9a, 1, 0x80, 0}),
		"scalar noncanonical":         profileSidecarWire([]byte{8, 0x81, 0}),
		"field tag noncanonical":      profileSidecarWire([]byte{0x88, 0, 1}),
		"nested length noncanonical":  profileSidecarWire([]byte{0x3a, 0x80, 0}),
		"uint32 overflow":             profileSidecarWire(profileVarint(1, uint64(math.MaxUint32)+1)),
		"context uint32 overflow":     profileSidecarWire(profileBytes(7, profileVarint(3, uint64(math.MaxUint32)+1))),
		"time uint32 overflow":        profileSidecarWire(profileBytes(12, profileVarint(2, uint64(math.MaxUint32)+1))),
		"invalid bool":                profileSidecarWire(profileVarint(13, 2)),
		"invalid context bool":        profileSidecarWire(profileBytes(7, profileVarint(10, 2))),
		"overflow varint":             profileSidecarWire(append([]byte{8}, []byte{255, 255, 255, 255, 255, 255, 255, 255, 255, 2}...)),
		"sidecar group":               profileSidecarWire([]byte{0x3b, 0x3c}),
		"outer group":                 []byte{0x2b, 0x2c},
		"invalid string":              profileSidecarWire(profileBytes(2, []byte{255})),
		"truncated sidecar":           profileBytes(4, []byte{0x9a, 1, 10}),
		"truncated scalar":            profileSidecarWire([]byte{8, 0x80}),
		"invalid zero tag":            profileSidecarWire([]byte{0, 0}),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) { require.Error(t, ValidateOfflineProvenanceBatchWire(raw, 1)) })
	}
	// Signed int64 negative values use canonical ten-byte varints.
	require.NoError(t, ValidateOfflineProvenanceBatchWire(profileSidecarWire(profileBytes(12, profileVarint(1, math.MaxUint64))), 1))
}

func TestOfflineProfileWireSkipsOpaqueCompatiblePayloads(t *testing.T) {
	// Invalid message-like bytes outside the sidecar remain opaque, including
	// packet data and unknown length-delimited extensions. No packet decoding or
	// payload-sized allocation takes place in this preflight.
	opaque := make([]byte, 1<<20)
	for i := range opaque {
		opaque[i] = 255
	}
	packet := append(profileBytes(1, opaque), profileBytes(100, opaque)...)
	packet = append(packet, profileBytes(19, nil)...)
	raw := append(profileBytes(4, packet), profileBytes(100, opaque)...)
	original := bytes.Clone(raw)
	require.NoError(t, ValidateOfflineProvenanceBatchWire(raw, 1))
	require.Equal(t, original, raw)
}

func TestOfflineProfileTypedRejectsUnknownShadows(t *testing.T) {
	for _, shadow := range []struct {
		name string
		set  func(*data.PacketBatch, []byte)
		num  protowire.Number
	}{
		{"packet", func(b *data.PacketBatch, raw []byte) { b.ProtoReflect().SetUnknown(raw) }, 4},
		{"sidecar", func(b *data.PacketBatch, raw []byte) { b.Packets[0].ProtoReflect().SetUnknown(raw) }, 19},
	} {
		t.Run(shadow.name, func(t *testing.T) {
			for _, raw := range [][]byte{profileBytes(shadow.num, nil), profileVarint(shadow.num, 0)} {
				_, packet := offlineCodecFixture(t, time.Unix(1, 0))
				batch := &data.PacketBatch{Packets: []*data.CapturedPacket{packet}}
				shadow.set(batch, raw)
				require.Error(t, ValidateOfflineProvenanceBatchHeaders(batch, 1))
				require.Error(t, ValidateOfflineProvenanceBatch(batch, 1))
			}
		})
	}
	_, packet := offlineCodecFixture(t, time.Unix(1, 0))
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{packet}}
	batch.ProtoReflect().SetUnknown(profileBytes(100, []byte{255}))
	packet.ProtoReflect().SetUnknown(profileVarint(100, 7))
	require.NoError(t, ValidateOfflineProvenanceBatch(batch, 1))
}

func TestOfflineProfileHeadersDeferPayloadDecodeAndRecipeApplication(t *testing.T) {
	_, packet := offlineCodecFixture(t, time.Unix(1, 0))
	packet.OfflineProvenance.Derived = true
	// This is a valid recipe schema, but the raw IPv4 fixture has no VXLAN
	// encapsulation. Only the bounded full validation may inspect those bytes.
	packet.PacketViewRecipe = &data.PacketViewRecipe{Version: 1, Steps: []*data.PacketViewStep{{Kind: data.PacketViewStep_VXLAN_EXTRACT}}}
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{packet}}
	original := proto.Clone(batch)
	require.NoError(t, ValidateOfflineProvenanceBatchHeaders(batch, 1))
	require.ErrorContains(t, ValidateOfflineProvenanceBatch(batch, 1), "apply packet view recipe")
	require.True(t, proto.Equal(original, batch))

	packet.PacketViewRecipe = nil
	packet.OfflineProvenance.Derived = false
	// The header stage borrows even an oversized packet. No gopacket product or
	// payload-sized copy is allocated before the owner's encoded-size decision.
	packet.Data = make([]byte, 1<<20)
	packet.CaptureLength, packet.OriginalLength = uint32(len(packet.Data)), uint32(len(packet.Data))
	packet.OfflineProvenance.Context.Snaplen = uint32(len(packet.Data))
	for _, ci := range []*data.OfflineCaptureInfo{packet.OfflineProvenance.OriginalCapture, packet.OfflineProvenance.EffectiveCapture} {
		ci.CaptureLength, ci.OriginalLength = uint32(len(packet.Data)), uint32(len(packet.Data))
	}
	original = proto.Clone(batch)
	require.NoError(t, ValidateOfflineProvenanceBatchHeaders(batch, 1))
	require.True(t, proto.Equal(original, batch))
}

func TestOfflineProfileHeadersRejectMalformedMetadataBeforeSizeAdmission(t *testing.T) {
	for name, change := range map[string]func(*data.CapturedPacket){
		"sidecar version": func(p *data.CapturedPacket) { p.OfflineProvenance.Version++ },
		"unknown context": func(p *data.CapturedPacket) {
			p.OfflineProvenance.Context.ProtoReflect().SetUnknown(profileVarint(100, 1))
		},
		"invalid exact time":       func(p *data.CapturedPacket) { p.OfflineProvenance.ObservationTime.Nanoseconds = 1_000_000_000 },
		"physical length mismatch": func(p *data.CapturedPacket) { p.CaptureLength++ },
		"recipe schema":            func(p *data.CapturedPacket) { p.PacketViewRecipe = &data.PacketViewRecipe{Version: 2} },
		"unknown recipe": func(p *data.CapturedPacket) {
			p.PacketViewRecipe = &data.PacketViewRecipe{Version: 1}
			p.PacketViewRecipe.ProtoReflect().SetUnknown(profileVarint(100, 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, packet := offlineCodecFixture(t, time.Unix(1, 0))
			change(packet)
			require.Error(t, ValidateOfflineProvenanceBatchHeaders(&data.PacketBatch{Packets: []*data.CapturedPacket{packet}}, 1))
		})
	}
	_, packet := offlineCodecFixture(t, time.Unix(1, 0))
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{packet}}
	require.ErrorIs(t, ValidateOfflineProvenanceBatchHeaders(batch, 0), ErrOfflineProvenanceUnsupported)
	require.Error(t, ValidateOfflineProvenanceBatchHeaders(batch, 2))
	require.NoError(t, ValidateOfflineProvenanceBatchHeaders(nil, 1))
}

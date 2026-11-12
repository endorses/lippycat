//go:build processor || tap || all

package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/learnedevidence"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func scopedPacketUnknown() []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, 1000, protowire.VarintType), 7)
}

func TestScopedCallPacketPreservesEveryPopulatedProtobufField(t *testing.T) {
	packet := &data.CapturedPacket{}
	message := packet.ProtoReflect()
	fields := message.Descriptor().Fields()
	// Populate every descriptor field so newly added carrier fields are covered
	// without maintaining another hand-written projection of CapturedPacket.
	for i := 0; i < fields.Len(); i++ {
		field := fields.Get(i)
		require.False(t, field.IsMap(), "extend fixture for new map field %s", field.FullName())
		if field.IsList() {
			list := message.Mutable(field).List()
			switch field.Kind() {
			case protoreflect.StringKind:
				list.Append(protoreflect.ValueOfString("annotation"))
			case protoreflect.MessageKind:
				list.Append(list.NewElement())
			default:
				t.Fatalf("extend fixture for repeated field %s", field.FullName())
			}
			continue
		}
		switch field.Kind() {
		case protoreflect.MessageKind:
			message.Mutable(field)
		case protoreflect.BytesKind:
			message.Set(field, protoreflect.ValueOfBytes([]byte{1, 2, 3}))
		case protoreflect.StringKind:
			message.Set(field, protoreflect.ValueOfString("supplied"))
		case protoreflect.BoolKind:
			message.Set(field, protoreflect.ValueOfBool(true))
		case protoreflect.Uint32Kind:
			message.Set(field, protoreflect.ValueOfUint32(23))
		case protoreflect.Uint64Kind:
			message.Set(field, protoreflect.ValueOfUint64(23))
		case protoreflect.Int64Kind:
			message.Set(field, protoreflect.ValueOfInt64(23))
		default:
			t.Fatalf("extend fixture for field %s", field.FullName())
		}
	}
	packet.Metadata.Sip = &data.SIPMetadata{CallId: "original-call", MediaPorts: []uint32{10000}}
	packet.Metadata.Details = map[string]string{"direction": "outbound"}
	packet.ProtoReflect().SetUnknown(scopedPacketUnknown())
	packet.Metadata.ProtoReflect().SetUnknown(scopedPacketUnknown())
	packet.Metadata.Sip.ProtoReflect().SetUnknown(scopedPacketUnknown())
	before := proto.Clone(packet).(*data.CapturedPacket)
	scoped := scopedCallPacket(packet, "replay/pass-two")
	require.NotSame(t, packet, scoped)
	require.Equal(t, scopedCallKey("replay/pass-two", "original-call"), scoped.Metadata.Sip.CallId)
	require.True(t, proto.Equal(before, packet), "scoping cannot change the public packet")
	require.Same(t, &packet.Data[0], &scoped.Data[0], "raw batch payload must be borrowed")
	require.Same(t, packet.OfflineProvenance, scoped.OfflineProvenance)
	require.Same(t, packet.PacketViewRecipe, scoped.PacketViewRecipe)
	require.Same(t, packet.LearnedCaptureEvidence, scoped.LearnedCaptureEvidence)
	require.Same(t, packet.TlsKeys, scoped.TlsKeys)
	require.Same(t, packet.Radius, scoped.Radius)
	require.Same(t, &packet.CaptureSelectionProof[0], &scoped.CaptureSelectionProof[0])
	require.Same(t, &packet.MatchedFilterIds[0], &scoped.MatchedFilterIds[0])
	require.Same(t, &packet.DirectMatchedFilterIds[0], &scoped.DirectMatchedFilterIds[0])
	require.Same(t, &packet.InheritedMatchedFilterIds[0], &scoped.InheritedMatchedFilterIds[0])
	require.Same(t, &packet.ProtoReflect().GetUnknown()[0], &scoped.ProtoReflect().GetUnknown()[0])
	require.NotSame(t, packet.Metadata, scoped.Metadata)
	require.NotSame(t, packet.Metadata.Sip, scoped.Metadata.Sip)
	expected := proto.Clone(before).(*data.CapturedPacket)
	expected.Metadata.Sip.CallId = scoped.Metadata.Sip.CallId
	require.True(t, proto.Equal(expected, scoped), "only owned metadata CallId may change across the full descriptor")
	scoped.Metadata.Details["direction"] = "changed"
	scoped.Metadata.Sip.MediaPorts[0] = 20000
	scoped.Metadata.Sip.ProtoReflect().SetUnknown(nil)
	require.True(t, proto.Equal(before, packet), "nested metadata mutations must remain private")
	sibling := scopedCallPacket(packet, "replay/pass-three")
	require.NotSame(t, scoped.Metadata, sibling.Metadata)
	require.NotSame(t, scoped.Metadata.Sip, sibling.Metadata.Sip)
	require.Equal(t, "outbound", sibling.Metadata.Details["direction"])
	require.Equal(t, uint32(10000), sibling.Metadata.Sip.MediaPorts[0])
}

func TestScopedCallPacketPreservesExactOfflineCaptureAxes(t *testing.T) {
	for _, tc := range []struct {
		name                string
		original, effective time.Time
		missing             bool
	}{
		{name: "wide", original: time.Unix(1<<40, 123), effective: time.Unix(1<<40, 123)},
		{name: "known zero", original: time.Time{}, effective: time.Time{}},
		{name: "known Unix epoch", original: time.Unix(0, 0), effective: time.Unix(0, 0)},
		{name: "missing physical", effective: time.Unix(100, 123), missing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2}
			physical := gopacket.CaptureInfo{Timestamp: tc.original, CaptureLength: len(raw), Length: len(raw), InterfaceIndex: 3}
			effective := physical
			effective.Timestamp = tc.effective
			provenance := packetwire.OfflineProvenance{CaptureEpoch: "physical-epoch", ObservationTime: tc.effective, ObservationTimeKnown: true, Representation: packetwire.OfflineOriginal, Packet: offline.PacketProvenance{
				Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureBigEndian, SectionID: 2, InterfaceID: 3, LinkType: uint32(layers.LinkTypeRaw), Snaplen: 65535, TimestampResolutionBase: 2, TimestampResolutionExponent: 10, TimestampOffset: -42, TimestampMissing: tc.missing}, SourcePath: "repeat.pcapng.gz", SourceIndex: 4, PhysicalOrdinal: 17, LogicalSequence: 11, OriginalCapture: physical, EffectiveCapture: effective, OriginalLinkType: layers.LinkTypeRaw, EffectiveLinkType: layers.LinkTypeRaw}}
			sidecar, err := packetwire.OfflineProvenanceToProto(provenance)
			require.NoError(t, err)
			packet := &data.CapturedPacket{Data: raw, TimestampNs: packetwire.OfflineLegacyTimestamp(tc.original), CaptureLength: uint32(len(raw)), OriginalLength: uint32(len(raw)), InterfaceIndex: 3, LinkType: uint32(layers.LinkTypeRaw), InterfaceName: "repeat.pcapng.gz", Metadata: &data.PacketMetadata{Protocol: "SIP", Sip: &data.SIPMetadata{CallId: "wire-call"}}, OfflineProvenance: sidecar, PacketViewRecipe: &data.PacketViewRecipe{Version: 1}, CaptureSelectionProof: []byte("unchanged proof"), LearnedCaptureEvidence: &learnedevidence.LearnedCaptureEvidence{Version: 1, Overflow: true}, MatchedFilterIds: []string{"filter"}, DirectMatchedFilterIds: []string{"direct"}, InheritedMatchedFilterIds: []string{"inherited"}, TlsKeys: &data.TLSSessionKeys{ClientRandom: []byte{1, 2, 3}}, Radius: &data.RADIUSObservation{}}
			before := proto.Clone(packet)
			original, err := packetwire.ValidateOfflinePacketProvenance(packet)
			require.NoError(t, err)
			scoped := scopedCallPacket(packet, "replay/epoch-two")
			actual, err := packetwire.ValidateOfflinePacketProvenance(scoped)
			require.NoError(t, err)
			require.Equal(t, original, actual, "scoping cannot change physical/effective capture facts")
			at, known, err := packetwire.PacketOriginalTimestamp(scoped)
			require.NoError(t, err)
			require.Equal(t, !tc.missing, known)
			require.True(t, at.Equal(tc.original))
			at, known, err = packetwire.PacketEffectiveTimestamp(scoped)
			require.NoError(t, err)
			require.True(t, known)
			require.True(t, at.Equal(tc.effective))
			require.Same(t, &packet.Data[0], &scoped.Data[0])
			require.True(t, proto.Equal(before, packet))
			scoped.Metadata.Sip.CallId = "wire-call"
			require.True(t, proto.Equal(packet, scoped), "restore private key and all supplied wire facts must match")
		})
	}
}

func TestScopedCallPacketNoopWithoutScopedSIPIdentity(t *testing.T) {
	require.Nil(t, scopedCallPacket(nil, "scope"))
	for _, packet := range []*data.CapturedPacket{{}, {Metadata: &data.PacketMetadata{}}, {Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{}}}} {
		require.Same(t, packet, scopedCallPacket(packet, "scope"))
	}
	packet := &data.CapturedPacket{Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "public"}}}
	require.Same(t, packet, scopedCallPacket(packet, ""))
}

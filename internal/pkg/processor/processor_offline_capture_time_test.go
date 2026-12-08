//go:build processor || tap || all

package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func withOfflineLICapture(t *testing.T, packet *data.CapturedPacket, physical, effective time.Time, missing, representative bool) *data.CapturedPacket {
	t.Helper()
	packet = proto.Clone(packet).(*data.CapturedPacket)
	original := gopacket.CaptureInfo{Timestamp: physical, CaptureLength: len(packet.Data), Length: len(packet.Data), InterfaceIndex: int(packet.InterfaceIndex)}
	if missing {
		original.Timestamp = time.Time{}
	}
	analysis := original
	analysis.Timestamp = effective
	view := packetwire.OfflineOriginal
	if representative {
		view = packetwire.OfflineDerivedRepresentative
	}
	var err error
	packet.OfflineProvenance, err = packetwire.OfflineProvenanceToProto(packetwire.OfflineProvenance{
		Representation: view, CaptureEpoch: "physical-pass", ObservationTime: effective, ObservationTimeKnown: true,
		Packet: offline.PacketProvenance{SourcePath: "input.pcapng", OriginalCapture: original, EffectiveCapture: analysis,
			OriginalLinkType: layers.LinkType(packet.LinkType), EffectiveLinkType: layers.LinkType(packet.LinkType), Derived: representative || !physical.Equal(effective),
			Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureLittleEndian, InterfaceID: packet.InterfaceIndex,
				LinkType: packet.LinkType, Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9, TimestampMissing: missing}},
	})
	require.NoError(t, err)
	at := original.Timestamp
	if representative {
		at = effective
	}
	packet.TimestampNs = packetwire.OfflineLegacyTimestamp(at)
	packet.CaptureLength, packet.OriginalLength = uint32(len(packet.Data)), uint32(len(packet.Data))
	_, err = packetwire.ValidateOfflinePacketProvenance(packet)
	require.NoError(t, err)
	return packet
}

func TestOfflineLISIPViewKeepsCompleteMessage(t *testing.T) {
	raw := []byte("SERVICE sip:b@example.test SIP/2.0\r\nCall-ID: exact\r\nContent-Length: 0\r\n\r\n")
	base := &data.CapturedPacket{Data: liTestSIPFrame(t, raw, true), LinkType: uint32(layers.LinkTypeEthernet), Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "exact", Method: "SERVICE"}}}
	packet := withOfflineLICapture(t, base, time.Unix(1, 0), time.Unix(2, 0), false, false)
	metadata, _ := sipMetadataForLI(packet)
	require.Equal(t, raw, metadata.RawSIP)
	packet.OfflineProvenance.EffectiveCapture.Timestamp.Nanoseconds = 1e9
	metadata, _ = sipMetadataForLI(packet)
	require.Empty(t, metadata.RawSIP, "invalid exact facts cannot enter the compatibility raw SIP scanner")
}

func TestOfflineLIRejectsUnavailableOrRepresentativeBeforeCallback(t *testing.T) {
	at := time.Unix(1, 0)
	base := &data.CapturedPacket{Data: duplicateTestPacket(t), LinkType: uint32(layers.LinkTypeRaw), MatchedFilterIds: []string{"target"}}
	for _, tc := range []struct {
		name                    string
		missing, representative bool
		malformed, shadow       bool
	}{
		{name: "missing physical", missing: true},
		{name: "representative", representative: true},
		{name: "contradictory effective view", malformed: true},
		{name: "hidden provenance", shadow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packet := withOfflineLICapture(t, base, at, at.Add(time.Second), tc.missing, tc.representative)
			batch, err := source.FromProtoBatchWithOfflineProvenanceE(&data.PacketBatch{HunterId: "remote", Packets: []*data.CapturedPacket{packet}})
			require.NoError(t, err)
			if tc.malformed {
				packet.OfflineProvenance.EffectiveCapture.OriginalLength++
			}
			if tc.shadow {
				packet.OfflineProvenance = nil
				packet.ProtoReflect().SetUnknown([]byte{0x9a, 1, 0})
			}
			called := false
			p := &Processor{afterLIPacket: func() { called = true }}
			p.processBatchLIPacket(batch, 0, packet, nil)
			require.False(t, called, "unavailable physical facts refuse before LI callback and output ownership")
		})
	}
}

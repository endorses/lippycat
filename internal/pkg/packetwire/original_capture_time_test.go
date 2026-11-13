package packetwire

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestOriginalCaptureTimePreservesPhysicalAvailability(t *testing.T) {
	for name, at := range map[string]time.Time{"epoch": time.Unix(0, 0), "go-zero": {}, "wide": time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)} {
		t.Run(name, func(t *testing.T) {
			value, packet := offlineCodecFixture(t, at)
			value.Packet.Derived = true
			value.Packet.EffectiveCapture.Timestamp = at.Add(time.Minute)
			value.ObservationTime = at.Add(time.Hour)
			var err error
			packet.OfflineProvenance, err = OfflineProvenanceToProto(value)
			require.NoError(t, err)
			before := proto.Clone(packet)
			got, err := PacketOriginalCaptureTime(packet)
			require.NoError(t, err)
			require.True(t, at.Equal(got), "analysis/high-water time cannot establish physical capture time")
			require.True(t, proto.Equal(before, packet))
		})
	}
}

func TestOriginalCaptureTimeRefusesSyntheticAndRepresentativeOrigins(t *testing.T) {
	value, packet := offlineCodecFixture(t, time.Time{})
	value.Packet.Context.TimestampMissing = true
	value.Packet.EffectiveCapture.Timestamp = time.Unix(20, 0)
	value.ObservationTime = time.Unix(30, 0)
	var err error
	packet.OfflineProvenance, err = OfflineProvenanceToProto(value)
	require.NoError(t, err)
	_, err = PacketOriginalCaptureTime(packet)
	require.ErrorContains(t, err, "unavailable")
	_, err = PacketAnalysisTime(packet)
	require.NoError(t, err, "synthetic time remains usable for analysis")
	_, packet = offlineCodecFixture(t, time.Unix(10, 0))
	packet.OfflineProvenance.Derived = true
	packet.OfflineProvenance.Representation = uint32(OfflineDerivedRepresentative)
	_, err = PacketOriginalCaptureTime(packet)
	require.ErrorContains(t, err, "single physical original")
	_, err = PacketAnalysisTime(packet)
	require.NoError(t, err)
}

func TestOriginalCaptureTimeLegacyAndMalformedRefusal(t *testing.T) {
	at, err := PacketOriginalCaptureTime(&data.CapturedPacket{})
	require.NoError(t, err)
	require.True(t, at.Equal(time.Unix(0, 0)))
	_, base := offlineCodecFixture(t, time.Unix(10, 0))
	for name, mutate := range map[string]func(*data.CapturedPacket){
		"header":        func(p *data.CapturedPacket) { p.TimestampNs++ },
		"physical time": func(p *data.CapturedPacket) { p.OfflineProvenance.OriginalCapture.Timestamp = nil },
		"unknown sidecar": func(p *data.CapturedPacket) {
			p.OfflineProvenance.ProtoReflect().SetUnknown([]byte{0x78, 0})
		},
		"shadow": func(p *data.CapturedPacket) {
			p.OfflineProvenance = nil
			p.ProtoReflect().SetUnknown(protowire.AppendTag(nil, OfflineProvenanceFieldNumber, protowire.BytesType))
		},
	} {
		t.Run(name, func(t *testing.T) {
			packet := proto.Clone(base).(*data.CapturedPacket)
			mutate(packet)
			_, err := PacketOriginalCaptureTime(packet)
			require.Error(t, err)
		})
	}
	_, err = PacketOriginalCaptureTime(nil)
	require.Error(t, err)
}

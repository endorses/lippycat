package grpcadapter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/stretchr/testify/require"
)

func TestNativeRADIUSRequestTimeHasIndependentCheckedWireAxis(t *testing.T) {
	for _, at := range []time.Time{{}, time.Unix(0, 0).UTC(), time.Date(0, 1, 1, 0, 0, 0, 123, time.UTC), time.Date(2500, 1, 1, 0, 0, 0, 123, time.UTC)} {
		t.Run(at.String(), func(t *testing.T) {
			observation := radiusFixture(t)
			observation.Association = radius.Association{Status: radius.AssociationRequest, RequestInstanceID: observation.Capture.ID, RequestObservationID: observation.Capture.ID, RequestFirstSeen: at}
			envelope := &pipeline.PacketEnvelope{Data: observation.Packet, LinkType: observation.Capture.LinkType, CaptureTime: observation.Capture.Timestamp, CaptureLength: observation.Capture.CapturedLength, OriginalLength: observation.Capture.OriginalLength, Source: pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay}, RADIUS: observation}
			_, err := NativeCapturedPacketCarrier(envelope)
			require.NoError(t, err, "native request time remains exact, independent of in-range packet time")
			require.True(t, at.Equal(envelope.RADIUS.Association.RequestFirstSeen))
			_, err = ToCapturedPacket(envelope)
			require.ErrorContains(t, err, "encode RADIUS request timestamp")
		})
	}
	observation := radiusFixture(t)
	observation.Association = radius.Association{Status: radius.AssociationRequest, RequestInstanceID: observation.Capture.ID, RequestObservationID: observation.Capture.ID, RequestFirstSeen: observation.Capture.Timestamp}
	envelope := &pipeline.PacketEnvelope{Data: observation.Packet, LinkType: observation.Capture.LinkType, CaptureTime: observation.Capture.Timestamp, CaptureLength: observation.Capture.CapturedLength, OriginalLength: observation.Capture.OriginalLength, Source: pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay}, RADIUS: observation}
	packet, err := ToCapturedPacket(envelope)
	require.NoError(t, err)
	restored, err := RADIUSFromProto(packet)
	require.NoError(t, err)
	require.True(t, restored.Association.RequestFirstSeen.Equal(observation.Capture.Timestamp))
}

func TestRADIUSClaimCannotReplaceMissingPhysicalTimestamp(t *testing.T) {
	observation := radiusFixture(t)
	observation.Association = radius.Association{Status: radius.AssociationRequest, RequestInstanceID: observation.Capture.ID, RequestObservationID: observation.Capture.ID, RequestFirstSeen: observation.Capture.Timestamp}
	packet := radiusPacket(observation)
	packet.TimestampNs = 0
	_, err := RADIUSFromProto(packet)
	require.ErrorContains(t, err, "unavailable capture timestamp")
	envelope := &pipeline.PacketEnvelope{Data: observation.Packet, LinkType: observation.Capture.LinkType, CaptureTime: observation.Capture.Timestamp, CaptureLength: observation.Capture.CapturedLength, OriginalLength: observation.Capture.OriginalLength, Source: pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, PacketProvenance: &offline.PacketProvenance{Context: offline.CaptureContext{TimestampMissing: true}}}, RADIUS: observation}
	_, err = NativeCapturedPacketCarrier(envelope)
	require.ErrorContains(t, err, "unavailable capture timestamp")
	observation.Association = radius.Association{Status: radius.AssociationMissing}
	_, err = NativeCapturedPacketCarrier(envelope)
	require.NoError(t, err, "untimed observational metadata remains available without a resolved request claim")
}

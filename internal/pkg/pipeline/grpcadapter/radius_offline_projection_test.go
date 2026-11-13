package grpcadapter

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func radiusOfflineEnvelope(t *testing.T, at, first time.Time) *pipeline.PacketEnvelope {
	t.Helper()
	observation := radiusFixture(t)
	observation.Capture.Timestamp = at
	observation.Association = radius.Association{Status: radius.AssociationRequest, RequestInstanceID: observation.Capture.ID, RequestObservationID: observation.Capture.ID, RequestFirstSeen: first}
	require.NoError(t, radius.ValidateNativeProvenance(observation))
	ci := gopacket.CaptureInfo{Timestamp: at, CaptureLength: observation.Capture.CapturedLength, Length: observation.Capture.OriginalLength}
	return &pipeline.PacketEnvelope{Data: append([]byte(nil), observation.Packet...), CaptureTime: at, CaptureLength: ci.CaptureLength, OriginalLength: ci.Length, LinkType: observation.Capture.LinkType, RADIUS: observation, Source: pipeline.SourceProvenance{Kind: pipeline.SourceGRPC, PacketProvenance: &offline.PacketProvenance{Context: offline.CaptureContext{Format: offline.CaptureFormatPCAP, ByteOrder: offline.CaptureLittleEndian, LinkType: uint32(observation.Capture.LinkType), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9}, SourcePath: "radius.pcap", PhysicalOrdinal: 1, OriginalCapture: ci, EffectiveCapture: ci, OriginalLinkType: observation.Capture.LinkType, EffectiveLinkType: observation.Capture.LinkType}}}
}

func TestOfflineRADIUSProjectionOmitsOnlyUnsupportedTimeAnnotation(t *testing.T) {
	ordinary := time.Unix(100, 3)
	for _, tc := range []struct {
		name      string
		at, first time.Time
		missing   bool
	}{
		{"wide capture", time.Date(2500, 1, 1, 0, 0, 0, 3, time.UTC), ordinary, false},
		{"known Go zero", time.Time{}, time.Time{}, false},
		{"known Unix epoch", time.Unix(0, 0), time.Unix(0, 0), false},
		{"wide request", ordinary, time.Date(2500, 1, 1, 0, 0, 0, 4, time.UTC), false},
		{"Go zero request", ordinary, time.Time{}, false},
		{"epoch request", ordinary, time.Unix(0, 0), false},
		{"missing physical", ordinary, ordinary, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			envelope := radiusOfflineEnvelope(t, tc.at, tc.first)
			if tc.missing {
				envelope.Source.PacketProvenance.Context.Format = offline.CaptureFormatPCAPNG
				envelope.Source.PacketProvenance.Context.TimestampMissing = true
				envelope.Source.PacketProvenance.OriginalCapture.Timestamp = time.Time{}
			}
			envelope.MatchedFilterIDs = []string{"matched"}
			envelope.DirectMatchedFilterIDs = []string{"direct"}
			envelope.InheritedMatchedFilterIDs = []string{"inherited"}
			envelope.RADIUSValidationError = errors.New("local exact time is not wire-representable")
			before := envelope.RADIUS.Clone()
			originalError := envelope.RADIUSValidationError
			require.Error(t, RADIUSWireTimes(envelope.RADIUS, tc.missing))
			wire, err := ToCapturedPacketWithOfflineProvenance(envelope)
			require.NoError(t, err)
			require.Nil(t, wire.Radius)
			require.NotNil(t, wire.OfflineProvenance)
			require.Equal(t, envelope.MatchedFilterIDs, wire.MatchedFilterIds)
			require.Equal(t, envelope.DirectMatchedFilterIDs, wire.DirectMatchedFilterIds)
			require.Equal(t, envelope.InheritedMatchedFilterIDs, wire.InheritedMatchedFilterIds)
			require.Equal(t, before, envelope.RADIUS)
			require.Same(t, originalError, envelope.RADIUSValidationError)
			if !tc.missing {
				_, err = ToCapturedPacket(envelope)
				require.Error(t, err, "default codec is unchanged")
			}
		})
	}
	ordinaryEnvelope := radiusOfflineEnvelope(t, ordinary, ordinary)
	wire, err := ToCapturedPacketWithOfflineProvenance(ordinaryEnvelope)
	require.NoError(t, err)
	require.NotNil(t, wire.Radius)
	require.NoError(t, RADIUSWireTimes(ordinaryEnvelope.RADIUS, false))
}

func TestOfflineRADIUSProjectionDoesNotHideMalformedObservation(t *testing.T) {
	at := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, change := range []struct {
		name  string
		apply func(*pipeline.PacketEnvelope)
	}{
		{"association", func(e *pipeline.PacketEnvelope) { e.RADIUS.Association.RequestInstanceID.Sequence = 0 }},
		{"message", func(e *pipeline.PacketEnvelope) { e.RADIUS.Message.Raw[1]++ }},
		{"timestamp", func(e *pipeline.PacketEnvelope) {
			e.RADIUS.Capture.Timestamp = e.RADIUS.Capture.Timestamp.Add(time.Second)
		}},
		{"bytes", func(e *pipeline.PacketEnvelope) { e.Data = append([]byte(nil), e.Data...); e.Data[0] ^= 1 }},
	} {
		t.Run(change.name, func(t *testing.T) {
			e := radiusOfflineEnvelope(t, at, at)
			change.apply(e)
			wire, err := ToCapturedPacketWithOfflineProvenance(e)
			require.Error(t, err)
			require.Nil(t, wire)
		})
	}
}

func TestOfflineRADIUSRecipeUsesEffectiveTimeForAnnotationVerification(t *testing.T) {
	effective := time.Unix(200, 3)
	for _, physical := range []time.Time{time.Unix(100, 4), time.Unix(0, 0), time.Date(2500, 1, 1, 0, 0, 0, 4, time.UTC)} {
		t.Run(physical.String(), func(t *testing.T) {
			envelope := radiusOfflineEnvelope(t, effective, effective)
			ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("192.0.2.2")}
			udp := &layers.UDP{SrcPort: 40000, DstPort: 4789}
			require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
			buffer := gopacket.NewSerializeBuffer()
			require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: 7}, gopacket.Payload(envelope.Data)))
			recipe := packetview.Recipe{Version: 1, Steps: []packetview.Step{{Kind: packetview.VXLAN}}}
			ci := gopacket.CaptureInfo{Timestamp: physical, CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}
			original, err := packetview.NewOriginalRecord(buffer.Bytes(), layers.LinkTypeEthernet, ci, recipe)
			require.NoError(t, err)
			envelope.Original = original
			provenance := envelope.Source.PacketProvenance
			provenance.OriginalCapture = ci
			provenance.Derived = true
			provenance.ViewRecipe = &recipe
			envelope.Source.OfflineRepresentation = uint32(packetwire.OfflineOriginal)
			wire, err := ToCapturedPacketWithOfflineProvenance(envelope)
			require.NoError(t, err)
			require.NotNil(t, wire.Radius)
			require.NotNil(t, wire.PacketViewRecipe)
			require.Equal(t, packetwire.OfflineLegacyTimestamp(physical), wire.TimestampNs)
			outputInfo, err := packetwire.PacketOutputCaptureInfo(wire)
			require.NoError(t, err)
			require.True(t, outputInfo.Timestamp.Equal(physical))
			require.Equal(t, original.Data(), wire.Data)
			decoded, err := FromCapturedPacketWithOfflineProvenance(wire, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC})
			require.NoError(t, err)
			require.True(t, decoded.CaptureTime.Equal(effective))
			require.True(t, decoded.Original.CaptureInfo().Timestamp.Equal(physical))
			require.True(t, envelope.RADIUS.Capture.Timestamp.Equal(effective))
		})
	}
}

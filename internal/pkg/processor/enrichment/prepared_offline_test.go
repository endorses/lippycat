package enrichment

import (
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures/application"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func preparedFileFixture(t *testing.T, payload []byte, at, high time.Time, missing bool) (*data.CapturedPacket, *pipeline.PacketEnvelope) {
	t.Helper()
	_, envelope := decodedFileFixture(t, payload, at, high, missing)
	packet, err := grpcadapter.ToCapturedPacketWithOfflineProvenance(envelope)
	require.NoError(t, err)
	return packet, envelope
}

func TestPreparedEnrichmentExactSidecarTimesAndCacheExpiry(t *testing.T) {
	for _, at := range []time.Time{time.Unix(1<<40, 123), time.Time{}, time.Unix(0, 0), time.Unix(-1<<40, 456)} {
		t.Run(at.String(), func(t *testing.T) {
			owner, err := detector.NewScopedSet(detector.DefaultLimits(), nil)
			require.NoError(t, err)
			t.Cleanup(owner.Shutdown)
			enricher := NewOwnedEnricher(owner)
			context := BatchContext{OfflineProvenanceVersion: 1, LegacyOwner: "stream"}
			apply := func(payload []byte, physical, high time.Time, missing bool) *data.CapturedPacket {
				packet, envelope := preparedFileFixture(t, payload, physical, high, missing)
				original := proto.Clone(packet).(*data.CapturedPacket)
				source := envelope.Source
				require.NoError(t, enricher.EnrichObserved([]*data.CapturedPacket{packet}, []*pipeline.PacketEnvelope{envelope}, context))
				require.Equal(t, source, envelope.Source)
				require.True(t, proto.Equal(original.OfflineProvenance, packet.OfflineProvenance))
				require.Equal(t, original.Data, packet.Data)
				require.Equal(t, pipeline.SourceGRPC, envelope.Source.Kind)
				return packet
			}
			require.Equal(t, "TLS", apply(scopedTLS, at, at, false).Metadata.Protocol)
			require.Equal(t, "TLS", apply([]byte("unrecognized"), at, at, false).Metadata.Protocol)
			require.Nil(t, apply([]byte("unrecognized"), at.Add(-time.Second), at.Add(20*time.Minute), false).Metadata)
			require.Nil(t, apply([]byte("unrecognized"), at, at, false).Metadata)
		})
	}
}

func TestPreparedEnrichmentUnknownProgressAndMissingPhysical(t *testing.T) {
	owner, err := detector.NewScopedSet(detector.DefaultLimits(), nil)
	require.NoError(t, err)
	t.Cleanup(owner.Shutdown)
	enricher := NewOwnedEnricher(owner)
	context := BatchContext{OfflineProvenanceVersion: 1, LegacyOwner: "stream"}
	at := time.Time{}
	packet, envelope := preparedFileFixture(t, scopedTLS, at, at, true)
	require.NoError(t, enricher.EnrichObserved([]*data.CapturedPacket{packet}, []*pipeline.PacketEnvelope{envelope}, context))
	require.Equal(t, "TLS", packet.Metadata.Protocol)
	future := at.Add(1000 * time.Hour)
	packet, envelope = preparedFileFixture(t, []byte("unrecognized"), future, future, true)
	packet.OfflineProvenance.ObservationTime = nil
	envelope.Source.ObservationTime, envelope.Source.ObservationTimeKnown = time.Time{}, false
	require.NoError(t, enricher.EnrichObserved([]*data.CapturedPacket{packet}, []*pipeline.PacketEnvelope{envelope}, context))
	require.Equal(t, "TLS", packet.Metadata.Protocol, "effective future cannot invent retention progress")
}

func TestPreparedEnrichmentBatchPreflightIsAtomic(t *testing.T) {
	owner, err := detector.NewScopedSet(detector.DefaultLimits(), nil)
	require.NoError(t, err)
	t.Cleanup(owner.Shutdown)
	enricher := NewOwnedEnricher(owner)
	at := time.Unix(1, 0)
	good, goodEnvelope := preparedFileFixture(t, scopedTLS, at, at, false)
	bad, badEnvelope := preparedFileFixture(t, scopedTLS, at, at, false)
	bad.OfflineProvenance.EffectiveCapture.Timestamp.Nanoseconds = 1000000000
	before := owner.Telemetry()
	require.Error(t, enricher.EnrichObserved([]*data.CapturedPacket{good, bad}, []*pipeline.PacketEnvelope{goodEnvelope, badEnvelope}, BatchContext{OfflineProvenanceVersion: 1}))
	require.Nil(t, good.Metadata)
	require.Equal(t, before, owner.Telemetry())
	probe, probeEnvelope := preparedFileFixture(t, []byte("unrecognized"), at, at, false)
	require.NoError(t, enricher.EnrichObserved([]*data.CapturedPacket{probe}, []*pipeline.PacketEnvelope{probeEnvelope}, BatchContext{OfflineProvenanceVersion: 1}))
	require.Nil(t, probe.Metadata)
	require.ErrorIs(t, enricher.EnrichObserved([]*data.CapturedPacket{good}, []*pipeline.PacketEnvelope{goodEnvelope}, BatchContext{}), packetwire.ErrOfflineProvenanceUnsupported)
	require.Nil(t, good.Metadata)
	goodEnvelope.CaptureTime = at.Add(time.Second)
	require.Error(t, enricher.EnrichObserved([]*data.CapturedPacket{good}, []*pipeline.PacketEnvelope{goodEnvelope}, BatchContext{OfflineProvenanceVersion: 1}))
	require.Nil(t, good.Metadata)
}

func TestPreparedOrdinaryEnricherRequiresCheckedEnvelope(t *testing.T) {
	d := detector.New()
	d.RegisterSignature(application.NewTLSSignature())
	t.Cleanup(d.Shutdown)
	e := NewEnricher(d)
	at := time.Time{}
	packet, envelope := preparedFileFixture(t, scopedTLS, at, at, false)
	require.Error(t, e.EnrichObserved([]*data.CapturedPacket{packet}, nil, BatchContext{OfflineProvenanceVersion: 1}))
	require.Nil(t, packet.Metadata)
	require.NoError(t, e.EnrichObserved([]*data.CapturedPacket{packet}, []*pipeline.PacketEnvelope{envelope}, BatchContext{OfflineProvenanceVersion: 1}))
	require.Equal(t, "TLS", packet.Metadata.Protocol)
}

func TestPreparedEnrichmentDecodesRecipeWithoutReplacingOriginal(t *testing.T) {
	owner, err := detector.NewScopedSet(detector.DefaultLimits(), nil)
	require.NoError(t, err)
	t.Cleanup(owner.Shutdown)
	_, envelope := decodedFileFixture(t, scopedTLS, time.Unix(1<<40, 0), time.Unix(1<<40, 0), false)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	udp := &layers.UDP{SrcPort: 12345, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: 777}, gopacket.Payload(envelope.Data)))
	raw := append([]byte(nil), buffer.Bytes()...)
	ci := gopacket.CaptureInfo{Timestamp: envelope.CaptureTime, CaptureLength: len(raw), Length: len(raw)}
	recipe := packetview.Recipe{Version: 1, Steps: []packetview.Step{{Kind: packetview.VXLAN}}}
	envelope.Original, err = packetview.NewOriginalRecord(raw, layers.LinkTypeEthernet, ci, recipe)
	require.NoError(t, err)
	envelope.Source.PacketProvenance.Derived = true
	envelope.Source.PacketProvenance.OriginalCapture = ci
	envelope.Source.PacketProvenance.ViewRecipe = &recipe
	packet, err := grpcadapter.ToCapturedPacketWithOfflineProvenance(envelope)
	require.NoError(t, err)
	// Supply the canonical decoded remote envelope, including its file scope.
	envelope, err = grpcadapter.FromCapturedPacketWithOfflineProvenance(packet, envelope.Source)
	require.NoError(t, err)
	before := proto.Clone(packet).(*data.CapturedPacket)
	require.NoError(t, NewOwnedEnricher(owner).EnrichObserved([]*data.CapturedPacket{packet}, []*pipeline.PacketEnvelope{envelope}, BatchContext{OfflineProvenanceVersion: 1}))
	require.Equal(t, "TLS", packet.Metadata.Protocol)
	require.Equal(t, raw, packet.Data)
	require.True(t, proto.Equal(before.PacketViewRecipe, packet.PacketViewRecipe))
	require.True(t, proto.Equal(before.OfflineProvenance, packet.OfflineProvenance))
}

func TestPreparedOrdinaryEnrichmentUnknownHighwaterAndLegacyDefaultRefusal(t *testing.T) {
	clock := observationclock.NewReplay()
	d, err := detector.NewWithConfigAndClock(detector.DefaultLimits(), clock)
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	d.RegisterSignature(application.NewTLSSignature())
	enricher := NewEnricher(d)
	at := time.Time{}
	packet, envelope := preparedFileFixture(t, scopedTLS, at, at, false)
	require.NoError(t, enricher.EnrichObserved([]*data.CapturedPacket{packet}, []*pipeline.PacketEnvelope{envelope}, BatchContext{OfflineProvenanceVersion: 1}))
	future := at.Add(1000 * time.Hour)
	unknown, unknownEnvelope := preparedFileFixture(t, []byte("unrecognized"), future, future, false)
	unknown.OfflineProvenance.ObservationTime = nil
	unknownEnvelope.Source.ObservationTime, unknownEnvelope.Source.ObservationTimeKnown = time.Time{}, false
	require.NoError(t, enricher.EnrichObserved([]*data.CapturedPacket{unknown}, []*pipeline.PacketEnvelope{unknownEnvelope}, BatchContext{OfflineProvenanceVersion: 1}))
	require.Equal(t, "TLS", unknown.Metadata.Protocol)
	require.Equal(t, at, clock.Now())
	legacy := &data.CapturedPacket{Data: append([]byte(nil), packet.Data...), LinkType: packet.LinkType, TimestampNs: 123, CaptureLength: packet.CaptureLength, OriginalLength: packet.OriginalLength}
	forbidden := proto.Clone(packet).(*data.CapturedPacket)
	forbidden.Metadata = nil
	enricher.Enrich([]*data.CapturedPacket{legacy, forbidden})
	require.Nil(t, legacy.Metadata)
	require.Nil(t, forbidden.Metadata)
	require.NoError(t, enricher.EnrichObserved([]*data.CapturedPacket{legacy, packet}, []*pipeline.PacketEnvelope{nil, envelope}, BatchContext{OfflineProvenanceVersion: 1}))
	require.Equal(t, "TLS", legacy.Metadata.Protocol)
}

package enrichment

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func decodedFileFixture(t *testing.T, payload []byte, at, high time.Time, missing bool) (*data.CapturedPacket, *pipeline.PacketEnvelope) {
	t.Helper()
	raw := serializeEnrichmentPacket(1, layers.IPProtocolTCP, 19000, 19001, payload)
	ci := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}
	original := ci
	if missing {
		original.Timestamp = time.Time{}
	}
	value := packetwire.OfflineProvenance{CaptureEpoch: "file-pass", ObservationTime: high, ObservationTimeKnown: true, Representation: packetwire.OfflineOriginal, Packet: offline.PacketProvenance{
		SourcePath: "same.pcapng", Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureByteOrder(1), Snaplen: 65535, LinkType: uint32(layers.LinkTypeEthernet), TimestampResolutionBase: 10, TimestampResolutionExponent: 6, TimestampMissing: missing}, OriginalCapture: original, EffectiveCapture: ci, OriginalLinkType: layers.LinkTypeEthernet, EffectiveLinkType: layers.LinkTypeEthernet}}
	sidecar, err := packetwire.OfflineProvenanceToProto(value)
	require.NoError(t, err)
	physical := &data.CapturedPacket{Data: raw, LinkType: uint32(layers.LinkTypeEthernet), TimestampNs: packetwire.OfflineLegacyTimestamp(original.Timestamp), CaptureLength: uint32(len(raw)), OriginalLength: uint32(len(raw)), OfflineProvenance: sidecar}
	envelope, err := grpcadapter.FromCapturedPacketWithOfflineProvenance(physical, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC, NodeID: "hunter", ProducerSessionID: "session", CaptureEpoch: "transport-epoch"})
	require.NoError(t, err)
	require.Equal(t, pipeline.SourceGRPC, envelope.Source.Kind)
	require.ErrorIs(t, packetwire.RejectOfflineProvenancePacket(physical), packetwire.ErrOfflineProvenanceUnsupported)
	// Internal analysis APIs receive a borrowed view carrier alongside the
	// explicitly decoded envelope. The legacy decoder remains closed to sidecars.
	carrier := &data.CapturedPacket{Data: envelope.Data, LinkType: uint32(envelope.LinkType), CaptureLength: uint32(envelope.CaptureLength), OriginalLength: uint32(envelope.OriginalLength)}
	return carrier, envelope
}

func TestOwnedEnricherDecodedFileScopeIsolation(t *testing.T) {
	owner, err := detector.NewScopedSet(detector.DefaultLimits(), nil)
	require.NoError(t, err)
	t.Cleanup(owner.Shutdown)
	enricher := NewOwnedEnricher(owner)
	at := time.Unix(-1000, 3)
	enrich := func(payload []byte, change func(*pipeline.PacketEnvelope)) *data.PacketMetadata {
		carrier, envelope := decodedFileFixture(t, payload, at, at, false)
		if change != nil {
			change(envelope)
		}
		before := envelope.Source
		require.NoError(t, enricher.EnrichObserved([]*data.CapturedPacket{carrier}, []*pipeline.PacketEnvelope{envelope}, BatchContext{LegacyOwner: "stream"}))
		require.Equal(t, before, envelope.Source)
		require.Equal(t, pipeline.SourceGRPC, envelope.Source.Kind)
		return carrier.Metadata
	}
	require.Equal(t, "TLS", enrich(scopedTLS, nil).Protocol)
	require.Equal(t, "TLS", enrich([]byte("unrecognized"), nil).Protocol)
	for name, change := range map[string]func(*observationscope.Facts){
		"duplicate file argument": func(f *observationscope.Facts) { f.FileArgumentIndex = 1 },
		"section":                 func(f *observationscope.Facts) { f.FileSectionID = 1 },
		"interface":               func(f *observationscope.Facts) { f.FileInterfaceID = 1 },
		"unknown interface zero":  func(f *observationscope.Facts) { f.FileInterfaceIDKnown = false },
		"next file pass":          func(f *observationscope.Facts) { f.CaptureEpoch = "next-file-pass" },
	} {
		t.Run(name, func(t *testing.T) {
			require.Nil(t, enrich([]byte("unrecognized"), func(e *pipeline.PacketEnvelope) {
				facts := e.Source.ObservationScope.Facts()
				change(&facts)
				e.Source.ObservationScope, err = observationscope.New(facts)
				require.NoError(t, err)
			}))
		})
	}
	require.Equal(t, "TLS", enrich([]byte("unrecognized"), func(e *pipeline.PacketEnvelope) { e.Source.CaptureEpoch = "rotated-transport" }).Protocol)
	require.Nil(t, enrich([]byte("unrecognized"), func(e *pipeline.PacketEnvelope) { e.Source.PacketProvenance = nil }), "sidecarless remote state stays separate")
	// A live packet with the same tuple and source strings retains its ordinary
	// wire namespace and live clock, rather than sharing file analysis state.
	packet, envelope := scopedFixture(t, []byte("unrecognized"), at, at, observationscope.Facts{})
	envelope.Source = pipeline.SourceProvenance{Kind: pipeline.SourceGRPC, NodeID: "hunter", ProducerSessionID: "session", CaptureEpoch: "transport-epoch"}
	require.NoError(t, enricher.EnrichObserved([]*data.CapturedPacket{packet}, []*pipeline.PacketEnvelope{envelope}, BatchContext{TrustedOrigin: true}))
	require.Nil(t, packet.Metadata)
}

func TestDecodedFileRecipeBackedPhysicalEncapsulation(t *testing.T) {
	carrier, envelope := decodedFileFixture(t, scopedTLS, time.Unix(1, 0), time.Unix(1, 0), false)
	packet := gopacket.NewPacket(carrier.Data, layers.LayerTypeEthernet, gopacket.Default)
	recipe := packetview.Recipe{Version: 1, Steps: []packetview.Step{{Kind: packetview.VXLAN}}}
	withTunnel := func(vni uint32) string {
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
		udp := &layers.UDP{SrcPort: 12345, DstPort: 4789}
		require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
			&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4},
			ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: vni}, gopacket.Payload(carrier.Data)))
		raw := buffer.Bytes()
		ci := gopacket.CaptureInfo{Timestamp: envelope.CaptureTime, CaptureLength: len(raw), Length: len(raw)}
		var err error
		envelope.Original, err = packetview.NewOriginalRecord(raw, layers.LinkTypeEthernet, ci, recipe)
		require.NoError(t, err)
		envelope.Source.PacketProvenance.Derived = true
		envelope.Source.PacketProvenance.OriginalCapture = ci
		envelope.Source.PacketProvenance.ViewRecipe = &recipe
		_, namespace := observationNamespace(envelope.Source, envelope, packet, BatchContext{})
		return namespace
	}
	first := withTunnel(777)
	second := withTunnel(778)
	require.NotEqual(t, first, second, "original recipe-backed VXLAN identity survives the same effective inner tuple")
	require.Equal(t, first, withTunnel(777))
	envelope.Original = nil
	_, representative := observationNamespace(envelope.Source, envelope, packet, BatchContext{})
	require.NotEqual(t, first, representative)
	require.NotEqual(t, second, representative)
}

func TestOwnedEnricherDecodedFileExactObservationClock(t *testing.T) {
	for name, at := range map[string]time.Time{"go-zero": {}, "wide": time.Date(2500, 1, 1, 0, 0, 0, 1, time.UTC), "negative": time.Unix(-1000, 3)} {
		for _, missing := range []bool{false, true} {
			t.Run(name+"/missing="+map[bool]string{false: "false", true: "true"}[missing], func(t *testing.T) {
				owner, err := detector.NewScopedSet(detector.DefaultLimits(), func() time.Time { return at.Add(24 * time.Hour) })
				require.NoError(t, err)
				t.Cleanup(owner.Shutdown)
				enricher := NewOwnedEnricher(owner)
				enrich := func(payload []byte, effective, high time.Time, highKnown bool) *data.PacketMetadata {
					carrier, envelope := decodedFileFixture(t, payload, effective, high, missing)
					envelope.Source.ObservationTimeKnown = highKnown
					require.NoError(t, enricher.EnrichObserved([]*data.CapturedPacket{carrier}, []*pipeline.PacketEnvelope{envelope}, BatchContext{}))
					require.Equal(t, pipeline.SourceGRPC, envelope.Source.Kind)
					return carrier.Metadata
				}
				require.Equal(t, "TLS", enrich(scopedTLS, at, at, true).Protocol)
				require.Equal(t, "TLS", enrich([]byte("unrecognized"), at, at, true).Protocol, "file clocks never sample wall time, including explicitly known Go zero")
				require.Nil(t, enrich([]byte("unrecognized"), at.Add(-time.Second), at.Add(10*time.Minute), true))
				require.Nil(t, enrich([]byte("unrecognized"), at, at, false), "effective fallback cannot move established high-water backwards")
			})
		}
	}
}

func TestOwnedEnricherDecodedFileOriginTrustIsolation(t *testing.T) {
	owner, err := detector.NewScopedSet(detector.DefaultLimits(), nil)
	require.NoError(t, err)
	t.Cleanup(owner.Shutdown)
	enricher := NewOwnedEnricher(owner)
	enrich := func(payload []byte, legacyOwner string, trusted bool, change func(*pipeline.PacketEnvelope)) *data.PacketMetadata {
		carrier, envelope := decodedFileFixture(t, payload, time.Unix(1, 0), time.Unix(1, 0), false)
		if change != nil {
			change(envelope)
		}
		require.NoError(t, enricher.EnrichObserved([]*data.CapturedPacket{carrier}, []*pipeline.PacketEnvelope{envelope}, BatchContext{LegacyOwner: legacyOwner, TrustedOrigin: trusted}))
		return carrier.Metadata
	}
	require.Equal(t, "TLS", enrich(scopedTLS, "untrusted-a", false, nil).Protocol)
	require.Equal(t, "TLS", enrich([]byte("unrecognized"), "untrusted-a", false, nil).Protocol)
	require.Nil(t, enrich([]byte("unrecognized"), "untrusted-b", false, nil), "self-claimed file epoch and origin cannot share state across untrusted owners")
	require.Nil(t, enrich([]byte("unrecognized"), "trusted-a", true, nil), "trusted state stays separate from earlier self-claims")
	require.Equal(t, "TLS", enrich(scopedTLS, "trusted-a", true, nil).Protocol)
	require.Equal(t, "TLS", enrich([]byte("unrecognized"), "trusted-reconnect", true, func(e *pipeline.PacketEnvelope) { e.Source.CaptureEpoch = "new-transport" }).Protocol)
	for _, change := range []func(*pipeline.PacketEnvelope){
		func(e *pipeline.PacketEnvelope) { e.Source.NodeID = "" },
		func(e *pipeline.PacketEnvelope) { e.Source.ProducerSessionID = "" },
		func(e *pipeline.PacketEnvelope) {
			e.Source.NodeID = strings.Repeat("n", observationscope.MaxIdentifierBytes+1)
		},
		func(e *pipeline.PacketEnvelope) { e.Source.ProducerSessionID = string([]byte{255}) },
		func(e *pipeline.PacketEnvelope) {
			facts := e.Source.ObservationScope.Facts()
			facts.CaptureEpoch = ""
			e.Source.ObservationScope, err = observationscope.New(facts)
			require.NoError(t, err)
		},
	} {
		require.Equal(t, "TLS", enrich(scopedTLS, "incomplete-a", true, change).Protocol)
		require.Nil(t, enrich([]byte("unrecognized"), "incomplete-b", true, change), "incomplete origin or physical epoch retains owner isolation")
	}
}

func TestDecodedFileUnknownEpochAndRepresentativeFacts(t *testing.T) {
	carrier, envelope := decodedFileFixture(t, scopedTLS, time.Unix(1, 0), time.Unix(1, 0), false)
	packet := gopacket.NewPacket(carrier.Data, layers.LayerTypeEthernet, gopacket.Default)
	facts := envelope.Source.ObservationScope.Facts()
	facts.CaptureEpoch = ""
	var err error
	envelope.Source.ObservationScope, err = observationscope.New(facts)
	require.NoError(t, err)
	timeline, namespace := observationNamespace(envelope.Source, envelope, packet, BatchContext{LegacyOwner: "stream"})
	envelope.Source.CaptureEpoch = "other-transport"
	otherTimeline, otherNamespace := observationNamespace(envelope.Source, envelope, packet, BatchContext{LegacyOwner: "stream"})
	require.Equal(t, timeline, otherTimeline)
	require.Equal(t, namespace, otherNamespace)
	require.Empty(t, envelope.Source.ObservationScope.CaptureEpoch())
	known := facts
	known.CaptureEpoch = "other-transport"
	envelope.Source.ObservationScope, err = observationscope.New(known)
	require.NoError(t, err)
	knownTimeline, _ := observationNamespace(envelope.Source, envelope, packet, BatchContext{LegacyOwner: "stream"})
	require.NotEqual(t, timeline, knownTimeline, "a known physical epoch differs from unknown, even when equal to transport text")

	_, physicalNamespace := observationNamespace(envelope.Source, envelope, packet, BatchContext{})
	envelope.Source.PacketProvenance.Derived = true
	_, representativeNamespace := observationNamespace(envelope.Source, envelope, packet, BatchContext{})
	require.NotEqual(t, physicalNamespace, representativeNamespace, "representative bytes cannot claim the original frame's encapsulation or IP version")
	// A separately owned original restores physical scope even for a derived
	// view; the original remains authoritative instead of representative bytes.
	envelope.Original, err = packetview.NewOriginalRecord(envelope.Data, envelope.LinkType, envelope.Packet().Metadata().CaptureInfo, packetview.Recipe{Version: 1})
	require.NoError(t, err)
	_, originalNamespace := observationNamespace(envelope.Source, envelope, packet, BatchContext{})
	require.Equal(t, physicalNamespace, originalNamespace)
	require.Equal(t, pipeline.SourceGRPC, envelope.Source.Kind)
}

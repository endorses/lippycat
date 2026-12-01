package enrichment

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

var scopedTLS = []byte{0x16, 3, 1, 0, 0x10, 1, 0, 0, 0x0c, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0}

func scopedFixture(t *testing.T, payload []byte, at, observation time.Time, facts observationscope.Facts) (*data.CapturedPacket, *pipeline.PacketEnvelope) {
	t.Helper()
	raw := serializeEnrichmentPacket(1, layers.IPProtocolTCP, 19000, 19001, payload)
	packet := gopacket.NewPacket(raw, layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}
	envelope := pipeline.NewDecodedPacketEnvelope(packet, layers.LinkTypeEthernet)
	scope, err := observationscope.New(facts)
	require.NoError(t, err)
	envelope.Source = pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, ObservationScope: scope, ObservationTime: observation, ObservationTimeKnown: true}
	return &data.CapturedPacket{Data: raw, LinkType: uint32(layers.LinkTypeEthernet), TimestampNs: at.UnixNano(), CaptureLength: uint32(len(raw)), OriginalLength: uint32(len(raw))}, envelope
}

func TestOwnedEnricherNativeScopeAndOrderedObservationClock(t *testing.T) {
	owner, err := detector.NewScopedSet(detector.Limits{MaxFlows: 32, MaxCacheEntries: 32, MaxSIPIPPairs: 32}, nil)
	require.NoError(t, err)
	t.Cleanup(owner.Shutdown)
	enricher := NewOwnedEnricher(owner)
	first := time.Unix(-1000, 3)
	facts := observationscope.Facts{NodeID: "tap", CaptureEpoch: "pass", InterfaceName: "a", FileArgumentIndexKnown: true}
	enrich := func(payload []byte, at, high time.Time, source observationscope.Facts) *data.PacketMetadata {
		packet, envelope := scopedFixture(t, payload, at, high, source)
		require.NoError(t, enricher.EnrichObserved([]*data.CapturedPacket{packet}, []*pipeline.PacketEnvelope{envelope}, BatchContext{HistoricalReplay: true}))
		return packet.Metadata
	}
	require.Equal(t, "TLS", enrich(scopedTLS, first, first, facts).Protocol)
	require.Equal(t, "TLS", enrich([]byte("unrecognized"), first, first, facts).Protocol)
	for _, change := range []func(*observationscope.Facts){
		func(f *observationscope.Facts) { f.InterfaceName = "b" },
		func(f *observationscope.Facts) { f.FileArgumentIndex = 1 },
		func(f *observationscope.Facts) { f.CaptureEpoch = "next-pass" },
		func(f *observationscope.Facts) { f.ObservationDomainKnown, f.ObservationDomain = true, 0 },
	} {
		other := facts
		change(&other)
		require.Nil(t, enrich([]byte("unrecognized"), first, first, other), "exact native identity must isolate cached detection")
	}
	// A BPF-excluded future record advances the accepted record's explicit stamp,
	// although its physical capture timestamp goes backwards.
	require.Nil(t, enrich([]byte("unrecognized"), first.Add(-time.Second), first.Add(10*time.Minute), facts))
	require.Nil(t, enrich([]byte("unrecognized"), first, first, facts), "old timestamp cannot revive TLS cache")
}

func TestOwnedEnricherUnknownStreamsAndKnownReconnect(t *testing.T) {
	owner, err := detector.NewScopedSet(detector.DefaultLimits(), nil)
	require.NoError(t, err)
	t.Cleanup(owner.Shutdown)
	enricher := NewOwnedEnricher(owner)
	at := time.Unix(0, 0)
	enrich := func(payload []byte, context BatchContext) *data.PacketMetadata {
		packet, _ := scopedFixture(t, payload, at, at, observationscope.Facts{})
		require.NoError(t, enricher.EnrichObserved([]*data.CapturedPacket{packet}, nil, context))
		return packet.Metadata
	}
	context := BatchContext{HistoricalReplay: true, TrustedOrigin: true, LegacyOwner: "stream-a", Source: pipeline.SourceProvenance{NodeID: "hunter"}}
	require.Equal(t, "TLS", enrich(scopedTLS, context).Protocol)
	require.Equal(t, "TLS", enrich([]byte("unrecognized"), context).Protocol)
	context.LegacyOwner = "stream-b"
	require.Nil(t, enrich([]byte("unrecognized"), context))
	context.Source.ProducerSessionID, context.Source.CaptureEpoch = "session", "epoch"
	require.Equal(t, "TLS", enrich(scopedTLS, context).Protocol)
	context.LegacyOwner = "reconnected-stream"
	require.Equal(t, "TLS", enrich([]byte("unrecognized"), context).Protocol)
	context.HistoricalReplay = false
	require.Nil(t, enrich([]byte("unrecognized"), context), "current live delivery cannot reuse historical state for the same epoch")
}

func TestOwnedEnricherVerifiedLiveTCPScopeSurvivesDurableReconnect(t *testing.T) {
	owner, err := detector.NewScopedSet(detector.DefaultLimits(), nil)
	require.NoError(t, err)
	t.Cleanup(owner.Shutdown)
	enricher := NewOwnedEnricher(owner)
	at := time.Unix(1000, 0)
	facts := observationscope.Facts{
		NodeID: "hunter", ProducerSessionID: "session", CaptureEpoch: "native-activation",
		InterfaceName: "eth0", LiveHandleIndexKnown: true,
	}
	enrich := func(payload []byte, scope observationscope.Facts, trusted, attached bool, transportOwner string) *data.PacketMetadata {
		packet, envelope := scopedFixture(t, payload, at, at, scope)
		envelope.Source.Kind = pipeline.SourceGRPC
		envelope.Source.NodeID, envelope.Source.ProducerSessionID = scope.NodeID, scope.ProducerSessionID
		envelope.Source.CaptureEpoch, envelope.Source.InterfaceName = "durable-epoch", scope.InterfaceName
		envelope.LiveTCPProvenance = &packetview.LiveTCPProvenance{
			CaptureEpoch: scope.CaptureEpoch, HandleIndex: scope.LiveHandleIndex, PolicyGeneration: 1, CompletionOrdinal: 1,
		}
		if attached {
			record, err := packetview.NewOriginalRecord(packet.Data, layers.LinkTypeEthernet, envelope.Packet().Metadata().CaptureInfo, packetview.Recipe{Version: packetview.Version})
			require.NoError(t, err)
			envelope.TCPOriginals = packetview.TCPOriginals{record}
			envelope.TCPOriginalOrdinals = []uint64{1}
		}
		context := BatchContext{TrustedOrigin: trusted, HistoricalReplay: true, LegacyOwner: transportOwner}
		require.NoError(t, enricher.EnrichObserved([]*data.CapturedPacket{packet}, []*pipeline.PacketEnvelope{envelope}, context))
		return packet.Metadata
	}
	nonSignature := []byte("unrecognized")
	require.Equal(t, "TLS", enrich(scopedTLS, facts, true, true, "first-stream").GetProtocol())
	require.Equal(t, "TLS", enrich(nonSignature, facts, true, true, "reconnected-stream").GetProtocol())
	for name, change := range map[string]func(*observationscope.Facts){
		"distinct native activation": func(other *observationscope.Facts) { other.CaptureEpoch = "next-activation" },
		"distinct native handle":     func(other *observationscope.Facts) { other.LiveHandleIndex = 1 },
		"distinct hunter":            func(other *observationscope.Facts) { other.NodeID = "other-hunter" },
		"distinct producer session":  func(other *observationscope.Facts) { other.ProducerSessionID = "other-session" },
	} {
		t.Run(name, func(t *testing.T) {
			other := facts
			change(&other)
			require.Nil(t, enrich(nonSignature, other, true, true, "reconnected-stream"))
		})
	}
	require.Nil(t, enrich(nonSignature, facts, false, true, "reconnected-stream"))
	require.Nil(t, enrich(nonSignature, facts, true, false, "reconnected-stream"))
}

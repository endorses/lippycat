package eventanalysis

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/flowid"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

func uidScopeDNSOutput(t *testing.T, dispatcher *events.Dispatcher, sink *memorySink) []events.DNSEvent {
	t.Helper()
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var output []events.DNSEvent
	for _, event := range sink.events {
		if dns, ok := event.(events.DNSEvent); ok {
			output = append(output, dns)
		}
	}
	return output
}

func TestUIDScopeSeparatesSuppliedNamespacesAndPreservesReverseIdentity(t *testing.T) {
	runtime, dispatcher, sink := testRuntime(t, 128)
	t.Cleanup(runtime.Close)
	base, variants := associationScopeVariants(t)
	scopes := []observationscope.Scope{base}
	for _, variant := range variants {
		scopes = append(scopes, variant)
	}
	at := time.Unix(23000, 0)
	for _, scope := range scopes {
		source := Source{NodeID: "node", CaptureSource: "logical", ObservationScope: scope}
		forward, reverse := packet(at), packet(at)
		reverse.Metadata.SrcIp, reverse.Metadata.DstIp = forward.Metadata.DstIp, forward.Metadata.SrcIp
		reverse.Metadata.SrcPort, reverse.Metadata.DstPort = forward.Metadata.DstPort, forward.Metadata.SrcPort
		require.NoError(t, runtime.ObserveCaptured(source, []*data.CapturedPacket{forward, reverse}))
	}
	dns := uidScopeDNSOutput(t, dispatcher, sink)
	require.Len(t, dns, 2*len(scopes))
	uids := make(map[string]bool, len(scopes))
	for i, scope := range scopes {
		forward, reverse := dns[i*2].Envelope(), dns[i*2+1].Envelope()
		require.NotEmpty(t, forward.UID)
		require.Equal(t, forward.UID, reverse.UID)
		require.Equal(t, forward.CommunityID, reverse.CommunityID)
		require.Equal(t, dns[0].Envelope().CommunityID, forward.CommunityID)
		require.False(t, uids[forward.UID], "distinct supplied observation namespace borrowed another flow UID")
		uids[forward.UID] = true
		require.Equal(t, scope, forward.Provenance.ObservationScope)
		require.Equal(t, scope, reverse.Provenance.ObservationScope)
	}
	runtime.EOF()
	require.NoError(t, dispatcher.Close(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	connections := make(map[string]events.ConnEvent)
	for _, event := range sink.events {
		if connection, ok := event.(events.ConnEvent); ok {
			connections[connection.Envelope().UID] = connection
		}
	}
	require.Len(t, connections, len(scopes))
	for uid := range uids {
		connection, ok := connections[uid]
		require.True(t, ok)
		require.EqualValues(t, 1, connection.OriginPackets)
		require.EqualValues(t, 1, connection.ResponsePackets)
	}
}

func TestUIDScopeSharesOnlyExplicitMirrorEquivalence(t *testing.T) {
	runtime, dispatcher, sink := testRuntime(t, 32)
	t.Cleanup(runtime.Close)
	at := time.Unix(24000, 0)
	facts := observationscope.Facts{NodeID: "node", ProducerSessionID: "session", CaptureEpoch: "capture", InterfaceName: "mirror-a", InterfaceIndex: 1, InterfaceIndexKnown: true, ObservationDomainKnown: true, EncapsulationKnown: true}
	first := Source{NodeID: "node", CaptureSource: "mirror-a", InterfaceName: "mirror-a", ObservationScope: associationObservationScope(t, facts)}
	facts.InterfaceName, facts.InterfaceIndex = "mirror-b", 2
	mirror := Source{NodeID: "node", CaptureSource: "mirror-b", InterfaceName: "mirror-b", ObservationScope: associationObservationScope(t, facts)}
	unknown := mirror
	facts.ObservationDomainKnown = false
	unknown.ObservationScope = associationObservationScope(t, facts)
	for _, source := range []Source{first, mirror, unknown} {
		require.NoError(t, runtime.ObserveCaptured(source, []*data.CapturedPacket{packet(at)}))
	}
	dns := uidScopeDNSOutput(t, dispatcher, sink)
	require.Len(t, dns, 3)
	require.Equal(t, dns[0].Envelope().UID, dns[1].Envelope().UID)
	require.NotEqual(t, dns[0].Envelope().UID, dns[2].Envelope().UID)
	require.NotEqual(t, dns[0].Envelope().Provenance.ObservationScope, dns[1].Envelope().Provenance.ObservationScope, "UID equivalence must not rewrite physical provenance")
	for _, event := range dns {
		require.Equal(t, dns[0].Envelope().CommunityID, event.Envelope().CommunityID)
	}
	require.NoError(t, dispatcher.Close(context.Background()))
}

func TestUIDScopeInvalidSourcePreservesStatelessOutputWithoutCache(t *testing.T) {
	runtime, dispatcher, sink := testRuntime(t, 32)
	t.Cleanup(runtime.Close)
	at := time.Unix(25000, 0)
	require.NoError(t, runtime.ObserveCaptured(Source{NodeID: "node", CaptureSource: "valid"}, []*data.CapturedPacket{packet(at)}))
	before := runtime.identity.Stats()
	for i := 0; i < 2; i++ {
		require.NoError(t, runtime.ObserveCaptured(Source{NodeID: "node", CaptureEpoch: string([]byte{0xff})}, []*data.CapturedPacket{packet(at)}))
	}
	require.Equal(t, before, runtime.identity.Stats(), "invalid namespace cannot look up, refresh or admit a cached UID")
	dns := uidScopeDNSOutput(t, dispatcher, sink)
	require.Len(t, dns, 3)
	require.NotEmpty(t, dns[0].Envelope().UID)
	for _, event := range dns[1:] {
		require.Empty(t, event.Envelope().UID)
		require.Equal(t, dns[0].Envelope().CommunityID, event.Envelope().CommunityID)
		require.True(t, at.Equal(event.Envelope().Timestamp))
	}
	require.NoError(t, dispatcher.Close(context.Background()))
}

func TestUIDScopeNativeTLSCompletionAndConnectionAgree(t *testing.T) {
	runtime, dispatcher, sink := testRuntime(t, 64)
	t.Cleanup(runtime.Close)
	at := time.Unix(26000, 0)
	var scopes []observationscope.Scope
	for _, epoch := range []string{"capture-a", "capture-b"} {
		scopes = append(scopes, associationObservationScope(t, observationscope.Facts{ProducerSessionID: "session", CaptureEpoch: epoch, EncapsulationKnown: true}))
	}
	for _, scope := range scopes {
		source := Source{NodeID: "node", CaptureSource: "physical", ObservationScope: scope}
		require.NoError(t, runtime.ObservePacket(source, tcpPacket(t, 40000, 443, 1000, true, nil, at)))
		hello := testClientHello()
		require.NoError(t, runtime.ObservePacket(source, tcpPacket(t, 40000, 443, 1001, false, hello[:5], at.Add(time.Second))))
		require.NoError(t, runtime.ObservePacket(source, tcpPacket(t, 40000, 443, 1006, false, hello[5:], at.Add(2*time.Second))))
	}
	runtime.EOF()
	require.NoError(t, dispatcher.Close(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	tls := make(map[observationscope.Scope]events.Envelope)
	conn := make(map[observationscope.Scope]events.Envelope)
	for _, event := range sink.events {
		switch event.(type) {
		case events.TLSEvent:
			tls[event.Envelope().Provenance.ObservationScope] = event.Envelope()
		case events.ConnEvent:
			conn[event.Envelope().Provenance.ObservationScope] = event.Envelope()
		}
	}
	require.Len(t, tls, 2)
	require.Len(t, conn, 2)
	for _, scope := range scopes {
		require.NotEmpty(t, tls[scope].UID)
		require.Equal(t, conn[scope].UID, tls[scope].UID)
		require.True(t, at.Add(2*time.Second).Equal(tls[scope].Timestamp))
	}
	require.NotEqual(t, tls[scopes[0]].UID, tls[scopes[1]].UID)
	require.Equal(t, tls[scopes[0]].CommunityID, tls[scopes[1]].CommunityID)
}

func TestUIDScopeUnknownAndKnownEmptyRemainDistinct(t *testing.T) {
	runtime, dispatcher, sink := testRuntime(t, 32)
	t.Cleanup(runtime.Close)
	at := time.Unix(27000, 0)
	for _, scope := range []observationscope.Scope{{}, associationObservationScope(t, observationscope.Facts{EncapsulationKnown: true})} {
		require.NoError(t, runtime.ObserveCaptured(Source{NodeID: "node", ObservationScope: scope}, []*data.CapturedPacket{packet(at)}))
	}
	dns := uidScopeDNSOutput(t, dispatcher, sink)
	require.Len(t, dns, 2)
	require.NotEqual(t, dns[0].Envelope().UID, dns[1].Envelope().UID)
	// The runtime's observed namespace also remains separate from legacy direct
	// cache consumers, even when all optional source facts are unavailable.
	tuple, err := FlowTuple(packet(at).Metadata)
	require.NoError(t, err)
	legacy, err := runtime.identity.LookupObservedDomain(tuple, at, runtime.domain)
	require.NoError(t, err)
	require.NotEqual(t, dns[0].Envelope().UID, legacy.UID)
	community, err := flowid.CommunityID(tuple, runtime.cfg.Flow.Seed)
	require.NoError(t, err)
	require.Equal(t, community, legacy.CommunityID)
	require.NoError(t, dispatcher.Close(context.Background()))
}

func TestUIDScopeKnownZeroAndTunnelEndpointsRemainDistinct(t *testing.T) {
	runtime, dispatcher, sink := testRuntime(t, 64)
	t.Cleanup(runtime.Close)
	base, _ := associationScopeVariants(t)
	changes := []func(*observationscope.Facts){
		func(*observationscope.Facts) {},
		func(f *observationscope.Facts) { f.InterfaceIndex, f.InterfaceIndexKnown = 0, false },
		func(f *observationscope.Facts) { f.InterfaceIndex, f.InterfaceIndexKnown = 0, true },
		func(f *observationscope.Facts) {
			layer, err := observationscope.NewVXLANLayer(netip.MustParseAddrPort("192.0.2.9:40000"), netip.MustParseAddrPort("192.0.2.2:4789"), 77)
			require.NoError(t, err)
			f.Layers[1] = layer
		},
		func(f *observationscope.Facts) {
			layer, err := observationscope.NewESPLayer(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 1235)
			require.NoError(t, err)
			f.Layers[2] = layer
		},
		func(f *observationscope.Facts) {
			layer, err := observationscope.NewESPLayer(netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("192.0.2.2"), 1234)
			require.NoError(t, err)
			f.Layers[2] = layer
		},
	}
	for _, change := range changes {
		facts := base.Facts()
		change(&facts)
		source := Source{NodeID: "node", CaptureSource: "logical", ObservationScope: associationObservationScope(t, facts)}
		require.NoError(t, runtime.ObserveCaptured(source, []*data.CapturedPacket{packet(time.Unix(28000, 0))}))
	}
	dns := uidScopeDNSOutput(t, dispatcher, sink)
	require.Len(t, dns, len(changes))
	seen := make(map[string]bool)
	for _, event := range dns {
		require.NotEmpty(t, event.Envelope().UID)
		require.False(t, seen[event.Envelope().UID])
		seen[event.Envelope().UID] = true
		require.Equal(t, dns[0].Envelope().CommunityID, event.Envelope().CommunityID)
	}
	runtime.Close()
	require.NoError(t, dispatcher.Close(context.Background()))
}

func TestUIDScopeProducerFallbackHonorsTypedSourceOverride(t *testing.T) {
	runtime, dispatcher, sink := testRuntime(t, 32)
	t.Cleanup(runtime.Close)
	typed := associationObservationScope(t, observationscope.Facts{ProducerSessionID: "session-a"})
	sources := []Source{
		{NodeID: "node", ProducerSessionID: "session-a"},
		{NodeID: "node", ProducerSessionID: "session-b"},
		{NodeID: "node", ProducerSessionID: "session-a", ObservationScope: typed},
		{NodeID: "node", ProducerSessionID: "session-b", ObservationScope: typed},
	}
	for _, source := range sources {
		require.NoError(t, runtime.ObserveCaptured(source, []*data.CapturedPacket{packet(time.Unix(29000, 0))}))
	}
	dns := uidScopeDNSOutput(t, dispatcher, sink)
	require.Len(t, dns, 4)
	require.NotEqual(t, dns[0].Envelope().UID, dns[1].Envelope().UID)
	require.Equal(t, dns[0].Envelope().UID, dns[2].Envelope().UID)
	require.Equal(t, dns[2].Envelope().UID, dns[3].Envelope().UID, "supplied physical session wins over fallback transport identity")
	runtime.Close()
	require.NoError(t, dispatcher.Close(context.Background()))
}

func TestUIDScopeLifecycleRetainsEOFButSeparatesDomainRetirementAndReset(t *testing.T) {
	runtime, dispatcher, sink := testRuntime(t, 64)
	t.Cleanup(runtime.Close)
	at := time.Unix(30000, 0)
	observe := func(kind pipeline.SourceKind, epoch string) {
		info, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 40000, 53, canonicalDNSPayload(t, 1, "identity.example.test", false), at)
		require.NoError(t, err)
		envelope := captureadapter.FromPacketInfo(info, kind)
		envelope.Source.CaptureEpoch = epoch
		require.NoError(t, runtime.ObserveEnvelopes(Source{NodeID: "node"}, []*pipeline.PacketEnvelope{envelope}))
	}
	observe(pipeline.SourceLiveCapture, "")
	observe(pipeline.SourcePCAPReplay, "")
	runtime.EOF() // This existing API flushes summaries without clearing IDs.
	observe(pipeline.SourceLiveCapture, "")
	observe(pipeline.SourcePCAPReplay, "")
	runtime.EOFDomain(clockdomain.Replay) // Explicit selected-domain retirement clears IDs.
	observe(pipeline.SourceLiveCapture, "")
	observe(pipeline.SourcePCAPReplay, "")
	require.NoError(t, runtime.Reset())
	observe(pipeline.SourceLiveCapture, "")
	observe(pipeline.SourceLiveCapture, "new-pass")
	dns := uidScopeDNSOutput(t, dispatcher, sink)
	require.Len(t, dns, 8)
	uid := func(index int) string { return dns[index].Envelope().UID }
	require.NotEqual(t, uid(0), uid(1))
	require.Equal(t, uid(0), uid(2))
	require.Equal(t, uid(1), uid(3))
	require.Equal(t, uid(0), uid(4))
	require.NotEqual(t, uid(1), uid(5))
	require.NotEqual(t, uid(0), uid(6))
	require.NotEqual(t, uid(6), uid(7))
	for _, event := range dns {
		require.True(t, at.Equal(event.Envelope().Timestamp))
		require.Equal(t, dns[0].Envelope().CommunityID, event.Envelope().CommunityID)
	}
	runtime.Close()
	require.NoError(t, dispatcher.Close(context.Background()))
}

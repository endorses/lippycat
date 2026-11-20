package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

type importedObservationDomain struct {
	value uint32
	known bool
}

// Ordinary gRPC event analysis uses ObserveCaptured; native envelope admission
// remains restricted to live/file capture. The roundtrip exercises the real
// SourceGRPC adapters without changing that admission contract.
func observeImportedDomain(t *testing.T, r *Runtime, path string, source Source, info capture.PacketInfo, domain importedObservationDomain, iface, hint string) {
	t.Helper()
	info.Interface = iface
	info.Packet.Metadata().CaptureLength = len(info.Packet.Data())
	info.Packet.Metadata().Length = len(info.Packet.Data())
	switch path {
	case "transported", "grpc roundtrip":
		raw := dnsReassemblyCaptured(info, hint)
		raw.ObservationDomain, raw.ObservationDomainKnown = domain.value, domain.known
		if path == "grpc roundtrip" {
			envelope, err := grpcadapter.FromCapturedPacket(raw, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC, NodeID: source.NodeID, ProducerSessionID: source.ProducerSessionID, CaptureEpoch: source.CaptureEpoch})
			require.NoError(t, err)
			require.Equal(t, pipeline.SourceGRPC, envelope.Source.Kind)
			raw, err = grpcadapter.ToCapturedPacket(envelope)
			require.NoError(t, err)
		}
		require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{raw}))
	case "native envelopes":
		envelope := captureadapter.FromPacketInfo(info, pipeline.SourceLiveCapture)
		envelope.Source.ObservationDomain, envelope.Source.ObservationDomainKnown = domain.value, domain.known
		require.NoError(t, r.ObserveEnvelopes(source, []*pipeline.PacketEnvelope{envelope}))
	default:
		t.Fatalf("unknown domain ingress %q", path)
	}
}

func TestObservationDomainImportSeparatesNTPAssociation(t *testing.T) {
	knownZero, knownOne := importedObservationDomain{0, true}, importedObservationDomain{1, true}
	for _, path := range []string{"transported", "grpc roundtrip", "native envelopes"} {
		for _, tc := range []struct {
			name                     string
			first, second            importedObservationDomain
			mirror, override, unique bool
		}{
			{name: "same known zero", first: knownZero, second: knownZero, unique: true},
			{name: "different known domains", first: knownZero, second: knownOne},
			{name: "unknown then known zero", second: knownZero},
			{name: "known zero then unknown", first: knownZero},
			{name: "unknown legacy pair", unique: true},
			{name: "unknown nonzero scalar stays unknown", first: importedObservationDomain{9, false}, unique: true},
			{name: "explicit same-domain mirrors", first: knownOne, second: knownOne, mirror: true, unique: true},
			{name: "different mirror domains", first: knownZero, second: knownOne, mirror: true},
			{name: "typed domain override", first: knownZero, second: knownOne, override: true, unique: true},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				r, dispatcher, sink := testRuntime(t, 64)
				t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
				packets, err := eventfixture.NetworkMessages()
				require.NoError(t, err)
				source := Source{NodeID: "node", ProducerSessionID: "producer", CaptureEpoch: "capture", CaptureSource: "logical"}
				if tc.override {
					source.ObservationScope = associationObservationScope(t, observationscope.Facts{ObservationDomain: 7, ObservationDomainKnown: true})
				}
				firstInterface, secondInterface := "same", "same"
				if tc.mirror {
					firstInterface, secondInterface = "mirror-a", "mirror-b"
				}
				observeImportedDomain(t, r, path, source, packets[3], tc.first, firstInterface, "ntp")
				observeImportedDomain(t, r, path, source, packets[4], tc.second, secondInterface, "ntp")
				require.NoError(t, dispatcher.Flush(context.Background()))
				sink.mu.Lock()
				defer sink.mu.Unlock()
				replies := 0
				for _, event := range sink.events {
					if reply, ok := event.(events.NTPEvent); ok && reply.Mode == 4 {
						replies++
						if tc.unique {
							require.Equal(t, events.AssociationUnique, reply.Association)
						} else {
							require.NotEqual(t, events.AssociationUnique, reply.Association)
							require.Empty(t, reply.AssociationID)
						}
					}
				}
				require.Equal(t, 1, replies)
			})
		}
	}
}

func TestObservationDomainImportPreservesFactsAndScopesUIDAndConnections(t *testing.T) {
	for _, path := range []string{"transported", "grpc roundtrip", "native envelopes"} {
		t.Run(path, func(t *testing.T) {
			r, dispatcher, sink := testRuntime(t, 64)
			t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
			at := time.Unix(45000, 0)
			vlan, err := observationscope.NewVLANLayer(0x8100, 42)
			require.NoError(t, err)
			original := associationObservationScope(t, observationscope.Facts{NodeID: "physical", ProducerSessionID: "physical-session", CaptureEpoch: "physical-epoch", IPVersion: 4, EncapsulationKnown: true, Layers: []observationscope.Layer{vlan}})
			source := Source{NodeID: "node", ProducerSessionID: "producer", CaptureEpoch: "capture", CaptureSource: "logical", ObservationScope: original}
			domains := []importedObservationDomain{{}, {0, true}, {1, true}, {0, true}}
			for _, domain := range domains {
				info, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 40000, 53, canonicalDNSPayload(t, 1, "domain.example.test", false), at)
				require.NoError(t, err)
				observeImportedDomain(t, r, path, source, info, domain, "same", "dns")
			}
			dns := uidScopeDNSOutput(t, dispatcher, sink)
			require.Len(t, dns, 4)
			require.NotEqual(t, dns[0].Envelope().UID, dns[1].Envelope().UID)
			require.NotEqual(t, dns[1].Envelope().UID, dns[2].Envelope().UID)
			require.Equal(t, dns[1].Envelope().UID, dns[3].Envelope().UID)
			for i, event := range dns {
				facts := original.Facts()
				facts.ObservationDomain, facts.ObservationDomainKnown = domains[i].value, domains[i].known
				require.Equal(t, associationObservationScope(t, facts), event.Envelope().Provenance.ObservationScope)
				require.Equal(t, dns[0].Envelope().CommunityID, event.Envelope().CommunityID)
				require.True(t, at.Equal(event.Envelope().Timestamp))
			}
			require.Equal(t, original, source.ObservationScope, "packet fallback must not mutate the supplied immutable source")
			r.EOF()
			require.NoError(t, dispatcher.Flush(context.Background()))
			sink.mu.Lock()
			defer sink.mu.Unlock()
			connections := make(map[string]events.ConnEvent)
			for _, event := range sink.events {
				if connection, ok := event.(events.ConnEvent); ok {
					connections[connection.Envelope().UID] = connection
				}
			}
			require.Len(t, connections, 3)
			require.EqualValues(t, 1, connections[dns[0].Envelope().UID].OriginPackets)
			require.EqualValues(t, 2, connections[dns[1].Envelope().UID].OriginPackets)
			require.EqualValues(t, 1, connections[dns[2].Envelope().UID].OriginPackets)
		})
	}
}

func TestObservationDomainImportTCPDoesNotBorrowAnotherDomainPrefix(t *testing.T) {
	for _, path := range []string{"transported", "grpc roundtrip", "native envelopes"} {
		for _, same := range []bool{false, true} {
			name := "different"
			if same {
				name = "same"
			}
			t.Run(path+"/"+name, func(t *testing.T) {
				r, dispatcher, sink := testRuntime(t, 64)
				t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
				at := time.Unix(46000, 0)
				source := Source{NodeID: "node", ProducerSessionID: "producer", CaptureEpoch: "capture", CaptureSource: "logical"}
				first, second := importedObservationDomain{0, true}, importedObservationDomain{1, true}
				if same {
					second = first
				}
				hello := testClientHello()
				split := 5
				observeImportedDomain(t, r, path, source, tcpPacket(t, 40000, 443, 1000, true, nil, at), first, "same", "tls")
				observeImportedDomain(t, r, path, source, tcpPacket(t, 40000, 443, 1001, false, hello[:split], at.Add(time.Second)), first, "same", "tls")
				continuation := tcpPacket(t, 40000, 443, 1001+uint32(split), false, hello[split:], at.Add(2*time.Second))
				observeImportedDomain(t, r, path, source, continuation, second, "same", "tls")
				count := func() int {
					require.NoError(t, dispatcher.Flush(context.Background()))
					sink.mu.Lock()
					defer sink.mu.Unlock()
					n := 0
					for _, event := range sink.events {
						if _, ok := event.(events.TLSEvent); ok {
							n++
						}
					}
					return n
				}
				if same {
					require.Equal(t, 1, count())
				} else {
					require.Zero(t, count(), "same tuple in another domain cannot complete the first stream")
					observeImportedDomain(t, r, path, source, continuation, first, "same", "tls")
					require.Equal(t, 1, count(), "the original domain keeps its own valid prefix")
				}
			})
		}
	}
}

func TestObservationDomainImportDoesNotAdmitGRPCAsNativeCapture(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 32)
	t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	packets, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	raw := dnsReassemblyCaptured(packets[3], "ntp")
	raw.ObservationDomainKnown = true
	envelope, err := grpcadapter.FromCapturedPacket(raw, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC})
	require.NoError(t, err)
	require.ErrorContains(t, r.ObserveEnvelopes(Source{NodeID: "node"}, []*pipeline.PacketEnvelope{envelope}), "requires local capture provenance")
	require.False(t, r.watermarkKnown)
	require.Zero(t, r.identity.Stats().Lookups)
	require.Zero(t, r.connections.Stats().Observations)
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	require.Empty(t, sink.events)
}

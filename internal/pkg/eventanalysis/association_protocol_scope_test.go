package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestNetworkAssociationsRejectSuppliedScopeBoundaries(t *testing.T) {
	packets, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	base, variants := associationScopeVariants(t)
	variants["same supplied scope"] = base
	for protocol, pair := range map[string][2]int{"dhcp": {0, 1}, "ntp": {3, 4}} {
		for name, other := range variants {
			t.Run(protocol+"/"+name, func(t *testing.T) {
				runtime, dispatcher, sink := testRuntime(t, 32)
				first := Source{NodeID: "node", CaptureSource: "logical-capture", ObservationScope: base}
				second := first
				second.ObservationScope = other
				require.NoError(t, runtime.ObservePacket(first, packets[pair[0]]))
				require.NoError(t, runtime.ObservePacket(second, packets[pair[1]]))
				runtime.Close()
				require.NoError(t, dispatcher.Close(context.Background()))
				var associations []events.AssociationStatus
				sink.mu.Lock()
				for _, event := range sink.events {
					switch value := event.(type) {
					case events.DHCPEvent:
						if protocol == "dhcp" {
							associations = append(associations, value.Association)
						}
					case events.NTPEvent:
						if protocol == "ntp" {
							associations = append(associations, value.Association)
						}
					}
				}
				sink.mu.Unlock()
				require.Len(t, associations, 2)
				require.Equal(t, events.AssociationRequest, associations[0])
				if name == "same supplied scope" {
					require.Equal(t, events.AssociationUnique, associations[1])
				} else {
					require.NotEqual(t, events.AssociationUnique, associations[1], "same tuple and transaction cannot cross supplied scope boundaries")
				}
			})
		}
	}
}

func TestNetworkAssociationsPreserveExplicitMirrorDomainEquivalence(t *testing.T) {
	packets, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	facts := observationscope.Facts{NodeID: "node", ProducerSessionID: "producer", CaptureEpoch: "epoch", ObservationDomainKnown: true, InterfaceName: "mirror-a", InterfaceIndexKnown: true, InterfaceIndex: 1}
	firstScope := associationObservationScope(t, facts)
	facts.InterfaceName = "mirror-b"
	facts.InterfaceIndex = 2
	secondScope := associationObservationScope(t, facts)
	for protocol, pair := range map[string][2]int{"dhcp": {0, 1}, "ntp": {3, 4}} {
		t.Run(protocol, func(t *testing.T) {
			runtime, dispatcher, sink := testRuntime(t, 32)
			source := Source{NodeID: "node", CaptureSource: "logical-capture", ObservationScope: firstScope}
			require.NoError(t, runtime.ObservePacket(source, packets[pair[0]]))
			source.ObservationScope = secondScope
			require.NoError(t, runtime.ObservePacket(source, packets[pair[1]]))
			runtime.Close()
			require.NoError(t, dispatcher.Close(context.Background()))
			sink.mu.Lock()
			defer sink.mu.Unlock()
			unique := 0
			for _, event := range sink.events {
				switch value := event.(type) {
				case events.DHCPEvent:
					if protocol == "dhcp" && value.Association == events.AssociationUnique {
						unique++
					}
				case events.NTPEvent:
					if protocol == "ntp" && value.Association == events.AssociationUnique {
						unique++
					}
				}
			}
			require.Equal(t, 1, unique, "physical mirror observations in one explicit domain retain existing equivalence")
		})
	}
}

func TestDNSNoticeEvidenceAndDebounceRespectSuppliedScopes(t *testing.T) {
	base, variants := associationScopeVariants(t)
	variants["same supplied scope"] = base
	for name, other := range variants {
		t.Run(name, func(t *testing.T) {
			runtime, dispatcher, sink := dnsReassemblyRuntime(t, []uint16{53}, time.Minute)
			source := Source{NodeID: "node", CaptureSource: "logical-capture", ObservationScope: base}
			at := time.Unix(1000, 0)
			observe := func(current Source, id uint16) {
				packet, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 40000, 53, canonicalDNSPayload(t, id, "scoped.example.test", false), at)
				require.NoError(t, err)
				require.NoError(t, runtime.ObservePacket(current, packet))
			}
			observe(source, 1)
			observe(source, 2)
			source.ObservationScope = other
			observe(source, 3)
			observe(source, 4)
			dns, notices := dnsReassemblyOutput(t, dispatcher, sink)
			require.Len(t, dns, 4)
			want := 2
			if name == "same supplied scope" {
				want = 1
			}
			require.Len(t, notices, want, "independent supplied scopes must not share DNS notice debounce")
			require.Equal(t, want, runtime.Stats().DNS.Domains, "all supplied scopes still use one existing detector budget")
			for _, notice := range notices {
				require.EqualValues(t, 1, notice.DNS.Queries, "each scope's first notice starts with its own evidence")
				wire, err := protoadapter.ToProto(notice)
				require.NoError(t, err)
				encoded, err := proto.Marshal(wire)
				require.NoError(t, err)
				require.NotContains(t, string(encoded), base.LocalKey())
				require.NotContains(t, string(encoded), other.LocalKey())
				require.NotContains(t, string(encoded), "event-association-v2:", "internal association namespace is not public event data")
			}
		})
	}
}

func TestDNSNoticeSharesExplicitMirrorDomainEvidence(t *testing.T) {
	runtime, dispatcher, sink := dnsReassemblyRuntime(t, []uint16{53}, time.Minute)
	facts := observationscope.Facts{NodeID: "node", CaptureEpoch: "capture", ObservationDomainKnown: true, InterfaceName: "mirror-a", InterfaceIndex: 1, InterfaceIndexKnown: true}
	source := Source{NodeID: "node", CaptureSource: "logical-capture", ObservationScope: associationObservationScope(t, facts)}
	at := time.Unix(1000, 0)
	observe := func(id uint16) {
		packet, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 40000, 53, canonicalDNSPayload(t, id, "mirror.example.test", false), at)
		require.NoError(t, err)
		require.NoError(t, runtime.ObservePacket(source, packet))
	}
	observe(1)
	facts.InterfaceName = "mirror-b"
	facts.InterfaceIndex = 2
	source.ObservationScope = associationObservationScope(t, facts)
	observe(2)
	_, notices := dnsReassemblyOutput(t, dispatcher, sink)
	require.Len(t, notices, 1)
	require.EqualValues(t, 1, runtime.Stats().DNSSuppressed)
	require.Equal(t, 1, runtime.Stats().DNS.Domains)
	reports := runtime.SuspiciousDomains(0, 10)
	require.Len(t, reports, 1)
	require.EqualValues(t, 2, reports[0].QueryCount)
}

// Invalid source identifiers retain stateless protocol observations without
// admitting them to a shared empty correlation or inventory namespace.
func TestInvalidAssociationScopeDoesNotSeedState(t *testing.T) {
	packets, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	runtime, dispatcher, sink := dnsReassemblyRuntime(t, []uint16{53}, time.Minute)
	source := Source{NodeID: "node", CaptureEpoch: string([]byte{0xff})}
	for _, index := range []int{0, 1, 3, 4} {
		require.NoError(t, runtime.ObservePacket(source, packets[index]))
	}
	packet, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 40000, 53, canonicalDNSPayload(t, 1, "invalid.example.test", false), time.Unix(1000, 0))
	require.NoError(t, err)
	require.NoError(t, runtime.ObservePacket(source, packet))
	require.Zero(t, runtime.connections.Stats().Depth)
	require.Zero(t, runtime.connections.Stats().Observations)
	require.Zero(t, runtime.Stats().DHCP.Entries)
	require.Zero(t, runtime.Stats().NTP.Entries)
	require.Zero(t, runtime.Stats().DNS.Domains)
	require.EqualValues(t, 1, runtime.Stats().Invalid, "DNS notice admission reports invalid scope once")
	dns, notices := dnsReassemblyOutput(t, dispatcher, sink)
	require.Len(t, dns, 1, "stateless DNS metadata survives invalid source scope")
	require.Empty(t, notices)
	sink.mu.Lock()
	defer sink.mu.Unlock()
	observations := 0
	for _, event := range sink.events {
		switch value := event.(type) {
		case events.DHCPEvent:
			observations++
			require.NotEqual(t, events.AssociationUnique, value.Association)
		case events.NTPEvent:
			observations++
			require.NotEqual(t, events.AssociationUnique, value.Association)
		}
	}
	require.Equal(t, 4, observations, "stateless DHCP and NTP observations survive invalid source scope")
}

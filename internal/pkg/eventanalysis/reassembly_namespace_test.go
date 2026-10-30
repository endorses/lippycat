package eventanalysis

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestNativeReassemblyNamespaceRetainsObservationFacts(t *testing.T) {
	vlan, err := observationscope.NewVLANLayer(0x8100, 7)
	require.NoError(t, err)
	vlanPriority, err := observationscope.NewVLANLayer(0x8100, 0x2007)
	require.NoError(t, err)
	vxlan, err := observationscope.NewVXLANLayer(netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("192.0.2.2:4789"), 7)
	require.NoError(t, err)
	vxlanOther, err := observationscope.NewVXLANLayer(netip.MustParseAddrPort("192.0.2.1:40001"), netip.MustParseAddrPort("192.0.2.2:4789"), 7)
	require.NoError(t, err)
	esp, err := observationscope.NewESPLayer(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 7)
	require.NoError(t, err)
	espOther, err := observationscope.NewESPLayer(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 8)
	require.NoError(t, err)
	seen := make(map[string]string)
	for _, tc := range []struct {
		name  string
		facts observationscope.Facts
	}{
		{"unknown", observationscope.Facts{}},
		{"producer", observationscope.Facts{ProducerSessionID: "producer"}},
		{"epoch", observationscope.Facts{CaptureEpoch: "epoch"}},
		{"node", observationscope.Facts{NodeID: "other"}},
		{"interface", observationscope.Facts{InterfaceName: "eth0"}},
		{"interface-zero", observationscope.Facts{InterfaceIndexKnown: true}},
		{"file", observationscope.Facts{InputFile: "input.pcapng"}},
		{"file-argument-zero", observationscope.Facts{FileArgumentIndexKnown: true}},
		{"file-section-zero", observationscope.Facts{FileSectionIDKnown: true}},
		{"file-interface-zero", observationscope.Facts{FileInterfaceIDKnown: true}},
		{"domain-zero", observationscope.Facts{ObservationDomainKnown: true}},
		{"ipv4", observationscope.Facts{IPVersion: 4}},
		{"ipv6", observationscope.Facts{IPVersion: 6}},
		{"unencapsulated", observationscope.Facts{EncapsulationKnown: true}},
		{"vlan", observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{vlan}}},
		{"vlan-priority", observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{vlanPriority}}},
		{"vxlan", observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{vxlan}}},
		{"vxlan-source-port", observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{vxlanOther}}},
		{"esp", observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{esp}}},
		{"esp-spi", observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{espOther}}},
		{"vlan-vxlan", observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{vlan, vxlan}}},
		{"vxlan-vlan", observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{vxlan, vlan}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope, err := observationscope.New(tc.facts)
			require.NoError(t, err)
			namespace, err := sourceNamespace(Source{ObservationScope: scope})
			require.NoError(t, err)
			previous, exists := seen[namespace]
			require.False(t, exists, "scope aliases %s", previous)
			seen[namespace] = tc.name
		})
	}
}

func TestNativeReassemblyDomainGroupsPhysicalMirrorsOnly(t *testing.T) {
	base := observationscope.Facts{ProducerSessionID: "producer", CaptureEpoch: "epoch", InputFile: "input.pcapng", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true, ObservationDomainKnown: true, EncapsulationKnown: true}
	source := func(name string, index uint32, logical string, mutate func(*observationscope.Facts)) Source {
		facts := base
		facts.InterfaceName, facts.InterfaceIndex, facts.InterfaceIndexKnown = name, index, true
		if mutate != nil {
			mutate(&facts)
		}
		scope, err := observationscope.New(facts)
		require.NoError(t, err)
		return Source{NodeID: "node", CaptureSource: logical, InterfaceName: name, InterfaceIndex: index, ObservationScope: scope}
	}
	a, err := sourceNamespace(source("mirror-a", 1, "mirror-a", nil))
	require.NoError(t, err)
	b, err := sourceNamespace(source("mirror-b", 2, "mirror-b", nil))
	require.NoError(t, err)
	require.Equal(t, a, b)
	for _, tc := range []struct {
		name   string
		mutate func(*observationscope.Facts)
	}{
		{"producer", func(f *observationscope.Facts) { f.ProducerSessionID = "other" }},
		{"epoch", func(f *observationscope.Facts) { f.CaptureEpoch = "next" }},
		{"file", func(f *observationscope.Facts) { f.InputFile = "other.pcapng" }},
		{"file-argument", func(f *observationscope.Facts) { f.FileArgumentIndex++ }},
		{"file-section", func(f *observationscope.Facts) { f.FileSectionID++ }},
		{"file-interface", func(f *observationscope.Facts) { f.FileInterfaceID++ }},
		{"domain", func(f *observationscope.Facts) { f.ObservationDomain++ }},
		{"encapsulation", func(f *observationscope.Facts) { f.EncapsulationKnown = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other, err := sourceNamespace(source("mirror-b", 2, "mirror-b", tc.mutate))
			require.NoError(t, err)
			require.NotEqual(t, a, other)
		})
	}
	logical, err := sourceNamespace(source("mirror-b", 2, "logical-input", nil))
	require.NoError(t, err)
	require.NotEqual(t, a, logical, "an explicit domain does not erase a logical input name")
}

func TestNativeReassemblyRejectsInvalidSourceBeforeAdmission(t *testing.T) {
	for _, invalid := range []string{strings.Repeat("x", observationscope.MaxIdentifierBytes+1), string([]byte{0xff})} {
		for _, field := range []string{"node", "epoch", "capture", "interface", "file"} {
			t.Run(field+"/"+strings.ToValidUTF8(invalid[:1], "invalid"), func(t *testing.T) {
				source := Source{}
				switch field {
				case "node":
					source.NodeID = invalid
				case "epoch":
					source.CaptureEpoch = invalid
				case "capture":
					source.CaptureSource = invalid
				case "interface":
					source.InterfaceName = invalid
				case "file":
					source.InputFile = invalid
				}
				_, err := sourceNamespace(source)
				require.ErrorIs(t, err, observationscope.ErrInvalidScope)
				r, d, _ := testRuntime(t, 16)
				defer r.Close()
				require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1000, true, nil, time.Unix(100, 0))))
				require.Empty(t, r.activeTCPFlows)
				require.EqualValues(t, 1, r.Stats().Invalid)
				require.NoError(t, d.Close(context.Background()))
			})
		}
	}
}

func TestNativeReassemblyScopeSeparatesIdenticalPacketTuples(t *testing.T) {
	r, d, sink := testRuntime(t, 64)
	defer r.Close()
	base := time.Unix(100, 0)
	scope := func(epoch string) observationscope.Scope {
		s, err := observationscope.New(observationscope.Facts{ProducerSessionID: "producer", CaptureEpoch: epoch, EncapsulationKnown: true})
		require.NoError(t, err)
		return s
	}
	a, b := Source{NodeID: "node", ObservationScope: scope("a")}, Source{NodeID: "node", ObservationScope: scope("b")}
	for _, source := range []Source{a, b} {
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1000, true, nil, base)))
	}
	require.Len(t, r.activeTCPFlows, 2)
	for _, stream := range r.activeTCPFlows {
		require.Equal(t, layers.EndpointIPv4, stream.netFlow.Src().EndpointType())
		require.Equal(t, "192.0.2.1", stream.netFlow.Src().String())
		require.Equal(t, "40000", stream.tcpFlow.Src().String())
	}
	hello, split := testClientHello(), 3
	require.NoError(t, r.ObservePacket(a, tcpPacket(t, 40000, 443, 1001, false, hello[:split], base.Add(time.Second))))
	require.NoError(t, r.ObservePacket(b, tcpPacket(t, 40000, 443, 1001+uint32(split), false, hello[split:], base.Add(2*time.Second))))
	require.NoError(t, d.Flush(context.Background()))
	sink.mu.Lock()
	for _, event := range sink.events {
		require.NotEqual(t, events.KindTLS, event.Kind(), "bytes from distinct capture epochs must not form one handshake")
	}
	sink.mu.Unlock()
	require.NoError(t, r.ObservePacket(a, tcpPacket(t, 40000, 443, 1001+uint32(split), false, hello[split:], base.Add(3*time.Second))))
	r.EOF()
	require.NoError(t, d.Close(context.Background()))
	var tlsCount int
	for _, event := range sink.events {
		if event.Kind() == events.KindTLS {
			tlsCount++
			require.Equal(t, a.ObservationScope, event.Envelope().Provenance.ObservationScope)
		}
	}
	require.Equal(t, 1, tlsCount)
}

func TestNativeReassemblyDomainMirrorsRetainCaptureMarks(t *testing.T) {
	r, d, sink := testRuntime(t, 32)
	defer r.Close()
	base := time.Unix(100, 0)
	source := func(name string, index uint32) Source {
		scope, err := observationscope.New(observationscope.Facts{
			ProducerSessionID: "producer", CaptureEpoch: "epoch", InterfaceName: name,
			InterfaceIndex: index, InterfaceIndexKnown: true, ObservationDomainKnown: true,
		})
		require.NoError(t, err)
		return Source{NodeID: "node", CaptureSource: name, InterfaceName: name, InterfaceIndex: index, ObservationScope: scope}
	}
	a, b := source("mirror-a", 1), source("mirror-b", 2)
	a.Partial, a.CaptureScope = true, events.CaptureScopeFiltered
	require.NoError(t, r.ObservePacket(a, tcpPacket(t, 40000, 80, 1000, true, nil, base)))
	request := []byte("GET /mirror HTTP/1.1\r\nHost: example.test\r\n\r\n")
	const split = 10
	require.NoError(t, r.ObservePacket(a, tcpPacket(t, 40000, 80, 1001, false, request[:split], base.Add(time.Second))))
	require.NoError(t, r.ObservePacket(b, tcpPacket(t, 40000, 80, 1001+split, false, request[split:], base.Add(2*time.Second))))
	require.Len(t, r.activeTCPFlows, 1, "the explicit observation domain groups physical mirror interfaces")
	r.EOF()
	require.NoError(t, d.Close(context.Background()))
	var count int
	for _, event := range sink.events {
		if event.Kind() != events.KindHTTP {
			continue
		}
		count++
		envelope := event.Envelope()
		require.Equal(t, b.CaptureSource, envelope.Provenance.CaptureSource)
		require.Equal(t, b.InterfaceName, envelope.Provenance.InterfaceName)
		require.Equal(t, b.ObservationScope, envelope.Provenance.ObservationScope)
		require.Equal(t, events.CaptureScopeFiltered, envelope.CaptureScope)
		require.True(t, envelope.Partial)
	}
	require.Equal(t, 1, count)
}

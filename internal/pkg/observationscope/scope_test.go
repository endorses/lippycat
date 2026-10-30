package observationscope

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func testLayers(t *testing.T) []Layer {
	t.Helper()
	outer, err := NewVLANLayer(0x88a8, 0xb007)
	require.NoError(t, err)
	inner, err := NewVLANLayer(0x8100, 0x1008)
	require.NoError(t, err)
	vxlan, err := NewVXLANLayer(netip.MustParseAddrPort("192.0.2.1:50000"), netip.MustParseAddrPort("192.0.2.2:4789"), 0xabcdef)
	require.NoError(t, err)
	esp, err := NewESPLayer(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 0x12345678)
	require.NoError(t, err)
	return []Layer{outer, inner, vxlan, esp}
}

func completeFacts(t *testing.T) Facts {
	return Facts{
		NodeID: "edge", ProducerSessionID: "producer", CaptureEpoch: "capture",
		InterfaceName: "eth0", InterfaceIndex: 7, InterfaceIndexKnown: true,
		InputFile: "input.pcapng", FileArgumentIndex: 2, FileArgumentIndexKnown: true,
		FileSectionID: 3, FileSectionIDKnown: true, FileInterfaceID: 4, FileInterfaceIDKnown: true,
		ObservationDomain: 5, ObservationDomainKnown: true, IPVersion: IPv4,
		EncapsulationKnown: true, Layers: testLayers(t),
	}
}

func TestScopeZeroAndKnownEmptyAreDistinct(t *testing.T) {
	scope, err := New(Facts{})
	require.NoError(t, err)
	require.Equal(t, Scope{}, scope)
	require.False(t, scope.Available())
	layers, known := scope.Encapsulation()
	require.Nil(t, layers)
	require.False(t, known)
	knownEmpty, err := New(Facts{EncapsulationKnown: true})
	require.NoError(t, err)
	require.True(t, knownEmpty.Available())
	require.NotEqual(t, scope, knownEmpty)
	layers, known = knownEmpty.Encapsulation()
	require.Empty(t, layers)
	require.True(t, known)
	emptySlice, err := New(Facts{EncapsulationKnown: true, Layers: []Layer{}})
	require.NoError(t, err)
	require.Equal(t, knownEmpty, emptySlice)
	partial, err := New(Facts{InterfaceName: "supplied-interface"})
	require.NoError(t, err)
	require.True(t, partial.Available())
	require.Empty(t, partial.NodeID())
	require.Empty(t, partial.ProducerSessionID())
	require.Empty(t, partial.CaptureEpoch())
	require.Equal(t, UnknownIPVersion, partial.IPVersion())
}

func TestScopeKnownZeroNamespaces(t *testing.T) {
	for _, tc := range []struct {
		name  string
		facts Facts
		get   func(Scope) (uint32, bool)
	}{
		{"domain", Facts{ObservationDomainKnown: true}, Scope.ObservationDomain},
		{"backend interface", Facts{InterfaceIndexKnown: true}, Scope.InterfaceIndex},
		{"file argument", Facts{FileArgumentIndexKnown: true}, Scope.FileArgumentIndex},
		{"file section", Facts{FileSectionIDKnown: true}, Scope.FileSectionID},
		{"file interface", Facts{FileInterfaceIDKnown: true}, Scope.FileInterfaceID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope, err := New(tc.facts)
			require.NoError(t, err)
			require.True(t, scope.Available())
			value, known := tc.get(scope)
			require.Zero(t, value)
			require.True(t, known)
			value, known = tc.get(Scope{})
			require.Zero(t, value)
			require.False(t, known)
		})
	}
	live, err := New(Facts{InterfaceIndex: 7, InterfaceIndexKnown: true})
	require.NoError(t, err)
	file, err := New(Facts{FileInterfaceID: 7, FileInterfaceIDKnown: true})
	require.NoError(t, err)
	require.NotEqual(t, live, file)
}

func TestScopeRoundTripIsComparableAndOwnsFacts(t *testing.T) {
	facts := completeFacts(t)
	scope, err := New(facts)
	require.NoError(t, err)
	same, err := New(completeFacts(t))
	require.NoError(t, err)
	owners := map[Scope]string{scope: "first"}
	require.Equal(t, "first", owners[same], "comparison is by facts, not allocation identity")
	require.Equal(t, facts, scope.Facts())
	facts.Layers[0] = Layer{}
	facts.NodeID = "changed"
	copy := scope.Facts()
	copy.Layers[1] = Layer{}
	copy.CaptureEpoch = "changed"
	layers, known := scope.Encapsulation()
	require.True(t, known)
	layers[2] = Layer{}
	require.Equal(t, same, scope)
	require.Equal(t, completeFacts(t), scope.Facts())
	rebuilt, err := New(scope.Facts())
	require.NoError(t, err)
	require.Equal(t, scope, rebuilt)
	require.Equal(t, "edge", scope.NodeID())
	require.Equal(t, "producer", scope.ProducerSessionID())
	require.Equal(t, "capture", scope.CaptureEpoch())
	require.Equal(t, "eth0", scope.InterfaceName())
	require.Equal(t, "input.pcapng", scope.InputFile())
	index, known := scope.InterfaceIndex()
	require.Equal(t, uint32(7), index)
	require.True(t, known)
}

func TestScopeEverySuppliedIdentityFactChangesValue(t *testing.T) {
	base, err := New(completeFacts(t))
	require.NoError(t, err)
	for _, change := range []func(*Facts){
		func(f *Facts) { f.NodeID = "other" },
		func(f *Facts) { f.ProducerSessionID = "other" },
		func(f *Facts) { f.CaptureEpoch = "other" },
		func(f *Facts) { f.InterfaceName = "other" },
		func(f *Facts) { f.InterfaceIndex++ },
		func(f *Facts) { f.InputFile = "other" },
		func(f *Facts) { f.FileArgumentIndex++ },
		func(f *Facts) { f.FileSectionID++ },
		func(f *Facts) { f.FileInterfaceID++ },
		func(f *Facts) { f.ObservationDomain++ },
		func(f *Facts) { f.IPVersion = IPv6 },
		func(f *Facts) { f.Layers[0], f.Layers[1] = f.Layers[1], f.Layers[0] },
	} {
		facts := completeFacts(t)
		change(&facts)
		other, err := New(facts)
		require.NoError(t, err)
		require.NotEqual(t, base, other)
	}
}

func TestScopeRejectsUnavailableNonzeroOrMalformedFacts(t *testing.T) {
	for _, facts := range []Facts{
		{InterfaceIndex: 1}, {FileArgumentIndex: 1}, {FileSectionID: 1}, {FileInterfaceID: 1}, {ObservationDomain: 1},
		{IPVersion: 1}, {IPVersion: 5}, {IPVersion: 255},
		{Layers: testLayers(t)}, {EncapsulationKnown: true, Layers: []Layer{{}}},
		{NodeID: "SECRET\xff"},
	} {
		scope, err := New(facts)
		require.ErrorIs(t, err, ErrInvalidScope)
		require.Equal(t, Scope{}, scope)
		require.NotContains(t, err.Error(), "SECRET")
	}
	for _, field := range []func(*Facts, string){
		func(f *Facts, s string) { f.NodeID = s },
		func(f *Facts, s string) { f.ProducerSessionID = s },
		func(f *Facts, s string) { f.CaptureEpoch = s },
		func(f *Facts, s string) { f.InterfaceName = s },
		func(f *Facts, s string) { f.InputFile = s },
	} {
		var facts Facts
		field(&facts, strings.Repeat("x", MaxIdentifierBytes))
		_, err := New(facts)
		require.NoError(t, err)
		field(&facts, strings.Repeat("x", MaxIdentifierBytes+1))
		_, err = New(facts)
		require.ErrorIs(t, err, ErrInvalidScope)
		field(&facts, "\xff")
		_, err = New(facts)
		require.ErrorIs(t, err, ErrInvalidScope)
	}
}

func TestScopeEncapsulationRepresentationBounds(t *testing.T) {
	layer, err := NewVXLANLayer(netip.MustParseAddrPort("[2001:db8::1]:1"), netip.MustParseAddrPort("[2001:db8::2]:2"), 0xffffff)
	require.NoError(t, err)
	facts := Facts{EncapsulationKnown: true, Layers: make([]Layer, MaxEncapsulationLayers)}
	for index := range facts.Layers {
		facts.Layers[index] = layer
	}
	scope, err := New(facts)
	require.NoError(t, err)
	require.Len(t, scope.layers, MaxEncapsulationBytes)
	require.Equal(t, facts, scope.Facts())
	facts.Layers = append(facts.Layers, layer)
	_, err = New(facts)
	require.ErrorIs(t, err, ErrInvalidScope)
}

func TestTypedEncapsulationFactsRoundTrip(t *testing.T) {
	layers := testLayers(t)
	scope, err := New(Facts{EncapsulationKnown: true, Layers: layers})
	require.NoError(t, err)
	copy, known := scope.Encapsulation()
	require.True(t, known)
	require.Equal(t, layers, copy)
	tag, tci, known := copy[0].VLAN()
	require.Equal(t, uint16(0x88a8), tag)
	require.Equal(t, uint16(0xb007), tci)
	require.True(t, known)
	source, destination, vni, known := copy[2].VXLAN()
	require.Equal(t, netip.MustParseAddrPort("192.0.2.1:50000"), source)
	require.Equal(t, netip.MustParseAddrPort("192.0.2.2:4789"), destination)
	require.Equal(t, uint32(0xabcdef), vni)
	require.True(t, known)
	espSource, espDestination, spi, known := copy[3].ESP()
	require.Equal(t, netip.MustParseAddr("2001:db8::1"), espSource)
	require.Equal(t, netip.MustParseAddr("2001:db8::2"), espDestination)
	require.Equal(t, uint32(0x12345678), spi)
	require.True(t, known)
	_, _, known = copy[2].VLAN()
	require.False(t, known)
	_, _, _, known = copy[0].VXLAN()
	require.False(t, known)
	_, _, _, known = copy[0].ESP()
	require.False(t, known)
}

func TestTunnelAddressesAndIdentifiersAreNotInventedOrCollapsed(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	for _, addresses := range [][2]netip.Addr{{{}, {}}, {v4, {}}, {v4, v6}, {v6.WithZone("SECRET-zone"), v6}} {
		_, err := NewESPLayer(addresses[0], addresses[1], 1)
		require.ErrorIs(t, err, ErrInvalidScope)
		require.NotContains(t, err.Error(), "SECRET")
		_, err = NewVXLANLayer(netip.AddrPortFrom(addresses[0], 1), netip.AddrPortFrom(addresses[1], 2), 1)
		require.ErrorIs(t, err, ErrInvalidScope)
	}
	_, err := NewVLANLayer(0, 1)
	require.ErrorIs(t, err, ErrInvalidScope)
	_, err = NewVXLANLayer(netip.AddrPortFrom(v4, 1), netip.AddrPortFrom(v4, 2), 0x1000000)
	require.ErrorIs(t, err, ErrInvalidScope)
	// Zero SPI/VNI/ports remain supplied, representable facts; this package
	// does not decide whether a protocol parser should accept their traffic.
	_, err = NewESPLayer(v4, v4, 0)
	require.NoError(t, err)
	vxlan, err := NewVXLANLayer(netip.AddrPortFrom(v4, 0), netip.AddrPortFrom(v4, 0), 0)
	require.NoError(t, err)
	for _, address := range []netip.Addr{v4, netip.MustParseAddr("::ffff:192.0.2.1")} {
		layer, err := NewESPLayer(address, address, 0)
		require.NoError(t, err)
		scope, err := New(Facts{EncapsulationKnown: true, Layers: []Layer{layer, vxlan}})
		require.NoError(t, err)
		require.Equal(t, layer, scope.Facts().Layers[0])
	}
	v4Layer, err := NewESPLayer(v4, v4, 1)
	require.NoError(t, err)
	mapped := netip.MustParseAddr("::ffff:192.0.2.1")
	mappedLayer, err := NewESPLayer(mapped, mapped, 1)
	require.NoError(t, err)
	first, err := New(Facts{EncapsulationKnown: true, Layers: []Layer{v4Layer}})
	require.NoError(t, err)
	second, err := New(Facts{EncapsulationKnown: true, Layers: []Layer{mappedLayer}})
	require.NoError(t, err)
	require.NotEqual(t, first, second)
}

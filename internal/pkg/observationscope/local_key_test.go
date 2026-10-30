package observationscope

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLocalKeyPreservesCompleteScopeIdentity(t *testing.T) {
	vlan, err := NewVLANLayer(0x8100, 7)
	require.NoError(t, err)
	vlanPriority, err := NewVLANLayer(0x8100, 0x2007)
	require.NoError(t, err)
	vxlan, err := NewVXLANLayer(netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("192.0.2.2:4789"), 7)
	require.NoError(t, err)
	esp, err := NewESPLayer(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 7)
	require.NoError(t, err)
	seen := map[string]Scope{}
	for _, facts := range []Facts{
		{}, {NodeID: "a\x00b", ProducerSessionID: "c"}, {NodeID: "a", ProducerSessionID: "b\x00c"},
		{CaptureEpoch: "epoch"}, {InterfaceName: "eth0"}, {InputFile: "input.pcap"},
		{InterfaceIndexKnown: true}, {FileArgumentIndexKnown: true}, {FileSectionIDKnown: true}, {FileInterfaceIDKnown: true}, {ObservationDomainKnown: true},
		{IPVersion: IPv4}, {IPVersion: IPv6}, {EncapsulationKnown: true},
		{EncapsulationKnown: true, Layers: []Layer{vlan}}, {EncapsulationKnown: true, Layers: []Layer{vlanPriority}},
		{EncapsulationKnown: true, Layers: []Layer{vxlan}}, {EncapsulationKnown: true, Layers: []Layer{esp}},
		{EncapsulationKnown: true, Layers: []Layer{vlan, vxlan}}, {EncapsulationKnown: true, Layers: []Layer{vxlan, vlan}},
	} {
		scope, err := New(facts)
		require.NoError(t, err)
		previous, exists := seen[scope.LocalKey()]
		require.False(t, exists, "distinct scopes share a local key: %v and %v", previous, scope)
		seen[scope.LocalKey()] = scope
		copy, err := New(scope.Facts())
		require.NoError(t, err)
		require.Equal(t, scope.LocalKey(), copy.LocalKey())
	}
}

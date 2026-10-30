package observationscope

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOriginalRecordUpdatesPreserveImmutableFacts(t *testing.T) {
	layer, err := NewVLANLayer(0x8100, 17)
	require.NoError(t, err)
	facts := Facts{NodeID: "node", ProducerSessionID: "session", CaptureEpoch: "epoch", InterfaceName: "mirror", ObservationDomainKnown: true, EncapsulationKnown: true, Layers: []Layer{layer}}
	base, err := New(facts)
	require.NoError(t, err)
	updated := base.WithOriginalIPv4().WithInterfaceIndex(0)
	want := facts
	want.IPVersion, want.InterfaceIndexKnown = IPv4, true
	require.Equal(t, want, updated.Facts())
	require.Equal(t, facts, base.Facts())
	updated = updated.WithOriginalIPv6().WithInterfaceIndex(37)
	want.IPVersion, want.InterfaceIndex = IPv6, 37
	require.Equal(t, want, updated.Facts())
	require.Equal(t, facts, base.Facts())
	var unavailable Scope
	require.Equal(t, unavailable, unavailable.WithOriginalIPv4().WithOriginalIPv6().WithInterfaceIndex(37))
}

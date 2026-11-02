package eventanalysis

import (
	"net/netip"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestDNSSelectionInventoryUsesConfiguredPortsAndValidatedWire(t *testing.T) {
	r, _, _ := dnsSelectedRuntime(t, []uint16{123}, &DNSConfig{Selector: DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool { return false })})
	r.cfg.Policy.Inventory.Enabled = true
	env := events.Envelope{Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 41000, DestinationPort: 123}}
	payload := canonicalDNSPayload(t, 7, "selected.test", false)
	udp := &layers.UDP{SrcPort: 41000, DstPort: 123, BaseLayer: layers.BaseLayer{Payload: payload}}
	proof := r.dnsInventoryEvidence(udp, env, false)
	require.NotNil(t, proof, "inventory evidence is independent of rejected DNS output")
	require.Equal(t, "dns", proof.Protocol)
	require.Nil(t, r.dnsInventoryEvidence(udp, env, true))
	udp.DstPort = 53
	require.Nil(t, r.dnsInventoryEvidence(udp, env, false), "legacy DNS port cannot widen dedicated profile")
	udp.DstPort = 123
	for _, bad := range [][]byte{append(append([]byte(nil), payload...), 0), {0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 63, 'a'}} {
		udp.Payload = bad
		require.NotPanics(t, func() { require.Nil(t, r.dnsInventoryEvidence(udp, env, false)) })
	}
}

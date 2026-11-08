package capture

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func mustESPAssociationKey(t *testing.T, packet gopacket.Packet, spi uint32) espAssociationKey {
	t.Helper()
	key, valid := espPacketAssociation(packet, packet.Layer(layers.LayerTypeIPSecESP), spi)
	require.True(t, valid)
	return key
}

func espCacheTestScope(t *testing.T, change func(*observationscope.Facts)) observationscope.Scope {
	t.Helper()
	facts := observationscope.Facts{NodeID: "node", CaptureEpoch: "epoch", InterfaceName: "mirror", InterfaceIndex: 7, InterfaceIndexKnown: true}
	if change != nil {
		change(&facts)
	}
	scope, err := observationscope.New(facts)
	require.NoError(t, err)
	return scope
}

func espCacheTestPacket(t *testing.T, raw []byte, scope observationscope.Scope) gopacket.Packet {
	t.Helper()
	packet := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
	require.Nil(t, packet.ErrorLayer())
	StampObservationScope(packet, scope)
	return packet
}

func espCacheVLAN(t *testing.T, raw []byte, ids ...uint16) []byte {
	t.Helper()
	result := append([]byte(nil), raw[:12]...)
	for _, id := range ids {
		result = binary.BigEndian.AppendUint16(result, uint16(layers.EthernetTypeDot1Q))
		result = binary.BigEndian.AppendUint16(result, id)
	}
	return append(result, raw[12:]...)
}

func espCacheVXLAN(t *testing.T, inner []byte, vni uint32, source string) []byte {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP(source), DstIP: net.ParseIP("198.51.100.2")}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	out := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(out, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: vni}, gopacket.Payload(inner)))
	return out.Bytes()
}

func TestESPAssociationCacheExactNamespace(t *testing.T) {
	const spi = 0x712301ff
	initial := buildESPNullIPv6Packet(spi, buildMinimalTCPHeader(5060, 5060, []byte("INVITE sip:a SIP/2.0\r\n")), 6, 2, 12)
	continuation := buildESPNullIPv6Packet(spi, buildMinimalTCPHeader(5060, 5060, []byte("continuation body")), 59, 2, 12)
	initial[14+24+15], continuation[14+24+15] = 1, 1
	scope := espCacheTestScope(t, nil)
	changes := []struct {
		name   string
		change func(*observationscope.Facts)
	}{
		{"source", func(f *observationscope.Facts) { f.InterfaceName = "other" }},
		{"session", func(f *observationscope.Facts) { f.ProducerSessionID = "session" }},
		{"file-argument", func(f *observationscope.Facts) { f.FileArgumentIndexKnown = true; f.FileArgumentIndex = 1 }},
		{"file-interface", func(f *observationscope.Facts) { f.FileInterfaceIDKnown = true; f.FileInterfaceID = 1 }},
		{"host-index", func(f *observationscope.Facts) { f.InterfaceIndex++ }},
		{"epoch", func(f *observationscope.Facts) { f.CaptureEpoch = "next" }},
		{"node", func(f *observationscope.Facts) { f.NodeID = "other" }},
		{"domain", func(f *observationscope.Facts) { f.ObservationDomainKnown = true }},
		{"file-section", func(f *observationscope.Facts) { f.InputFile = "input"; f.FileSectionIDKnown = true }},
	}
	for _, tc := range changes {
		t.Run(tc.name, func(t *testing.T) {
			cache := newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute)
			first := espCacheTestPacket(t, initial, scope)
			_, ok := decapsulateESPNullWithCacheConfig(first, cache, false, 12)
			require.True(t, ok)
			_, ok = decapsulateESPNullWithCacheConfig(espCacheTestPacket(t, continuation, espCacheTestScope(t, tc.change)), cache, false, 12)
			require.False(t, ok)
			_, ok = decapsulateESPNullWithCacheConfig(espCacheTestPacket(t, continuation, scope), cache, false, 12)
			require.True(t, ok)
		})
	}
	for _, tc := range []struct {
		name        string
		first, next []byte
	}{
		{"vlan", espCacheVLAN(t, initial, 7), espCacheVLAN(t, continuation, 8)},
		{"tag-order", espCacheVLAN(t, initial, 7, 8), espCacheVLAN(t, continuation, 8, 7)},
		{"tag-depth", espCacheVLAN(t, initial, 7), espCacheVLAN(t, continuation, 7, 7)},
		{"outer-source", initial, func() []byte { b := bytes.Clone(continuation); b[14+8+15]++; return b }()},
		{"outer-destination", initial, func() []byte { b := bytes.Clone(continuation); b[14+24+15]++; return b }()},
		{"direction", initial, func() []byte {
			b := bytes.Clone(continuation)
			copy(b[22:38], continuation[38:54])
			copy(b[38:54], continuation[22:38])
			return b
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute)
			_, ok := decapsulateESPNullWithCacheConfig(espCacheTestPacket(t, tc.first, scope), cache, false, 12)
			require.True(t, ok)
			_, ok = decapsulateESPNullWithCacheConfig(espCacheTestPacket(t, tc.next, scope), cache, false, 12)
			require.False(t, ok)
		})
	}
}

func TestESPAssociationCacheTunnelContextAndExpiry(t *testing.T) {
	const spi = 0x3429ff
	initial := buildESPNullIPv6Packet(spi, buildMinimalTCPHeader(5060, 5060, []byte("INVITE sip:a SIP/2.0\r\n")), 6, 2, 12)
	continuation := buildESPNullIPv6Packet(spi, buildMinimalTCPHeader(5060, 5060, []byte("continuation body")), 59, 2, 12)
	scope := espCacheTestScope(t, nil)
	unwrap := func(raw []byte, vni uint32, source string) gopacket.Packet {
		outer := espCacheTestPacket(t, espCacheVXLAN(t, raw, vni, source), scope)
		inner, ok := decapsulateVXLAN(outer)
		require.True(t, ok)
		require.Equal(t, scope, PacketObservationScope(inner))
		return inner
	}
	cache := newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute)
	first := unwrap(initial, 7, "198.51.100.1")
	_, ok := decapsulateESPNullWithCacheConfig(first, cache, false, 12)
	require.True(t, ok)
	key := mustESPAssociationKey(t, first, spi)
	stored := cache.entries[key].timestamp
	for _, tc := range []struct {
		vni    uint32
		source string
	}{{8, "198.51.100.1"}, {7, "198.51.100.3"}} {
		_, ok = decapsulateESPNullWithCacheConfig(unwrap(continuation, tc.vni, tc.source), cache, false, 12)
		require.False(t, ok)
	}
	_, ok = decapsulateESPNullWithCacheConfig(unwrap(continuation, 7, "198.51.100.1"), cache, false, 12)
	require.True(t, ok)
	require.Equal(t, stored, cache.entries[key].timestamp, "continuation must not refresh confirmation")
	entry := cache.entries[key]
	entry.timestamp = time.Now().Add(-2 * time.Minute)
	cache.entries[key] = entry
	_, ok = decapsulateESPNullWithCacheConfig(unwrap(continuation, 7, "198.51.100.1"), cache, false, 12)
	require.False(t, ok)
}

func espCacheFragmentPacket(t *testing.T, payload []byte, offset uint16, id uint32, scope observationscope.Scope) gopacket.Packet {
	t.Helper()
	raw := buildESPNullIPv6Packet(0, nil, 59, 0, 0)
	network := cookedIPv6Fragment(payload, offset, true, layers.IPProtocolESP)
	binary.BigEndian.PutUint32(network[44:48], id)
	raw = append(raw[:14], network...)
	return espCacheTestPacket(t, raw, scope)
}

func TestESPFragmentCacheExactNamespaceAndContinuation(t *testing.T) {
	const spi = 0x7213ff
	const id = 42
	scope := espCacheTestScope(t, nil)
	initial := make([]byte, 8)
	binary.BigEndian.PutUint32(initial, spi)
	initial = append(initial, buildMinimalUDPHeader(5060, 5090, []byte("INVITE sip:a SIP/2.0\r\n"))...)
	// These bytes are continuation, not another ESP header. In particular their
	// first four bytes deliberately collide with a confirmed association SPI.
	body := []byte{0, 0x72, 0x13, 0xff, 1, 2, 3, 4, 5, 6, 7, 8}
	spis := newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute)
	fragments := newTTLCache[espFragmentKey, ipv6FragInfo](time.Minute)
	first := espCacheFragmentPacket(t, initial, 0, id, scope)
	_, ok := decapsulateIPv6FragmentESPWithCachesConfig(first, spis, fragments, false, 12)
	require.True(t, ok)
	// A reused initial ID cannot borrow the previous initial fragment's
	// protocol or ports, regardless of whether its purported SPI is equal.
	for _, changedSPI := range []uint32{spi, spi + 1} {
		unconfirmed := make([]byte, 20)
		binary.BigEndian.PutUint32(unconfirmed, changedSPI)
		_, accepted := decapsulateIPv6FragmentESPWithCachesConfig(espCacheFragmentPacket(t, unconfirmed, 0, id, scope), spis, fragments, false, 12)
		require.False(t, accepted, "unconfirmed initial fragment must not use old header evidence")
		_, accepted = decapsulateIPv6FragmentESPWithCachesConfig(espCacheFragmentPacket(t, body, 8, id, scope), spis, fragments, false, 12)
		require.False(t, accepted, "rejected replacement must invalidate stale headers for later continuations")
		_, accepted = decapsulateIPv6FragmentESPWithCachesConfig(first, spis, fragments, false, 12)
		require.True(t, accepted)
	}
	for _, tc := range []struct {
		name   string
		packet gopacket.Packet
	}{
		{"source", espCacheFragmentPacket(t, body, 8, id, espCacheTestScope(t, func(f *observationscope.Facts) { f.InterfaceName = "other" }))},
		{"fragment-id", espCacheFragmentPacket(t, body, 8, id+1, scope)},
		{"vlan", espCacheTestPacket(t, espCacheVLAN(t, espCacheFragmentPacket(t, body, 8, id, scope).Data(), 7), scope)},
		{"address", func() gopacket.Packet {
			raw := bytes.Clone(espCacheFragmentPacket(t, body, 8, id, scope).Data())
			raw[14+8+15]++
			return espCacheTestPacket(t, raw, scope)
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ok := decapsulateIPv6FragmentESPWithCachesConfig(tc.packet, spis, fragments, false, 12)
			require.False(t, ok)
		})
	}
	next := espCacheFragmentPacket(t, body, 8, id, scope)
	out, ok := decapsulateIPv6FragmentESPWithCachesConfig(next, spis, fragments, false, 12)
	require.True(t, ok)
	udp := out.TransportLayer().(*layers.UDP)
	require.Equal(t, layers.UDPPort(5060), udp.SrcPort)
	require.Equal(t, layers.UDPPort(5090), udp.DstPort)
	require.Equal(t, body, udp.Payload)
	namespace, valid := espPacketNamespace(first, first.Layer(layers.LayerTypeIPv6Fragment))
	require.True(t, valid)
	key := espFragmentKey{namespace: namespace, identifier: id}
	entry := fragments.entries[key]
	entry.timestamp = time.Now().Add(-2 * time.Minute)
	fragments.entries[key] = entry
	_, ok = decapsulateIPv6FragmentESPWithCachesConfig(next, spis, fragments, false, 12)
	require.False(t, ok, "expired fragment context cannot fall back to fabricated SPI")
}

func TestESPEncapsulationStampRetainedOwnershipAndLimit(t *testing.T) {
	layer, err := observationscope.NewVLANLayer(0x8100, 7)
	require.NoError(t, err)
	prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{layer}})
	require.NoError(t, err)
	items := []any{espEncapsulationStamp{prefix: prefix}}
	size, ok := RetainedAncillarySize(items)
	require.True(t, ok)
	require.Greater(t, size, uint64(prefix.RetainedTextBytes()))
	copy, ok := CloneRetainedAncillary(items)
	require.True(t, ok)
	require.Equal(t, items, copy)
	path := make([]observationscope.Layer, observationscope.MaxEncapsulationLayers)
	for i := range path {
		path[i] = layer
	}
	full, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: path})
	require.NoError(t, err)
	packet := espCacheTestPacket(t, buildESPNullIPv6Packet(42, buildMinimalTCPHeader(5060, 5060, []byte("INVITE sip:a SIP/2.0\r\n")), 6, 2, 12), espCacheTestScope(t, nil))
	stampESPEncapsulation(packet, full)
	key, valid := espPacketAssociation(packet, packet.Layer(layers.LayerTypeIPSecESP), 42)
	require.True(t, valid)
	_, valid = espAssociationEncapsulation(key)
	require.False(t, valid, "full path must not silently drop a removed ESP envelope")
}

func TestESPAssociationKeyUsesEnclosingNetworkAndOrderedStrippedPath(t *testing.T) {
	const spi = 73
	raw := buildESPNullIPv6Packet(spi, buildMinimalTCPHeader(5060, 5060, []byte("INVITE sip:a SIP/2.0\r\n")), 6, 2, 12)
	scope := espCacheTestScope(t, nil)
	outer := espCacheTestPacket(t, espCacheVXLAN(t, raw, 7, "198.51.100.1"), scope)
	key := mustESPAssociationKey(t, outer, spi)
	require.Equal(t, uint8(6), key.namespace.version, "the enclosing ESP IPv6 namespace differs from the outer VXLAN IPv4 network")
	changed := bytes.Clone(raw)
	changed[14+8+15]++
	other := espCacheTestPacket(t, espCacheVXLAN(t, changed, 7, "198.51.100.1"), scope)
	require.NotEqual(t, key, mustESPAssociationKey(t, other, spi), "same outer tunnel does not merge inner associations")
	inner, ok := decapsulateVXLAN(outer)
	require.True(t, ok)
	require.Equal(t, key, mustESPAssociationKey(t, inner, spi), "stripping VXLAN preserves its exact namespace")

	// ESP keeps link framing. Its saved VLAN prefix must not be counted again
	// if a later transformation inspects the derived view.
	vlan := espCacheTestPacket(t, espCacheVLAN(t, raw, 7, 8), scope)
	cache := newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute)
	derived, ok := decapsulateESPNullWithCacheConfig(vlan, cache, false, 12)
	require.True(t, ok)
	prefix, valid := espPacketEncapsulation(derived, derived.TransportLayer())
	require.True(t, valid)
	path, known := prefix.Encapsulation()
	require.True(t, known)
	require.Len(t, path, 3)
	require.Equal(t, observationscope.LayerVLAN, path[0].Kind())
	require.Equal(t, observationscope.LayerVLAN, path[1].Kind())
	require.Equal(t, observationscope.LayerESP, path[2].Kind())
}

func TestESPFragmentCacheTunnelIsolationAndNoRefresh(t *testing.T) {
	const id = 51
	initial := make([]byte, 8)
	binary.BigEndian.PutUint32(initial, 77)
	initial = append(initial, buildMinimalUDPHeader(5060, 5080, []byte("INVITE sip:a SIP/2.0\r\n"))...)
	scope := espCacheTestScope(t, nil)
	unwrap := func(payload []byte, offset uint16, vni uint32) gopacket.Packet {
		fragment := espCacheFragmentPacket(t, payload, offset, id, scope)
		outer := espCacheTestPacket(t, espCacheVXLAN(t, fragment.Data(), vni, "198.51.100.1"), scope)
		inner, ok := decapsulateVXLAN(outer)
		require.True(t, ok)
		return inner
	}
	spis := newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute)
	fragments := newTTLCache[espFragmentKey, ipv6FragInfo](time.Minute)
	first := unwrap(initial, 0, 7)
	_, ok := decapsulateIPv6FragmentESPWithCachesConfig(first, spis, fragments, false, 12)
	require.True(t, ok)
	namespace, valid := espPacketNamespace(first, first.Layer(layers.LayerTypeIPv6Fragment))
	require.True(t, valid)
	key := espFragmentKey{namespace: namespace, identifier: id}
	stored := fragments.entries[key].timestamp
	body := []byte("all continuation bytes")
	_, ok = decapsulateIPv6FragmentESPWithCachesConfig(unwrap(body, 8, 8), spis, fragments, false, 12)
	require.False(t, ok)
	out, ok := decapsulateIPv6FragmentESPWithCachesConfig(unwrap(body, 8, 7), spis, fragments, false, 12)
	require.True(t, ok)
	require.Equal(t, body, out.TransportLayer().LayerPayload())
	require.Equal(t, stored, fragments.entries[key].timestamp, "continuations do not refresh initial-fragment confirmation")
}

func TestESPCacheInvalidEnvelopeAndUnrepresentableOutputDoNotConfirm(t *testing.T) {
	raw := buildESPNullIPv6Packet(42, buildMinimalTCPHeader(5060, 5060, []byte("INVITE sip:a SIP/2.0\r\n")), 6, 2, 12)
	scope := espCacheTestScope(t, nil)
	outer := espCacheVXLAN(t, raw, 7, "198.51.100.1")
	outer[14+20+8] = 0 // An unset VNI-valid flag is not a trusted tunnel namespace.
	_, ok := decapsulateVXLAN(espCacheTestPacket(t, outer, scope))
	require.False(t, ok)
	layer, err := observationscope.NewVLANLayer(0x8100, 7)
	require.NoError(t, err)
	path := make([]observationscope.Layer, observationscope.MaxEncapsulationLayers)
	for i := range path {
		path[i] = layer
	}
	prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: path})
	require.NoError(t, err)
	packet := espCacheTestPacket(t, raw, scope)
	stampESPEncapsulation(packet, prefix)
	spis := newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute)
	_, ok = decapsulateESPNullWithCacheConfig(packet, spis, false, 12)
	require.False(t, ok)
	require.Zero(t, spis.Len(), "a refused derived view must not establish association confirmation")
}

type espFragmentPayloadPacket struct {
	gopacket.Packet
	fragment *layers.IPv6Fragment
}

func (p espFragmentPayloadPacket) Layer(kind gopacket.LayerType) gopacket.Layer {
	if kind == layers.LayerTypeIPv6Fragment {
		return p.fragment
	}
	return p.Packet.Layer(kind)
}
func (p espFragmentPayloadPacket) Layers() []gopacket.Layer {
	original := p.Packet.Layers()
	layersCopy := make([]gopacket.Layer, len(original))
	copy(layersCopy, original)
	for i, layer := range layersCopy {
		if layer.LayerType() == layers.LayerTypeIPv6Fragment {
			layersCopy[i] = p.fragment
		}
	}
	return layersCopy
}

func TestESPFragmentContinuationRejectsLengthFieldOverflow(t *testing.T) {
	for _, protocol := range []layers.IPProtocol{layers.IPProtocolUDP, layers.IPProtocolTCP} {
		t.Run(protocol.String(), func(t *testing.T) {
			packet := espCacheFragmentPacket(t, []byte("continuation"), 8, 5, espCacheTestScope(t, nil))
			fragment := *packet.Layer(layers.LayerTypeIPv6Fragment).(*layers.IPv6Fragment)
			// Exercise the protocol field bound independently of decoder clipping:
			// a backend must not make a malformed/jumbo payload wrap uint16.
			fragment.Payload = make([]byte, IPv6MaximumPayloadSize+1)
			view := espFragmentPayloadPacket{Packet: packet, fragment: &fragment}
			namespace, valid := espPacketNamespace(view, &fragment)
			require.True(t, valid)
			fragments := newTTLCache[espFragmentKey, ipv6FragInfo](time.Minute)
			fragments.Store(espFragmentKey{namespace: namespace, identifier: 5}, ipv6FragInfo{spi: 77, innerProto: protocol, srcPort: 5060, dstPort: 5080})
			_, ok := decapsulateIPv6FragmentESPWithCachesConfig(view, newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute), fragments, false, 12)
			require.False(t, ok)
		})
	}
}

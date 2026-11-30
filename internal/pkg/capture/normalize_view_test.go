package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func normalizedViewPacket(t *testing.T, raw []byte) gopacket.Packet {
	t.Helper()
	packet := packetview.DecodeOuter(raw, layers.LinkTypeEthernet).Packet
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(123, 456), CaptureLength: len(raw), Length: len(raw), InterfaceIndex: 37}
	StampObservationScope(packet, espCacheTestScope(t, nil))
	return packet
}

func TestNormalizeOriginalViewsBothNestedOrders(t *testing.T) {
	tcp := buildMinimalTCPHeader(5060, 5060, []byte("INVITE sip:a SIP/2.0\r\nContent-Length: 0\r\n\r\n"))
	esp := buildESPNullIPv6Packet(42, tcp, 6, 2, 12)
	// ESP->VXLAN carries the validated outer UDP datagram of the tunnel.
	_, plain := interfaceIdentityVXLAN(t)
	wrapped := espCacheVXLAN(t, plain, 7, "198.51.100.1")
	udp := gopacket.NewPacket(wrapped, layers.LinkTypeEthernet, gopacket.Default).TransportLayer().(*layers.UDP)
	udpBytes := append(bytes.Clone(udp.Contents), udp.Payload...)

	for _, tc := range []struct {
		name  string
		raw   []byte
		kinds []packetview.Kind
	}{
		{"vxlan-esp", espCacheVXLAN(t, esp, 7, "198.51.100.1"), []packetview.Kind{packetview.VXLAN, packetview.ESPNULL}},
		{"esp-vxlan", buildESPNullIPv6Packet(42, udpBytes, 17, 2, 12), []packetview.Kind{packetview.ESPNULL, packetview.VXLAN}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packet := normalizedViewPacket(t, tc.raw)
			analysis, link, record, err := normalizePacketView(packet, layers.LinkTypeEthernet, false, newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute), newTTLCache[espFragmentKey, ipv6FragInfo](time.Minute), &OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12})
			require.NoError(t, err)
			require.NotNil(t, record)
			require.Equal(t, tc.raw, record.Data())
			require.Equal(t, packet.Metadata().CaptureInfo.Timestamp, record.CaptureInfo().Timestamp)
			require.Equal(t, len(tc.raw), record.CaptureInfo().Length)
			require.Equal(t, 37, record.CaptureInfo().InterfaceIndex)
			var kinds []packetview.Kind
			for _, step := range record.Recipe().Steps {
				kinds = append(kinds, step.Kind)
			}
			require.Equal(t, tc.kinds, kinds)
			replay, err := packetview.Apply(record.Data(), record.LinkType(), record.Recipe())
			require.NoError(t, err)
			require.Equal(t, replay.Packet.Data(), analysis.Data())
			require.Equal(t, replay.LinkType, link)
			require.Equal(t, packetview.Terminal, packetview.StatusOf(analysis))
			require.NotNil(t, analysis.TransportLayer())
			nativeScope, nativeKnown := PacketEncapsulationScope(analysis)
			originalScope, originalKnown := OriginalPacketEncapsulation(record)
			require.True(t, nativeKnown)
			require.True(t, originalKnown)
			require.Equal(t, nativeScope.LocalKey(), originalScope.LocalKey(), "processor reconstruction must use the same ordered physical scope as native normalization")
			path, pathKnown := nativeScope.Encapsulation()
			require.True(t, pathKnown)
			require.Len(t, path, len(tc.kinds))
			require.Same(t, record, OriginalRecordForPacket(analysis))
			clone, ok := CloneRetainedAncillary(analysis.Metadata().AncillaryData)
			require.True(t, ok)
			other := packetview.Decode(analysis.Data(), link).Packet
			other.Metadata().AncillaryData = clone
			require.NotSame(t, record, OriginalRecordForPacket(other))
			require.NotSame(t, &record.Data()[0], &OriginalRecordForPacket(other).Data()[0])
		})
	}
}

func TestOriginalViewOpaquePreservedAndInputPayloadAccounted(t *testing.T) {
	raw := buildESPNullIPv6Packet(42, buildMinimalTCPHeader(5060, 5060, []byte("INVITE sip:a SIP/2.0\r\n")), 6, 2, 12)
	packet := normalizedViewPacket(t, raw)
	analysis, link, record, err := normalizePacketView(packet, layers.LinkTypeEthernet, false, newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute), newTTLCache[espFragmentKey, ipv6FragInfo](time.Minute), &OfflineESPConfig{ICVSize: 12})
	require.NoError(t, err)
	require.Equal(t, packetview.Opaque, packetview.StatusOf(analysis))
	require.Nil(t, analysis.TransportLayer())
	require.Nil(t, analysis.Layer(layers.LayerTypeTCP))
	require.NotNil(t, analysis.NetworkLayer())
	require.Empty(t, record.Recipe().Steps)
	buffer, err := NewPacketBufferWithConfig(context.Background(), PacketBufferConfig{RegularCapacity: 2, SIPCapacity: 2, OutputCapacity: 1, InputPayloadBytes: uint64(4 * len(raw))})
	require.NoError(t, err)
	defer buffer.Close()
	info, err := buffer.reserveInputPayload(context.Background(), PacketInfo{Original: record, Packet: analysis, LinkType: link}, true, false)
	require.NoError(t, err)
	require.EqualValues(t, len(raw), buffer.Snapshot().InputPayloadBytes, "opaque view borrows original storage and is charged once")
	info.releaseInputPayload()
	derived, _, rewritten, err := normalizePacketView(normalizedViewPacket(t, raw), layers.LinkTypeEthernet, false, newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute), newTTLCache[espFragmentKey, ipv6FragInfo](time.Minute), &OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12})
	require.NoError(t, err)
	info, err = buffer.reserveInputPayload(context.Background(), PacketInfo{Original: rewritten, Packet: derived}, true, false)
	require.NoError(t, err)
	require.EqualValues(t, len(raw)+len(derived.Data()), buffer.Snapshot().InputPayloadBytes, "ESP rewrite owns a separate byte array")
	info.releaseInputPayload()
}

func TestNormalizeFragmentProductRemainsLegacy(t *testing.T) {
	packet := normalizedViewPacket(t, buildESPNullIPv6Packet(42, buildMinimalTCPHeader(5060, 5060, []byte("INVITE sip:a SIP/2.0\r\n")), 6, 2, 12))
	analysis, _, record, err := normalizePacketView(packet, layers.LinkTypeEthernet, true, newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute), newTTLCache[espFragmentKey, ipv6FragInfo](time.Minute), &OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12})
	require.NoError(t, err)
	require.Nil(t, record)
	require.Nil(t, OriginalRecordForPacket(analysis), "completing or synthetic fragment bytes are not a physical original")
}

func TestLegacyFragmentViewsOwnOnlyTheirChargedExtent(t *testing.T) {
	_, plain := interfaceIdentityVXLAN(t)
	fragment := bytes.Clone(plain)
	fragment[14+6] = 0x20 // MF: traversal reaches an inner IPv4 contributor.
	for _, tc := range []struct {
		name   string
		inner  []byte
		legacy bool
	}{
		{"reassembled-outer-tunnel", plain, true},
		{"tunneled-unaligned-inner-fragment", fragment, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := espCacheVXLAN(t, tc.inner, 7, "198.51.100.1")
			packet := normalizedViewPacket(t, raw)
			analysis, link, original, err := normalizePacketView(packet, layers.LinkTypeEthernet, tc.legacy, newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute), newTTLCache[espFragmentKey, ipv6FragInfo](time.Minute), &OfflineESPConfig{})
			require.NoError(t, err)
			require.Nil(t, original)
			require.Nil(t, OriginalRecordForPacket(analysis))
			require.Equal(t, layers.LinkTypeEthernet, link)
			require.Equal(t, tc.inner, analysis.Data())
			require.Equal(t, len(analysis.Data()), cap(analysis.Data()), "queue charge covers the entire independently owned derived allocation")
			require.Equal(t, packet.Metadata().Timestamp, analysis.Metadata().Timestamp)
			require.Equal(t, packet.Metadata().InterfaceIndex, analysis.Metadata().InterfaceIndex)
			require.Equal(t, PacketObservationScope(packet), PacketObservationScope(analysis))
			clear(raw)
			require.Equal(t, tc.inner, analysis.Data(), "no decoded layer or Data may retain mutable source backing")
			require.Equal(t, "192.0.2.1", analysis.NetworkLayer().(*layers.IPv4).SrcIP.String())
		})
	}
}

func TestVXLANOriginalRequiresCompleteRecordAndValidInnerFragment(t *testing.T) {
	_, plain := interfaceIdentityVXLAN(t)
	for _, tc := range []struct {
		name           string
		flagsAndOffset uint16
		depth          int
		wireTail       int
		wantOriginal   bool
	}{
		{"final fragment", 1, 1, 0, true},
		{"missing outer record tail", 1, 1, 4, false},
		{"two VXLAN steps", 1, 2, 0, true},
		{"maximum VXLAN depth", 1, packetview.MaxSteps, 0, true},
		{"maximum depth invalid fragment", 0x8001, packetview.MaxSteps, 0, false},
		{"maximum depth incomplete record", 1, packetview.MaxSteps, 4, false},
		{"direct fragment", 1, 0, 0, false},
		{"reserved flag", 0x8001, 1, 0, false},
		{"conflicting DF", 0x4001, 1, 0, false},
		{"impossible extent", 0x1fff, 1, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner := bytes.Clone(plain)
			binary.BigEndian.PutUint16(inner[14+6:], tc.flagsAndOffset)
			raw := inner
			for range tc.depth {
				raw = espCacheVXLAN(t, raw, 7, "198.51.100.1")
			}
			packet := normalizedViewPacket(t, raw)
			packet.Metadata().Length += tc.wireTail
			analysis, link, owner, err := normalizePacketView(packet, layers.LinkTypeEthernet, false, nil, nil, &OfflineESPConfig{})
			require.NoError(t, err)
			require.Equal(t, inner, analysis.Data())
			require.Equal(t, layers.LinkTypeEthernet, link)
			require.Equal(t, packetview.Terminal, packetview.StatusOf(analysis))
			legacy := packetview.DecodeOuter(inner, link).Packet
			require.Equal(t, legacy.NetworkLayer(), analysis.NetworkLayer())
			require.Equal(t, legacy.TransportLayer(), analysis.TransportLayer())
			require.Equal(t, legacy.ApplicationLayer(), analysis.ApplicationLayer())
			if !tc.wantOriginal {
				require.Nil(t, owner)
				return
			}
			require.NotNil(t, owner)
			require.Equal(t, raw, owner.Data())
			steps := owner.Recipe().Steps
			require.Len(t, steps, tc.depth)
			for _, step := range steps {
				require.Equal(t, packetview.Step{Kind: packetview.VXLAN}, step)
			}
			replay, err := packetview.Apply(owner.Data(), owner.LinkType(), owner.Recipe())
			require.NoError(t, err)
			require.Equal(t, inner, replay.Packet.Data())
			charged, ok := owner.RetainedPayloadBytes(analysis.Data())
			require.True(t, ok)
			require.EqualValues(t, len(raw), charged)
			native, known := PacketEncapsulationScope(analysis)
			require.True(t, known)
			fromOriginal, known := OriginalPacketEncapsulation(owner)
			require.True(t, known)
			require.Equal(t, native.LocalKey(), fromOriginal.LocalKey())
		})
	}
}

func TestESPAndVXLANFragmentOriginalReplaysWithExactCharge(t *testing.T) {
	_, plain := interfaceIdentityVXLAN(t)
	inner := bytes.Clone(plain)
	binary.BigEndian.PutUint16(inner[14+6:], 1)
	vxlan := espCacheVXLAN(t, inner, 11, "198.51.100.1")
	udp := packetview.DecodeOuter(vxlan, layers.LinkTypeEthernet).Packet.TransportLayer().(*layers.UDP)
	esp := buildESPNullIPv6Packet(42, append(bytes.Clone(udp.Contents), udp.Payload...), 17, 2, 12)
	raw := espCacheVXLAN(t, esp, 12, "198.51.100.2")
	analysis, link, owner, err := normalizePacketView(normalizedViewPacket(t, raw), layers.LinkTypeEthernet, false, newTTLCache[espAssociationKey, layers.IPProtocol](time.Minute), nil, &OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12})
	require.NoError(t, err)
	require.NotNil(t, owner)
	require.Equal(t, raw, owner.Data())
	require.Equal(t, []packetview.Step{
		{Kind: packetview.VXLAN},
		{Kind: packetview.ESPNULL, Protocol: 17, InnerLength: uint32(len(udp.Contents) + len(udp.Payload))},
		{Kind: packetview.VXLAN},
	}, owner.Recipe().Steps)
	replay, err := packetview.Apply(owner.Data(), owner.LinkType(), owner.Recipe())
	require.NoError(t, err)
	require.Equal(t, inner, replay.Packet.Data())
	require.Equal(t, replay.Packet.Data(), analysis.Data())
	require.Equal(t, replay.LinkType, link)
	require.Equal(t, len(inner), cap(analysis.Data()))
	charged, ok := owner.RetainedPayloadBytes(analysis.Data())
	require.True(t, ok)
	require.EqualValues(t, len(raw)+len(inner), charged)
	native, known := PacketEncapsulationScope(analysis)
	require.True(t, known)
	physical, known := OriginalPacketEncapsulation(owner)
	require.True(t, known)
	require.Equal(t, native.LocalKey(), physical.LocalKey())
}

func TestOverDepthVXLANFragmentStaysBehindOpaqueFence(t *testing.T) {
	_, plain := interfaceIdentityVXLAN(t)
	inner := bytes.Clone(plain)
	binary.BigEndian.PutUint16(inner[14+6:], 1)
	unreadEnvelope := espCacheVXLAN(t, inner, 3, "198.51.100.3")
	raw := unreadEnvelope
	for range packetview.MaxSteps {
		raw = espCacheVXLAN(t, raw, 7, "198.51.100.1")
	}
	analysis, _, owner, err := normalizePacketView(normalizedViewPacket(t, raw), layers.LinkTypeEthernet, false, nil, nil, &OfflineESPConfig{})
	require.NoError(t, err)
	require.NotNil(t, owner)
	require.Len(t, owner.Recipe().Steps, packetview.MaxSteps)
	require.Equal(t, raw, owner.Data())
	require.Equal(t, unreadEnvelope, analysis.Data())
	require.Equal(t, packetview.DepthExceeded, packetview.StatusOf(analysis))
	require.Nil(t, analysis.TransportLayer())
	_, known := OriginalPacketEncapsulation(owner)
	require.False(t, known)
}

func TestLegacyCompactionPreservesCaptureAndStatusStamps(t *testing.T) {
	_, plain := interfaceIdentityVXLAN(t)
	packet := normalizedViewPacket(t, plain)
	packetview.StampStatus(packet, packetview.Opaque)
	before := packet.Metadata().CaptureInfo
	analysis, _, original, err := normalizePacketView(packet, layers.LinkTypeEthernet, true, nil, nil, &OfflineESPConfig{})
	require.NoError(t, err)
	require.Nil(t, original)
	require.Equal(t, before, analysis.Metadata().CaptureInfo)
	require.Equal(t, packetview.Opaque, packetview.StatusOf(analysis))
	require.NotSame(t, &packet.Data()[0], &analysis.Data()[0])
}

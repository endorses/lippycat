//go:build hunter || tap || all

package hunter

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func selectedDNSWire(t *testing.T) []byte {
	message := &layers.DNS{ID: 42, QR: true, Questions: []layers.DNSQuestion{{Name: []byte("first.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}, {Name: []byte("SeLeCtEd.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}, Answers: []layers.DNSResourceRecord{{Name: []byte("owner.test"), Type: layers.DNSTypeCNAME, Class: layers.DNSClassIN, CNAME: []byte("target.test")}}}
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, message.SerializeTo(buffer, gopacket.SerializeOptions{FixLengths: true}))
	return buffer.Bytes()
}
func dnsSelectionPacket(t *testing.T, wire []byte, tcp bool) gopacket.Packet {
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 53}}
	eth := &layers.Ethernet{EthernetType: layers.EthernetTypeIPv4, SrcMAC: []byte{1, 2, 3, 4, 5, 6}, DstMAC: []byte{6, 5, 4, 3, 2, 1}}
	var transport gopacket.SerializableLayer
	if tcp {
		ip.Protocol = layers.IPProtocolTCP
		layer := &layers.TCP{SrcPort: 42000, DstPort: 53, Seq: 101, ACK: true}
		require.NoError(t, layer.SetNetworkLayerForChecksum(ip))
		transport = layer
		wire = append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...)
	} else {
		ip.Protocol = layers.IPProtocolUDP
		layer := &layers.UDP{SrcPort: 42000, DstPort: 53}
		require.NoError(t, layer.SetNetworkLayerForChecksum(ip))
		transport = layer
	}
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, transport, gopacket.Payload(wire)))
	packet := gopacket.NewPacket(b.Bytes(), layers.LinkTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureLength = len(b.Bytes())
	packet.Metadata().Length = len(b.Bytes())
	return packet
}
func TestDNSPacketSelectionWholeWireAllNamesAndCurrentProof(t *testing.T) {
	for _, tcp := range []bool{false, true} {
		t.Run(map[bool]string{false: "UDP", true: "TCP"}[tcp], func(t *testing.T) {
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			filters := []*management.Filter{}
			for _, name := range []string{"first.test", "selected.test", "owner.test", "target.test"} {
				filters = append(filters, &management.Filter{Id: name, Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: name, Enabled: true})
			}
			require.NoError(t, af.UpdateFiltersChecked(filters))
			packet := dnsSelectionPacket(t, selectedDNSWire(t), tcp)
			original := bytes.Clone(packet.Data())
			matched, ids, proof := af.MatchPacketWithSelectionProof(packet)
			require.True(t, matched)
			require.ElementsMatch(t, []string{"first.test", "selected.test", "owner.test", "target.test"}, ids)
			require.Equal(t, original, packet.Data())
			require.NoError(t, af.UpdateFiltersChecked(nil))
			current, _ := af.CurrentSelection(proof)
			require.False(t, current)
			require.NoError(t, af.UpdateFiltersChecked(filters))
			current, _ = af.CurrentSelection(proof)
			require.False(t, current, "removed/re-added DNS predicates cannot revive prior proof")
		})
	}
}
func TestDNSPacketSelectionRejectsMalformedOrPartialWholeOriginal(t *testing.T) {
	for _, tcp := range []bool{false, true} {
		af, err := NewApplicationFilter(nil)
		require.NoError(t, err)
		t.Cleanup(af.Close)
		require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "selected", Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: "*", Enabled: true}}))
		valid := selectedDNSWire(t)
		for _, bad := range [][]byte{append(bytes.Clone(valid), 0), valid[:len(valid)-1], valid[:8]} {
			packet := dnsSelectionPacket(t, bad, tcp)
			require.False(t, af.MatchPacket(packet))
		}
		if !tcp {
			packet := dnsSelectionPacket(t, append(bytes.Clone(valid), []byte("tail")...), false)
			raw := bytes.Clone(packet.Data())
			// This fixture has Ethernet+IPv4 without options. Make UDP shorter
			// than its IP envelope while retaining a valid complete DNS body.
			binary.BigEndian.PutUint16(raw[14+20+4:14+20+6], uint16(8+len(valid)))
			binary.BigEndian.PutUint16(raw[14+20+6:14+20+8], 0)
			short := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
			*short.Metadata() = *packet.Metadata()
			require.False(t, af.MatchPacket(short), "unparsed IP tail cannot borrow complete DNS names")
		}
		if tcp {
			packet := dnsSelectionPacket(t, valid, true)
			transport := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
			frame := bytes.Clone(transport.Payload)
			transport.Payload = append(bytes.Clone(frame), frame...)
			require.False(t, af.MatchPacket(packet), "coalesced originals need multi-message ownership")
			transport.Payload = frame[:len(frame)-1]
			require.False(t, af.MatchPacket(packet))
			transport.Payload = frame
			packet.Metadata().Truncated = true
			require.False(t, af.MatchPacket(packet))
		}
	}
}

//go:build hunter || all

package email

import (
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func originalCheckedMail(t *testing.T, id uint32) capture.PacketInfo {
	t.Helper()
	return originalCheckedMailPacket(t, id, "DATA\r\n")
}

func originalCheckedMailPacket(t *testing.T, id uint32, text string) capture.PacketInfo {
	t.Helper()
	scope := mailScope(t, "physical")
	plain := processorMailPacket(t, scope, 100, true, text, time.Unix(100, 0))
	ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4}
	inner := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(inner, gopacket.SerializeOptions{FixLengths: true}, ethernet, gopacket.Payload(plain.Packet.Data())))
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: id}, gopacket.Payload(inner.Bytes())))
	original, err := capture.NewOriginalRecord(buffer.Bytes(), layers.LinkTypeEthernet, gopacket.CaptureInfo{Timestamp: plain.Packet.Metadata().Timestamp, CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}, packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN}}})
	require.NoError(t, err)
	view, err := packetview.Apply(original.Data(), original.LinkType(), original.Recipe())
	require.NoError(t, err)
	view.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: plain.Packet.Metadata().Timestamp, CaptureLength: len(view.Packet.Data()), Length: len(view.Packet.Data())}
	return capture.PacketInfo{Packet: view.Packet, Original: original, LinkType: view.LinkType, ObservationScope: scope, Interface: scope.InterfaceName()}
}

func TestNativeMailFileInterfaceAvailabilityIsPreserved(t *testing.T) {
	facts := observationscope.Facts{NodeID: "node", ProducerSessionID: "producer", CaptureEpoch: "epoch", InputFile: "same-input.pcap", FileArgumentIndexKnown: true}
	unknown, err := observationscope.New(facts)
	require.NoError(t, err)
	facts.FileInterfaceIDKnown = true
	knownZero, err := observationscope.New(facts)
	require.NoError(t, err)
	input := func(scope observationscope.Scope) capture.PacketInfo {
		info := processorMailPacket(t, scope, 100, true, "DATA\r\n", time.Unix(100, 0))
		info.SourcePath = facts.InputFile
		return info
	}
	key := func(info capture.PacketInfo) MailSessionKey {
		result, err := mailPacketKey(info, info.Packet.TransportLayer().(*layers.TCP))
		require.NoError(t, err)
		return result
	}
	unknownKey, zeroKey := key(input(unknown)), key(input(knownZero))
	require.NotEqual(t, unknownKey, zeroKey, "classic-PCAP scalar zero cannot establish a known PCAPNG interface")
	require.NotEqual(t, unknownKey.namespace, zeroKey.namespace)
	_, known := unknownKey.Scope.FileInterfaceID()
	require.False(t, known)
	_, known = zeroKey.Scope.FileInterfaceID()
	require.True(t, known)
	classic := input(unknown)
	classic.Provenance = &offline.PacketProvenance{Context: offline.CaptureContext{Format: offline.CaptureFormatPCAP}}
	require.Equal(t, unknownKey, key(classic))
	ng := input(unknown)
	ng.Provenance = &offline.PacketProvenance{Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG}}
	require.Equal(t, zeroKey, key(ng), "explicit PCAPNG native context supplies known interface zero")
	nonzero := input(unknown)
	nonzero.SourceInterfaceID = 7
	actual, known := key(nonzero).Scope.FileInterfaceID()
	require.True(t, known)
	require.Equal(t, uint32(7), actual)
	ng.Provenance.Context.InterfaceID = 7
	require.Equal(t, key(nonzero), key(ng), "native file context supplies its actual interface when the scalar is unavailable")
	ng.SourceInterfaceID = 8
	_, err = mailPacketKey(ng, ng.Packet.TransportLayer().(*layers.TCP))
	require.ErrorIs(t, err, observationscope.ErrInvalidScope, "conflicting supplied fallback facts cannot establish an identity")
	// Existing explicit typed source overrides remain authoritative.
	nonzero.ObservationScope = knownZero
	require.Equal(t, zeroKey, key(nonzero))
}

func TestNativeMailCheckedPrefixReconstructsOriginalAndRejectsPresentContradictions(t *testing.T) {
	info := originalCheckedMail(t, 7)
	key, err := mailPacketKey(info, info.Packet.TransportLayer().(*layers.TCP))
	require.NoError(t, err)
	require.Equal(t, checkedMailPrefix(t, 7), key.CheckedEncapsulationScope, "an original recipe recovers removed envelopes without an ancillary stamp")
	require.Equal(t, info.ObservationScope, key.Scope)
	encoded, err := json.Marshal(key)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "CheckedEncapsulationScope")
	require.NotContains(t, string(encoded), "namespace")
	for _, claim := range []string{"packet stamp", "carrier", "effective bytes", "source stamp", "opaque original"} {
		t.Run(claim, func(t *testing.T) {
			input := originalCheckedMail(t, 7)
			switch claim {
			case "packet stamp":
				require.NoError(t, capture.StampDerivedEncapsulation(input.Packet, checkedMailPrefix(t, 8)))
			case "carrier":
				input.NativeEncapsulationScope = checkedMailPrefix(t, 8)
			case "effective bytes":
				other := originalCheckedMail(t, 7)
				input.Packet.Data()[len(input.Packet.Data())-1] ^= 1
				input.Original = other.Original
			case "source stamp":
				capture.StampObservationScope(input.Packet, mailScope(t, "other"))
			case "opaque original":
				original, err := capture.NewOriginalRecord(input.Original.Data(), input.Original.LinkType(), input.Original.CaptureInfo(), packetview.Recipe{Version: packetview.Version})
				require.NoError(t, err)
				view, err := packetview.Apply(original.Data(), original.LinkType(), original.Recipe())
				require.NoError(t, err)
				input.Original, input.Packet = original, view.Packet
			}
			_, err := mailPacketKey(input, &layers.TCP{})
			require.Error(t, err)
		})
	}
}

func TestNativeMailCheckedPrefixUnavailableAndVisibleVLAN(t *testing.T) {
	info := processorMailPacket(t, mailScope(t, "physical"), 100, true, "DATA\r\n", time.Unix(100, 0))
	info.Provenance = &offline.PacketProvenance{Derived: true}
	_, err := mailPacketKey(info, info.Packet.TransportLayer().(*layers.TCP))
	require.Error(t, err, "representative bytes without a checked path cannot share native framing")
	info = checkedMailOriginal(t, info, checkedMailPrefix(t, 7))
	key, err := mailPacketKey(info, info.Packet.TransportLayer().(*layers.TCP))
	require.NoError(t, err, "a separately retained checked stamp is evidence of the path, without claiming original contributors")
	require.Equal(t, checkedMailPrefix(t, 7), key.CheckedEncapsulationScope)
	legacy, err := mailCheckedEncapsulation(capture.PacketInfo{})
	require.NoError(t, err)
	require.False(t, legacy.Available())
	for _, id := range []uint16{7, 8} {
		plain := processorMailPacket(t, mailScope(t, "physical"), 100, true, "DATA\r\n", time.Unix(100, 0))
		ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeDot1Q}
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, ethernet, &layers.Dot1Q{VLANIdentifier: id, Type: layers.EthernetTypeIPv4}, gopacket.Payload(plain.Packet.Data())))
		plain.Packet = gopacket.NewPacket(buffer.Bytes(), layers.LinkTypeEthernet, gopacket.Default)
		plain.LinkType = layers.LinkTypeEthernet
		key, err := mailPacketKey(plain, plain.Packet.TransportLayer().(*layers.TCP))
		require.NoError(t, err)
		layer, err := observationscope.NewVLANLayer(0x8100, id)
		require.NoError(t, err)
		expected, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{layer}})
		require.NoError(t, err)
		require.Equal(t, expected, key.CheckedEncapsulationScope)
		plain.NativeEncapsulationScope, err = observationscope.New(observationscope.Facts{EncapsulationKnown: true})
		require.NoError(t, err)
		_, err = mailPacketKey(plain, plain.Packet.TransportLayer().(*layers.TCP))
		require.Error(t, err, "known-empty carrier cannot erase visible VLAN identity")
	}
}

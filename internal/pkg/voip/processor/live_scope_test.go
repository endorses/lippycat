package processor

import (
	"net"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func nativeLiveInfo(t *testing.T, packet gopacket.Packet, facts observationscope.Facts) capture.PacketInfo {
	t.Helper()
	scope, err := observationscope.New(facts)
	require.NoError(t, err)
	return capture.PacketInfo{Packet: packet, ObservationScope: scope, Interface: facts.InterfaceName}
}
func nativeLiveVLAN(t *testing.T, packet gopacket.Packet, vlan uint16) gopacket.Packet {
	t.Helper()
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{5, 4, 3, 2, 1, 0}, EthernetType: layers.EthernetTypeDot1Q}, &layers.Dot1Q{VLANIdentifier: vlan, Type: layers.EthernetTypeIPv4}, gopacket.Payload(append(append([]byte(nil), packet.NetworkLayer().LayerContents()...), packet.NetworkLayer().LayerPayload()...))))
	out := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	out.Metadata().Timestamp = packet.Metadata().Timestamp
	return out
}
func TestNativeLiveSIPAndRTPShareOnlyConfiguredLogicalOwners(t *testing.T) {
	for _, changed := range []string{"same", "interface", "epoch", "session", "actual VLAN", "same domain mirror"} {
		t.Run(changed, func(t *testing.T) {
			owner := sipretention.New(0, 0)
			filter := &countingFilter{matched: true}
			p := New(Config{LiveCorrelationIsolation: true, SIPRetention: owner, ApplicationFilter: filter, MaxCalls: 3, MaxEndpointAssociations: 6, MaxEndpointsPerCall: 2, ObservationClock: observationclock.NewLive(nil)})
			t.Cleanup(func() {
				p.Close()
				require.Zero(t, owner.Snapshot().MetadataBytes)
				require.Zero(t, owner.Snapshot().PayloadBytes)
			})
			adapter := NewSourceAdapter(p)
			facts := observationscope.Facts{NodeID: "native", ProducerSessionID: "session", CaptureEpoch: "activation", InterfaceName: "eth0", EncapsulationKnown: true, IPVersion: 4}
			if changed == "same domain mirror" {
				facts.ObservationDomainKnown = true
			}
			a, b := facts, facts
			switch changed {
			case "interface", "same domain mirror":
				b.InterfaceName = "eth1"
			case "epoch":
				b.CaptureEpoch = "other"
			case "session":
				b.ProducerSessionID = "other"
			}
			body := "v=0\r\nc=IN IP4 192.168.1.1\r\nm=audio 20000 RTP/AVP 0\r\n"
			first := nativeScopedSIP(t, "same-id", "INVITE", body)
			initial := adapter.ProcessPacketInfo(nativeLiveInfo(t, first, a))
			require.NotNil(t, initial)
			require.True(t, initial.IsVoIPPacket())
			scope := initial.GetCorrelationKey()
			lifetime := initial.GetCallLifetime()
			initial.Release()
			second := nativeScopedSIP(t, "same-id", "OPTIONS", "")
			if changed == "actual VLAN" {
				second = nativeLiveVLAN(t, second, 7)
			}
			filter.matched = false
			later := adapter.ProcessPacketInfo(nativeLiveInfo(t, second, b))
			require.NotNil(t, later)
			shared := changed == "same" || changed == "same domain mirror"
			require.Equal(t, shared, later.IsVoIPPacket(), "sibling cannot borrow sticky SIP selection")
			later.Release()
			rtp := createUDPPacket(t, createRTPPayload(2, 0, 1, 10, 20), 20000, 30000)
			if changed == "actual VLAN" {
				rtp = nativeLiveVLAN(t, rtp, 7)
			}
			media := adapter.ProcessPacketInfo(nativeLiveInfo(t, rtp, b))
			require.NotNil(t, media)
			if shared {
				require.Equal(t, callregistry.MediaResolved, media.GetMediaResolution().Status)
				require.Equal(t, "same-id", media.GetCallID())
				require.Equal(t, lifetime, media.GetCallLifetime())
			} else {
				require.Equal(t, callregistry.MediaUnresolved, media.GetMediaResolution().Status)
				require.Empty(t, media.GetCallID())
			}
			media.Release()
			if !shared {
				filter.matched = true
				sibling := nativeScopedSIP(t, "same-id", "INVITE", body)
				if changed == "actual VLAN" {
					sibling = nativeLiveVLAN(t, sibling, 7)
				}
				result := adapter.ProcessPacketInfo(nativeLiveInfo(t, sibling, b))
				require.NotNil(t, result)
				siblingScope := result.GetCorrelationKey()
				result.Release()
				require.NotEqual(t, scope, siblingScope)
				require.Len(t, p.ActiveCalls(), 2)
				adapter.CleanupCallPortsScope("same-id", scope)
				_, exists := p.CallScope("same-id", siblingScope)
				require.True(t, exists, "old-scope cleanup retains active sibling")
			}
		})
	}
}

func TestNativeLiveIPv4SIPCanOwnAdvertisedIPv6Media(t *testing.T) {
	p := New(Config{LiveCorrelationIsolation: true})
	t.Cleanup(p.Close)
	adapter := NewSourceAdapter(p)
	facts := observationscope.Facts{CaptureEpoch: "activation", InterfaceName: "eth0", IPVersion: 4, EncapsulationKnown: true}
	body := "v=0\r\nc=IN IP6 2001:db8::1\r\nm=audio 20000 RTP/AVP 0\r\n"
	sip := adapter.ProcessPacketInfo(nativeLiveInfo(t, nativeScopedSIP(t, "cross-family", "INVITE", body), facts))
	require.NotNil(t, sip)
	require.True(t, sip.IsVoIPPacket())
	scope := sip.GetCorrelationKey()
	sip.Release()
	ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
	udp := &layers.UDP{SrcPort: 20000, DstPort: 30000}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload(createRTPPayload(2, 0, 1, 10, 20))))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeIPv6, gopacket.Default)
	facts.IPVersion = 6
	media := adapter.ProcessPacketInfo(nativeLiveInfo(t, packet, facts))
	require.NotNil(t, media)
	defer media.Release()
	require.Equal(t, callregistry.MediaResolved, media.GetMediaResolution().Status)
	require.Equal(t, "cross-family", media.GetCallID())
	require.Equal(t, scope, media.GetCorrelationKey())
}

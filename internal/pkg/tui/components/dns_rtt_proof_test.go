//go:build tui || all

package components

import (
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func dnsRTTWirePacket(t *testing.T, node, iface, question string, response bool, at time.Time, transactionID ...uint16) (types.PacketDisplay, gopacket.Packet) {
	t.Helper()
	src, dst := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 53)
	sport, dport := layers.UDPPort(42000), layers.UDPPort(53)
	if response {
		src, dst, sport, dport = dst, src, dport, sport
	}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: src, DstIP: dst}
	udp := &layers.UDP{SrcPort: sport, DstPort: dport}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	id := uint16(7)
	if len(transactionID) != 0 {
		id = transactionID[0]
	}
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: []byte{2, 0, 0, 0, 0, 1}, DstMAC: []byte{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}, ip, udp,
		&layers.DNS{ID: id, QR: response, RD: true, Questions: []layers.DNSQuestion{{Name: []byte(question), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	require.Nil(t, packet.ErrorLayer())
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(packet.Data()), Length: len(packet.Data())}
	metadata := dns.NewParser().Parse(packet)
	require.NotNil(t, metadata)
	return types.PacketDisplay{NodeID: node, Interface: iface, Timestamp: at, SrcIP: src.String(), DstIP: dst.String(), SrcPort: sport.String(), DstPort: dport.String(), Transport: 17, Protocol: "DNS", LinkType: layers.LinkTypeEthernet, RawData: packet.Data(), DNSData: metadata}, packet
}

func TestDNSViewDoesNotInventRTTFromTransactionID(t *testing.T) {
	for _, variant := range []string{"other-node", "other-interface", "other-question", "unproven-same-source"} {
		for _, responseFirst := range []bool{false, true} {
			t.Run(variant+map[bool]string{false: "/query-first", true: "/response-first"}[responseFirst], func(t *testing.T) {
				view := NewDNSQueriesView()
				at := time.Unix(100, 0)
				query, _ := dnsRTTWirePacket(t, "hunter-a", "eth0", "first.test", false, at)
				node, iface, question := query.NodeID, query.Interface, query.DNSData.QueryName
				switch variant {
				case "other-node":
					node = "hunter-b"
				case "other-interface":
					iface = "eth1"
				case "other-question":
					question = "different.test"
				}
				response, _ := dnsRTTWirePacket(t, node, iface, question, true, at.Add(25*time.Millisecond))
				require.False(t, response.DNSData.CorrelatedQuery)
				if responseFirst {
					view.UpdateFromPacket(&response)
					view.UpdateFromPacket(&query)
				} else {
					view.UpdateFromPacket(&query)
					view.UpdateFromPacket(&response)
				}
				for _, row := range view.queryMap {
					require.Zero(t, row.AvgResponseTimeMs, "display timestamps and transaction IDs do not prove DNS request/response ownership")
				}
				require.EqualValues(t, 1, view.queryMap["first.test"].QueryCount)
				require.EqualValues(t, 1, view.queryMap[question].ResponseCount)
			})
		}
	}
}

func TestDNSViewKeepsValidatedRTTWithoutDilutionByUncorrelatedResponses(t *testing.T) {
	view := NewDNSQueriesView()
	tracker, err := dns.NewQueryTracker(dns.DefaultTrackerConfig())
	require.NoError(t, err)
	t.Cleanup(tracker.Stop)
	scope, err := observationscope.New(observationscope.Facts{NodeID: "hunter-a", InterfaceName: "eth0", CaptureEpoch: "activation"})
	require.NoError(t, err)
	at := time.Unix(100, 0)
	for i, ms := range []time.Duration{20, 40} {
		query, rawQuery := dnsRTTWirePacket(t, "hunter-a", "eth0", "first.test", false, at, uint16(i+10))
		response, rawResponse := dnsRTTWirePacket(t, "hunter-a", "eth0", "first.test", true, at.Add(ms*time.Millisecond), uint16(i+10))
		require.False(t, tracker.ObservePacket(scope, rawQuery, query.DNSData))
		require.True(t, tracker.ObservePacket(scope, rawResponse, response.DNSData))
		require.True(t, response.DNSData.CorrelatedQuery)
		view.UpdateFromPacket(&query)
		view.UpdateFromPacket(&response)
		unrelated, _ := dnsRTTWirePacket(t, "hunter-b", "eth1", "first.test", true, at.Add(time.Second))
		view.UpdateFromPacket(&unrelated)
		at = at.Add(2 * time.Second)
	}
	row := view.queryMap["first.test"]
	require.EqualValues(t, 2, row.QueryCount)
	require.EqualValues(t, 4, row.ResponseCount, "domain aggregation includes uncorrelated responses")
	require.EqualValues(t, 30, row.AvgResponseTimeMs, "only validated response samples contribute to the mean")
	view.Clear()
	require.Zero(t, view.Count())
	query, rawQuery := dnsRTTWirePacket(t, "hunter-a", "eth0", "first.test", false, at, 12)
	response, rawResponse := dnsRTTWirePacket(t, "hunter-a", "eth0", "first.test", true, at.Add(50*time.Millisecond), 12)
	require.False(t, tracker.ObservePacket(scope, rawQuery, query.DNSData))
	require.True(t, tracker.ObservePacket(scope, rawResponse, response.DNSData))
	view.UpdateFromPacket(&response)
	require.EqualValues(t, 50, view.queryMap["first.test"].AvgResponseTimeMs, "clear releases the old domain's sample count")
}

func TestDNSViewPreservesResponseTimeDisplayBounds(t *testing.T) {
	for _, ms := range []int64{-1, 0, 30000} {
		view := NewDNSQueriesView()
		packet, _ := dnsRTTWirePacket(t, "hunter-a", "eth0", "first.test", true, time.Unix(100, 0))
		packet.DNSData.CorrelatedQuery, packet.DNSData.QueryResponseTimeMs = true, ms
		view.UpdateFromPacket(&packet)
		row := view.queryMap["first.test"]
		require.Zero(t, row.AvgResponseTimeMs)
		require.Zero(t, row.rttSamples, "zero/invalid display RTT does not dilute later positive samples")
		packet.DNSData.QueryResponseTimeMs = 20
		view.UpdateFromPacket(&packet)
		require.EqualValues(t, 20, row.AvgResponseTimeMs)
		require.EqualValues(t, 2, row.ResponseCount)
		require.EqualValues(t, 1, row.rttSamples)
	}
}

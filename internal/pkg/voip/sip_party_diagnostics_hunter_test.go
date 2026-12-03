//go:build hunter || all

package voip

import (
	"bytes"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestHunterSIPPartyDiagnostics(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			logs := sdpDiagnosticsCapture(t)
			tracker := TestCallTracker(t)
			buffers := NewBufferManager(time.Minute, 100)
			t.Cleanup(buffers.Close)
			dst := &recordingHunterForwarder{}
			callID := "party-diagnostic"
			message := diagnosticSIPMessage(callID, "c=IN IP4 192.0.2.1\r\nm=audio 10000 RTP/AVP 0\r\n")
			message = bytes.ReplaceAll(message, []byte("selected@"), []byte(diagnosticCaller+"@"))
			message = bytes.ReplaceAll(message, []byte("peer@"), []byte(diagnosticCallee+"@"))
			var status string
			switch transport {
			case "udp":
				handler := NewUDPPacketHandler(tracker, dst, buffers)
				t.Cleanup(handler.Close)
				handler.SetApplicationFilter(&hunterIdentityFilter{needle: diagnosticCaller, ids: []string{"rule"}})
				fixture := &udpSelectionHarness{t: t, ip: "192.0.2.1", peer: "192.0.2.2", family: "IP4"}
				packet := fixture.packet(5060, 5060, message)
				require.True(t, handler.HandleUDPPacket(capture.PacketInfo{Packet: packet, Interface: "test0", LinkType: layers.LinkTypeEthernet}, packet.Layer(layers.LayerTypeUDP).(*layers.UDP)))
				handler.Close()
				status = "UDP SIP call matched filter, packets forwarded"
			case "tcp":
				handler := NewHunterForwardHandler(tracker, dst, buffers)
				t.Cleanup(handler.Close)
				handler.SetApplicationFilter(&mutablePayloadFilter{needle: diagnosticCaller})
				netFlow, ports := hunterFlow(t)
				require.True(t, handler.HandleSIPMessageAt(message, callID, "192.0.2.1:5060", "198.51.100.2:5060", netFlow, ports, time.Now()))
				handler.Close()
				status = "TCP SIP message matched filter, forwarding to processor"
			}
			require.Equal(t, 1, dst.count())
			sip := dst.records[0].meta.GetSip()
			require.Equal(t, diagnosticCaller, sip.GetFromUser())
			require.Equal(t, diagnosticCallee, sip.GetToUser())
			requirePrivateSIPPartyLogs(t, logs, status)
		})
	}
}

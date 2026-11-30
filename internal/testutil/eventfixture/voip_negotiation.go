package eventfixture

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

// VoIPRecord describes the exact observation selected by the two SIP identity rules.
type VoIPRecord struct {
	Timestamp      time.Time
	Media          bool
	CallID, RuleID string
}

// WriteNegotiatedVoIP creates a capture and indexes its selected originals by their unique bytes.
func WriteNegotiatedVoIP(t testing.TB, path string, provisionalOffer bool) map[string]VoIPRecord {
	t.Helper()
	const caller = "192.0.2.1"
	const peer = "192.0.2.2"
	file, err := os.Create(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	w := pcapgo.NewWriterNanos(file)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	expected := make(map[string]VoIPRecord)
	at := time.Unix(1700000000, 0)
	user, callID := "origin", "negotiated-dialog"
	write := func(src, dst string, sport, dport uint16, payload []byte, media, selected bool) {
		t.Helper()
		at = at.Add(time.Millisecond)
		info, err := NetworkDatagram(src, dst, sport, dport, payload, at)
		require.NoError(t, err)
		require.NoError(t, w.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
		if selected {
			expected[string(info.Packet.Data())] = VoIPRecord{at, media, callID, user + "-rule"}
		}
	}
	sip := func(start, tag, branch, cseq, headers, body string) {
		t.Helper()
		src, dst := caller, peer
		if strings.HasPrefix(start, "SIP/2.0 ") {
			src, dst = peer, caller
		}
		write(src, dst, 5060, 5060, DialogMessage(user, callID, start, tag, branch, cseq, headers, body), false, true)
	}
	var seq byte
	media := func(originPort, peerPort uint16, selected bool) {
		seq++
		write(caller, peer, originPort, peerPort, []byte{0x80, 0, 0, seq, 0, 0, 0, seq, 0, 0, 0, 7}, true, selected)
	}
	const invite = "INVITE sip:peer@example.invalid SIP/2.0"
	sip(invite, "", "z9hG4bK-initial", "1 INVITE", "Supported: 100rel\r\n", "")
	if provisionalOffer {
		// Both early dialogs share a Call-ID and have different To tags.
		media(13000, 21000, false)
		sip("SIP/2.0 183 Session Progress", "other-peer", "z9hG4bK-initial", "1 INVITE", "Require: 100rel\r\nRSeq: 102\r\n", AudioSDP(peer, 21000))
		media(13000, 21000, true)
		sip("SIP/2.0 183 Session Progress", "peer", "z9hG4bK-initial", "1 INVITE", "Require: 100rel\r\nRSeq: 101\r\n", AudioSDP(peer, 20000))
		media(13000, 20000, true)
		media(10000, 23000, false)
		sip("PRACK sip:peer@example.invalid SIP/2.0", "peer", "z9hG4bK-prack", "2 PRACK", "RAck: 101 1 INVITE\r\n", AudioSDP(caller, 10000))
		sip("SIP/2.0 200 OK", "peer", "z9hG4bK-prack", "2 PRACK", "", "")
		sip("SIP/2.0 200 OK", "peer", "z9hG4bK-initial", "1 INVITE", "", "")
		sip("ACK sip:peer@example.invalid SIP/2.0", "peer", "z9hG4bK-ack", "1 ACK", "", "")
	} else {
		sip("SIP/2.0 200 OK", "peer", "z9hG4bK-initial", "1 INVITE", "", AudioSDP(peer, 20000))
		media(13000, 20000, true)
		media(10000, 23000, false)
		sip("ACK sip:peer@example.invalid SIP/2.0", "peer", "z9hG4bK-ack", "1 ACK", "", AudioSDP(caller, 10000))
	}
	media(10000, 23000, true)
	media(10000, 20000, true)
	media(12000, 22000, false)
	sip("UPDATE sip:peer@example.invalid SIP/2.0", "peer", "z9hG4bK-update", "3 UPDATE", "", AudioSDP(caller, 12000))
	sip("SIP/2.0 200 OK", "peer", "z9hG4bK-update", "3 UPDATE", "", AudioSDP(peer, 22000))
	media(12000, 22000, true)
	sip(invite, "peer", "z9hG4bK-reinvite", "4 INVITE", "", AudioSDP(caller, 10000))
	sip("SIP/2.0 200 OK", "peer", "z9hG4bK-reinvite", "4 INVITE", "", AudioSDP(peer, 20000))
	sip("ACK sip:peer@example.invalid SIP/2.0", "peer", "z9hG4bK-final-ack", "4 ACK", "", "")
	media(10000, 20000, true)
	// File time advances past the old call lifetime before a different
	// identity reuses its media endpoint. Only the new call may claim it.
	at = at.Add(24 * time.Hour)
	media(10000, 20000, false)
	user, callID = "successor", "successor-dialog"
	sip(invite, "", "z9hG4bK-successor", "1 INVITE", "", AudioSDP(caller, 10000))
	media(10000, 20000, true)
	return expected
}

func DialogMessage(user, callID, start, tag, branch, cseq, extra, body string) []byte {
	to := "<sip:peer@example.invalid>"
	if tag != "" {
		to += ";tag=" + tag
	}
	content := ""
	if body != "" {
		content = "Content-Type: application/sdp\r\n"
	}
	return []byte(fmt.Sprintf("%s\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=%s\r\nFrom: <sip:%s@example.invalid>;tag=origin\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: %s\r\n%s%sContent-Length: %d\r\n\r\n%s", start, branch, user, to, callID, cseq, extra, content, len(body), body))
}
func AudioSDP(ip string, port int) string {
	return fmt.Sprintf("v=0\r\nc=IN IP4 %s\r\nm=audio %d RTP/AVP 0\r\n", ip, port)
}

// NegotiatedConnection contains the physical observations for one selected UDP
// flow in the negotiated-media fixture. Each dialog begins after the previous
// connection-generation timeout.
type NegotiatedConnection struct {
	SourceAddress, DestinationAddress                              string
	SourcePort, DestinationPort                                    uint16
	First, Last                                                    time.Time
	OriginPackets, ResponsePackets, OriginIPBytes, ResponseIPBytes uint64
}

// NegotiatedConnections builds expected connection summaries from the selected
// original frames, independently of the packet analyzer and connection tracker.
func NegotiatedConnections(t testing.TB, selected map[string]VoIPRecord) []NegotiatedConnection {
	t.Helper()
	type generation struct {
		call     string
		src, dst uint16
	}
	flows := make(map[generation]NegotiatedConnection)
	for frame, rec := range selected {
		pkt := gopacket.NewPacket([]byte(frame), layers.LayerTypeEthernet, gopacket.Default)
		ip := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		udp := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP)
		src, dst := uint16(udp.SrcPort), uint16(udp.DstPort)
		fromOrigin := ip.SrcIP.String() == "192.0.2.1"
		if !fromOrigin {
			src, dst = dst, src
		}
		id := generation{rec.CallID, src, dst}
		flow := flows[id]
		flow.SourcePort, flow.DestinationPort = src, dst
		flow.SourceAddress, flow.DestinationAddress = ip.SrcIP.String(), ip.DstIP.String()
		if !fromOrigin {
			flow.SourceAddress, flow.DestinationAddress = flow.DestinationAddress, flow.SourceAddress
		}
		if flow.First.IsZero() || rec.Timestamp.Before(flow.First) {
			flow.First = rec.Timestamp
		}
		if rec.Timestamp.After(flow.Last) {
			flow.Last = rec.Timestamp
		}
		if fromOrigin {
			flow.OriginPackets++
			flow.OriginIPBytes += uint64(ip.Length)
		} else {
			flow.ResponsePackets++
			flow.ResponseIPBytes += uint64(ip.Length)
		}
		flows[id] = flow
	}
	sums := make([]NegotiatedConnection, 0, len(flows))
	for _, f := range flows {
		sums = append(sums, f)
	}
	sort.Slice(sums, func(i, j int) bool { return sums[i].First.Before(sums[j].First) })
	return sums
}

package eventfixture

import (
	"fmt"
	"net"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// SMTPExchange creates generated originals in capture order, with separate
// command, server approval, segmented content and terminator observations.
// An empty approval models unavailable DATA approval; "starttls" models an
// upgrade followed by ciphertext-like bytes that contain forged SMTP text.
func SMTPExchange(approval string, start time.Time) ([]capture.PacketInfo, error) {
	return SMTPExchangeOnPorts(approval, start, 40000, 25, "captured\r\n\tapproval", "")
}

// SMTPExchangeOnPorts puts subjectTail in a later TCP segment when nonempty.
func SMTPExchangeOnPorts(approval string, start time.Time, clientPort, serverPort layers.TCPPort, subjectFirst, subjectTail string) ([]capture.PacketInfo, error) {
	type part struct {
		server, syn, fin bool
		text             string
	}
	parts := []part{{syn: true}, {server: true, syn: true}, {server: true, text: "220 ready\r\n"}}
	if approval == "starttls" {
		parts = append(parts, part{text: "STARTTLS\r\n"}, part{server: true, text: "220 upgrade\r\n"}, part{text: "DATA\r\nSubject: forged\r\n\r\nhidden\r\n.\r\n"})
	} else {
		parts = append(parts, part{text: "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n"}, part{server: true, text: "250 sender\r\n250 recipient\r\n" + approval})
		header := "Subject: " + subjectFirst
		if subjectTail != "" {
			parts = append(parts, part{text: header})
			header = subjectTail
		}
		parts = append(parts, part{text: header + "\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n"},
			part{text: "Content-Disposition: attachment; filename=approved.txt\r\n\r\nhello\r\n--x--\r\n"}, part{text: ".\r\n"}, part{server: true, text: "250 accepted\r\n"})
	}
	parts = append(parts, part{fin: true}, part{server: true, fin: true})
	seqs := [2]uint32{1000, 9000}
	packets := make([]capture.PacketInfo, 0, len(parts))
	for i, part := range parts {
		dir := 0
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 10), DstIP: net.IPv4(192, 0, 2, 25)}
		tcp := &layers.TCP{SrcPort: clientPort, DstPort: serverPort, SYN: part.syn, FIN: part.fin, ACK: !part.syn || part.server, Window: 65535}
		if part.server {
			dir = 1
			ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
			eth.SrcMAC, eth.DstMAC = eth.DstMAC, eth.SrcMAC
			tcp.SrcPort, tcp.DstPort = tcp.DstPort, tcp.SrcPort
		}
		tcp.Seq, tcp.Ack = seqs[dir], seqs[1-dir]
		if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
			return nil, fmt.Errorf("set SMTP fixture checksum: %w", err)
		}
		buffer := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(part.text)); err != nil {
			return nil, fmt.Errorf("serialize SMTP fixture: %w", err)
		}
		packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: start.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}
		packets = append(packets, capture.PacketInfo{Packet: packet, Interface: "smtp-capture", LinkType: layers.LinkTypeEthernet})
		seqs[dir] += uint32(len(part.text))
		if part.syn || part.fin {
			seqs[dir]++
		}
	}
	return packets, nil
}

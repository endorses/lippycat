//go:build hunter || all

package hunter

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func nativeQuitMailOriginals(t *testing.T, completed, coalesced bool) ([]capture.PacketInfo, map[uint64]bool) {
	t.Helper()
	templates, _ := nativeSharedMailOriginals(t, []string{"selected-a"})
	type part struct {
		server, syn, fin, afterQuit bool
		text                        string
	}
	command := "MAIL FROM:<forged@example.test>\r\nRCPT TO:<forged-recipient@example.test>\r\nDATA\r\n"
	approval := "250 sender\r\n250 recipient\r\n354 continue\r\n"
	parts := []part{{syn: true}, {server: true, syn: true}, {server: true, text: "220 ready\r\n"}}
	if completed {
		parts = append(parts, part{text: "MAIL FROM:<valid@example.test>\r\nRCPT TO:<valid-recipient@example.test>\r\nDATA\r\n"}, part{server: true, text: approval}, part{text: "Subject: selected-a\r\n\r\nvalid body\r\n.\r\nQUIT\r\n" + command, afterQuit: true}, part{server: true, text: "250 accepted\r\n221 closing\r\n" + approval, afterQuit: true})
	} else if coalesced {
		parts = append(parts, part{text: "MAIL FROM:<abandoned@example.test>\r\nQUIT\r\n" + command, afterQuit: true}, part{server: true, text: "250 abandoned sender\r\n221 closing\r\n" + approval, afterQuit: true})
	} else {
		parts = append(parts, part{text: "MAIL FROM:<abandoned@example.test>\r\n"}, part{text: "QUIT\r\n", afterQuit: true}, part{text: command, afterQuit: true}, part{server: true, text: "250 abandoned sender\r\n221 closing\r\n" + approval, afterQuit: true})
	}
	parts = append(parts, part{text: "Subject: selected-forged\r\n\r\nforged body\r\n.\r\n", afterQuit: true}, part{server: true, text: "250 forged accepted\r\n", afterQuit: true}, part{fin: true, afterQuit: true}, part{server: true, fin: true, afterQuit: true})
	seq := [2]uint32{1000, 9000}
	start := templates[0].Packet.Metadata().Timestamp
	originals := make([]capture.PacketInfo, 0, len(parts))
	post := make(map[uint64]bool)
	for i, p := range parts {
		dir := 0
		if p.server {
			dir = 1
		}
		info := templates[dir]
		eth := *info.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
		ip := *info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		tcp := *info.Packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
		tcp.Seq, tcp.Ack = seq[dir], seq[1-dir]
		tcp.SYN, tcp.FIN, tcp.ACK = p.syn, p.fin, !p.syn || p.server
		require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
		wire := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(p.text)))
		info.Packet = gopacket.NewPacket(wire.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
		info.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: start.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(wire.Bytes()), Length: len(wire.Bytes()), InterfaceIndex: 9}
		info.SourceSequence = uint64(i)
		originals = append(originals, info)
		if p.afterQuit {
			post[uint64(i)] = true
		}
		seq[dir] += uint32(len(p.text))
		if p.syn || p.fin {
			seq[dir]++
		}
	}
	return originals, post
}

func TestMailNativeQUITStopsLaterMessageSelection(t *testing.T) {
	for _, trace := range []struct {
		name                 string
		completed, coalesced bool
	}{{name: "completed body and QUIT share original", completed: true}, {name: "abandoned MAIL QUIT and forged commands coalesced", coalesced: true}, {name: "abandoned MAIL separate QUIT and forged commands"}} {
		for _, policy := range []struct {
			name      string
			ip, local bool
		}{{name: "email subject and address"}, {name: "independent IP", ip: true}, {name: "independent IP with positive local", ip: true, local: true}} {
			t.Run(fmt.Sprintf("%s/%s", trace.name, policy.name), func(t *testing.T) {
				originals, post := nativeQuitMailOriginals(t, trace.completed, trace.coalesced)
				filters := []*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected-*", Enabled: true}, {Id: "forged-address", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "forged*@example.test", Enabled: true}}
				if policy.ip {
					filters = append(filters, &management.Filter{Id: "packet-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true})
				}
				var local *email.ContentFilter
				if policy.local {
					local = email.NewContentFilter(email.ContentFilterConfig{SubjectPatterns: []string{"selected-*"}})
				}
				h := newNativeSharedMailHarness(t, filters, local)
				var packets []*pipeline.PacketEnvelope
				if policy.ip && !policy.local {
					h.feed(t, originals[:len(originals)-2])
					packets = nativeQuitWaitForSource(t, h, uint64(len(originals)-3))
					h.feed(t, originals[len(originals)-2:])
				} else {
					h.feed(t, originals)
				}
				packets = append(packets, h.finish(t)...)
				seen := assertNativeSharedOriginalFacts(t, originals, packets)
				for seq := range post {
					env := seen[seq]
					if !policy.ip || policy.local {
						require.False(t, env != nil, "QUIT and later plaintext cannot inherit message or address authority: source %d", seq)
						continue
					}
					require.NotNil(t, env, "independently selected original must retain complete raw capture after semantic QUIT: source %d", seq)
					require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
					require.Equal(t, []string{"packet-ip"}, env.MatchedFilterIDs)
					require.Empty(t, env.InheritedMatchedFilterIDs)
					metadata := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
					require.Nil(t, metadata.Email, "QUIT/mixed/control/tail originals must remain flow-only")
					require.Empty(t, metadata.Info)
					require.Equal(t, "SMTP", metadata.Protocol)
				}
				for seq, env := range seen {
					metadata := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
					if metadata.Email != nil {
						require.True(t, trace.completed)
						require.False(t, post[seq])
						require.Equal(t, "selected-a", metadata.Email.Subject)
						require.Equal(t, "valid@example.test", metadata.Email.MailFrom)
						require.Equal(t, []string{"valid-recipient@example.test"}, metadata.Email.RcptTo)
						require.NotContains(t, env.MatchedFilterIDs, "forged-address")
					}
				}
				if trace.completed && (!policy.ip || policy.local) {
					for _, seq := range []uint64{3, 4} {
						env := seen[seq]
						require.NotNil(t, env, "truthful standalone A input survives a later QUIT")
						metadata := &data.PacketMetadata{}
						require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
						require.NotNil(t, metadata.Email)
						require.Equal(t, "selected-a", metadata.Email.Subject)
						require.Equal(t, []string{"subject"}, env.InheritedMatchedFilterIDs)
					}
				}
				if policy.ip && !policy.local {
					require.Len(t, seen, len(originals), "semantic termination does not change independent raw packet eligibility")
				} else if !trace.completed {
					require.Empty(t, seen, "abandoned and post-QUIT transactions furnish no completed selection")
				}
				final := h.processor.GetBufferStats()
				require.Zero(t, final.RetainedBytes)
				require.Zero(t, final.RetainedSelectionBytes)
				require.Zero(t, final.RetainedMetadataBytes)
			})
		}
	}
}

func nativeQuitWaitForSource(t *testing.T, h *nativeSharedMailHarness, sequence uint64) []*pipeline.PacketEnvelope {
	t.Helper()
	var packets []*pipeline.PacketEnvelope
	for {
		select {
		case batch := <-h.batches:
			packets = append(packets, batch.Packets...)
			for _, env := range batch.Packets {
				if env.Source.LogicalSequence == sequence {
					return packets
				}
			}
		case <-time.After(time.Second):
			t.Fatal("independently selected post-QUIT bytes did not publish before native FIN")
		}
	}
}

func TestMailNativeQUITDrainsBinaryTailBeyondLineBudgetBeforeFIN(t *testing.T) {
	originals, _ := nativeQuitMailOriginals(t, false, false)
	// Use the abandoned MAIL, QUIT and fake commands as the prefix. The native
	// observer has already terminated SMTP interpretation before binary input.
	prefix := append([]capture.PacketInfo(nil), originals[:6]...)
	template := originals[7]
	tcpTemplate := template.Packet.TransportLayer().(*layers.TCP)
	clientSequence := tcpTemplate.Seq
	// Seventeen individually valid IPv4 payloads exceed the parser's default
	// line budget in aggregate. No binary fragment contains a line delimiter.
	payload := bytes.Repeat([]byte{0x80, 0, 0xfe, 0x7f}, 16000)
	require.NotContains(t, string(payload), "\n")
	for i := 0; i < 17; i++ {
		info := template
		eth := *info.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
		ip := *info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		tcp := *tcpTemplate
		tcp.Seq = clientSequence
		tcp.FIN = false
		tcp.SYN = false
		require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
		wire := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(payload)))
		info.Packet = gopacket.NewPacket(wire.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
		info.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{CaptureLength: len(wire.Bytes()), Length: len(wire.Bytes()), InterfaceIndex: 9}
		prefix = append(prefix, info)
		clientSequence += uint32(len(payload))
	}
	require.Greater(t, 17*len(payload), email.DefaultMaxEmailPendingBytes)
	clientFIN := originals[len(originals)-2]
	eth := *clientFIN.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	ip := *clientFIN.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	tcp := *clientFIN.Packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	tcp.Seq = clientSequence
	require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
	wire := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp))
	clientFIN.Packet = gopacket.NewPacket(wire.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	clientFIN.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{CaptureLength: len(wire.Bytes()), Length: len(wire.Bytes()), InterfaceIndex: 9}
	prefix = append(prefix, clientFIN, originals[len(originals)-1])
	originals = nativeQuitResequence(t, prefix, nil)
	h := newNativeSharedMailHarness(t, []*management.Filter{{Id: "packet-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true}}, nil)
	h.feed(t, originals[:len(originals)-2])
	packets := nativeQuitWaitForSource(t, h, uint64(len(originals)-3))
	require.Zero(t, h.processor.GetBufferStats().AbortedSessions, "terminal draining must not apply SMTP line framing to binary tail")
	h.feed(t, originals[len(originals)-2:])
	packets = append(packets, h.finish(t)...)
	seen := assertNativeSharedOriginalFacts(t, originals, packets)
	require.Len(t, seen, len(originals))
	for sequence := uint64(4); sequence < uint64(len(originals)); sequence++ {
		env := seen[sequence]
		require.NotNil(t, env)
		require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
		require.Empty(t, env.InheritedMatchedFilterIDs)
		metadata := &data.PacketMetadata{}
		require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
		require.Nil(t, metadata.Email)
		require.Empty(t, metadata.Info)
	}
	final := h.processor.GetBufferStats()
	require.Zero(t, final.RetainedBytes)
	require.Zero(t, final.RetainedSelectionBytes)
	require.Zero(t, final.RetainedMetadataBytes)
}

func nativeQuitResequence(t *testing.T, originals []capture.PacketInfo, payloads map[int]string) []capture.PacketInfo {
	t.Helper()
	seq := [2]uint32{1000, 9000}
	var synSeen [2]bool
	for i := range originals {
		info := &originals[i]
		eth := *info.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
		ip := *info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		tcp := *info.Packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
		payload := tcp.Payload
		if text, ok := payloads[i]; ok {
			payload = []byte(text)
		}
		dir := 0
		if tcp.SrcPort == 25 {
			dir = 1
		}
		tcp.Seq, tcp.Ack = seq[dir], seq[1-dir]
		if tcp.SYN && tcp.ACK && !synSeen[1-dir] {
			// A responder-first capture still acknowledges the unseen SYN.
			tcp.Ack++
		}
		synSeen[dir] = synSeen[dir] || tcp.SYN
		require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
		wire := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(payload)))
		ci := info.Packet.Metadata().CaptureInfo
		ci.CaptureLength = len(wire.Bytes())
		ci.Length = len(wire.Bytes())
		info.Packet = gopacket.NewPacket(wire.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
		info.Packet.Metadata().CaptureInfo = ci
		seq[dir] += uint32(len(payload))
		if tcp.SYN || tcp.FIN {
			seq[dir]++
		}
	}
	nativeMailRenumberObservations(originals)
	return originals
}

func TestMailNativeQUITWithoutReplyKeepsTerminalSemantics(t *testing.T) {
	for _, policy := range []struct {
		name      string
		ip, local bool
	}{{name: "subject and address"}, {name: "independent IP", ip: true}, {name: "IP with positive local", ip: true, local: true}} {
		t.Run(policy.name, func(t *testing.T) {
			base, _ := nativeQuitMailOriginals(t, false, false)
			// The abandoned MAIL has a captured reply before QUIT. Neither a QUIT
			// response nor any post-QUIT fake approval is captured before orderly FIN.
			originals := append([]capture.PacketInfo(nil), base[:4]...)
			originals = append(originals, base[6], base[4], base[5], base[7], base[9], base[10])
			originals = nativeQuitResequence(t, originals, map[int]string{4: "250 abandoned sender\r\n"})
			filters := []*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected-*", Enabled: true}, {Id: "forged-address", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "forged*@example.test", Enabled: true}}
			if policy.ip {
				filters = append(filters, &management.Filter{Id: "packet-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true})
			}
			var local *email.ContentFilter
			if policy.local {
				local = email.NewContentFilter(email.ContentFilterConfig{SubjectPatterns: []string{"selected-*"}})
			}
			h := newNativeSharedMailHarness(t, filters, local)
			var packets []*pipeline.PacketEnvelope
			if policy.ip && !policy.local {
				h.feed(t, originals[:len(originals)-2])
				packets = nativeQuitWaitForSource(t, h, uint64(len(originals)-3))
				h.feed(t, originals[len(originals)-2:])
			} else {
				h.feed(t, originals)
			}
			packets = append(packets, h.finish(t)...)
			seen := assertNativeSharedOriginalFacts(t, originals, packets)
			if policy.ip && !policy.local {
				require.Len(t, seen, len(originals))
				for _, env := range seen {
					require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
					require.Empty(t, env.InheritedMatchedFilterIDs)
					metadata := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
					require.Nil(t, metadata.Email)
					require.Empty(t, metadata.Info)
				}
			} else {
				require.Empty(t, seen, "missing QUIT reply cannot revive abandoned or post-QUIT message authority")
			}
			final := h.processor.GetBufferStats()
			require.Zero(t, final.RetainedBytes)
			require.Zero(t, final.RetainedMetadataBytes)
			require.Zero(t, final.RetainedSelectionBytes)
		})
	}
}

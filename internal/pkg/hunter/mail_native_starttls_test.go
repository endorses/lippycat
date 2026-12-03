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

func nativeSTARTTLSMailOriginals(t *testing.T, completed, serverFirst, multiline, premature bool) ([]capture.PacketInfo, map[uint64]bool) {
	t.Helper()
	templates, _ := nativeSharedMailOriginals(t, []string{"selected-a"})
	type part struct {
		server, syn, fin, opaque bool
		text                     string
	}
	parts := []part{{syn: true}, {server: true, syn: true}, {server: true, text: "220 ready\r\n"}}
	approval := "250 sender\r\n250 recipient\r\n354 continue\r\n"
	fakeCommand := "MAIL FROM:<forged@example.test>\r\nRCPT TO:<forged-recipient@example.test>\r\nDATA\r\n"
	binary := "\x16\x03\x03\x00\x10\xff\x00\x80\r\n"
	accepted := "220 Begin TLS\r\n"
	if multiline {
		accepted = "220-Extensions follow\r\n220 Begin TLS\r\n"
	}
	if completed {
		parts = append(parts, part{text: "MAIL FROM:<valid@example.test>\r\nRCPT TO:<valid-recipient@example.test>\r\nDATA\r\n"}, part{server: true, text: approval}, part{text: "Subject: selected-a\r\n\r\nvalid body\r\n.\r\nSTARTTLS\r\n", opaque: true})
		accepted = "250 accepted\r\n" + accepted
	} else {
		parts = append(parts, part{text: "STARTTLS\r\n", opaque: true})
	}
	if premature {
		parts = append(parts, part{text: fakeCommand, opaque: true})
	}
	parts = append(parts, part{server: true, text: accepted + binary + fakeCommand, opaque: true}, part{text: binary + fakeCommand, opaque: true}, part{server: true, text: approval, opaque: true}, part{text: "Subject: selected-forged\r\n\r\nforged encrypted body\r\n.\r\n", opaque: true}, part{server: true, text: "250 forged accepted\r\n", opaque: true}, part{fin: true, opaque: true}, part{server: true, fin: true, opaque: true})
	if serverFirst {
		parts[0], parts[1] = parts[1], parts[0]
	}
	seq := [2]uint32{1000, 9000}
	start := templates[0].Packet.Metadata().Timestamp
	originals := make([]capture.PacketInfo, 0, len(parts))
	opaque := make(map[uint64]bool)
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
		if serverFirst && i == 0 {
			// The response acknowledges the opening SYN even when capture sees
			// that SYN later. Its sequence byte has already been consumed.
			tcp.Ack++
		}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
		wire := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(p.text)))
		info.Packet = gopacket.NewPacket(wire.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
		info.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: start.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(wire.Bytes()), Length: len(wire.Bytes()), InterfaceIndex: 9}
		info.SourceSequence = uint64(i)
		originals = append(originals, info)
		if p.opaque {
			opaque[uint64(i)] = true
		}
		seq[dir] += uint32(len(p.text))
		if p.syn || p.fin {
			seq[dir]++
		}
	}
	return originals, opaque
}

func TestMailNativeSTARTTLSEncryptedOriginalsRequireIndependentSelection(t *testing.T) {
	for _, trace := range []struct {
		name                              string
		completed, serverFirst, multiline bool
	}{{name: "completed A shares STARTTLS original", completed: true}, {name: "standalone STARTTLS"}, {name: "server first multiline accepted STARTTLS", serverFirst: true, multiline: true}} {
		for _, policy := range []struct {
			name      string
			ip, local bool
		}{{name: "subject and address"}, {name: "independent IP", ip: true}, {name: "IP with positive local", ip: true, local: true}} {
			t.Run(fmt.Sprintf("%s/%s", trace.name, policy.name), func(t *testing.T) {
				originals, opaque := nativeSTARTTLSMailOriginals(t, trace.completed, trace.serverFirst, trace.multiline, false)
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
					packets = nativeSTARTTLSWaitForSource(t, h, uint64(len(originals)-3))
					h.feed(t, originals[len(originals)-2:])
				} else {
					h.feed(t, originals)
				}
				packets = append(packets, h.finish(t)...)
				seen := assertNativeSharedOriginalFacts(t, originals, packets)
				for seq := range opaque {
					env := seen[seq]
					if !policy.ip || policy.local {
						require.False(t, env != nil, "STARTTLS control/mixed/encrypted original cannot inherit message authority: source %d", seq)
						continue
					}
					require.NotNil(t, env, "independent IP preserves captured encrypted original %d", seq)
					require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
					require.Equal(t, []string{"packet-ip"}, env.MatchedFilterIDs)
					require.Empty(t, env.InheritedMatchedFilterIDs)
					metadata := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
					require.Nil(t, metadata.Email)
					require.Empty(t, metadata.Info)
					require.Equal(t, "SMTP", metadata.Protocol)
				}
				for seq, env := range seen {
					metadata := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
					if metadata.Email != nil {
						require.True(t, trace.completed)
						require.False(t, opaque[seq])
						require.Equal(t, "selected-a", metadata.Email.Subject)
						require.Equal(t, "valid@example.test", metadata.Email.MailFrom)
						require.Equal(t, []string{"valid-recipient@example.test"}, metadata.Email.RcptTo)
						require.NotContains(t, env.MatchedFilterIDs, "forged-address")
					}
				}
				if trace.completed && (!policy.ip || policy.local) {
					for _, seq := range []uint64{3, 4} {
						env := seen[seq]
						require.NotNil(t, env, "completed A's earlier original remains truthfully selected")
						metadata := &data.PacketMetadata{}
						require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
						require.NotNil(t, metadata.Email)
						require.Equal(t, "selected-a", metadata.Email.Subject)
						require.Equal(t, []string{"subject"}, env.InheritedMatchedFilterIDs)
					}
				}
				if policy.ip && !policy.local {
					require.Len(t, seen, len(originals))
				} else if !trace.completed {
					require.Empty(t, seen)
				}
				final := h.processor.GetBufferStats()
				require.Zero(t, final.RetainedBytes)
				require.Zero(t, final.RetainedMetadataBytes)
				require.Zero(t, final.RetainedSelectionBytes)
			})
		}
	}
}

func TestMailNativeSTARTTLSPrematureClientPlaintextAbortsGeneration(t *testing.T) {
	for _, serverFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("server first=%t", serverFirst), func(t *testing.T) {
			originals, _ := nativeSTARTTLSMailOriginals(t, false, serverFirst, false, true)
			h := newNativeSharedMailHarness(t, []*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected-*", Enabled: true}, {Id: "forged-address", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "forged*@example.test", Enabled: true}}, nil)
			collector := h.processor.EmailPacketLossReporter().(*Hunter).statsCollector
			start := collector.ToProto(0)
			require.NotNil(t, start.PacketAnalysisLostOriginalRecords)
			require.Zero(t, start.GetPacketAnalysisLostOriginalRecords())
			// Native capture has the premature client command but no 220 response yet.
			h.feed(t, originals[:5])
			require.Eventually(t, func() bool { return h.processor.GetBufferStats().AbortedSessions == 1 }, time.Second, time.Millisecond)
			require.Empty(t, h.batches, "plaintext preceding STARTTLS approval cannot establish a new message")
			h.feed(t, originals[5:])
			h.processor.Close()
			h.manager.SendBatch()
			require.Empty(t, h.batches)
			final := h.processor.GetBufferStats()
			require.EqualValues(t, 1, final.AbortedSessions)
			require.Positive(t, final.LostPackets)
			status := collector.ToProto(0)
			require.EqualValues(t, final.LostPackets, status.GetPacketAnalysisLostOriginalRecords())
			require.Positive(t, status.AnalysisLosses)
			require.Zero(t, status.QueueLosses)
			require.Zero(t, status.PacketsDropped)
			require.Zero(t, final.RetainedBytes)
			require.Zero(t, final.RetainedMetadataBytes)
			require.Zero(t, final.RetainedSelectionBytes)
		})
	}
}

func nativeSTARTTLSWaitForSource(t *testing.T, h *nativeSharedMailHarness, sequence uint64) []*pipeline.PacketEnvelope {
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
			t.Fatal("independently selected encrypted original did not publish before native FIN")
		}
	}
}

func TestMailNativeSTARTTLSDrainsLongBinaryInputAndCancelsWithoutFIN(t *testing.T) {
	for _, cancelWithoutFIN := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancel without FIN=%t", cancelWithoutFIN), func(t *testing.T) {
			originals, _ := nativeSTARTTLSMailOriginals(t, false, true, true, false)
			// Every generated IPv4 frame stays below the wire length limit; the
			// encrypted byte sequence exceeds the SMTP line limit across frames.
			prefix := append([]capture.PacketInfo(nil), originals[:len(originals)-2]...)
			template := originals[5]
			payload := bytes.Repeat([]byte{0x16, 0x03, 0x80, 0}, 16000)
			require.NotContains(t, string(payload), "\n")
			for i := 0; i < 17; i++ {
				info := template
				eth := *info.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
				ip := *info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
				tcp := *info.Packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
				require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
				wire := gopacket.NewSerializeBuffer()
				require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(payload)))
				info.Packet = gopacket.NewPacket(wire.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
				info.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{CaptureLength: len(wire.Bytes()), Length: len(wire.Bytes()), InterfaceIndex: 9}
				prefix = append(prefix, info)
			}
			require.Greater(t, 17*len(payload), email.DefaultMaxEmailPendingBytes)
			prefix = append(prefix, originals[len(originals)-2:]...)
			originals = nativeQuitResequence(t, prefix, nil)
			// This fixture tests streaming beyond the SMTP line bound. Its burst
			// also needs explicit reader-queue headroom independent of that bound.
			config := email.SMTPStreamFactoryConfig{HunterBuffer: email.MailBufferConfig{MaxContentBytes: 4 << 20}}
			h := newNativeSharedMailHarnessConfigured(t, []*management.Filter{{Id: "packet-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true}}, nil, 1, config)
			h.feed(t, originals[:len(originals)-2])
			packets := nativeSTARTTLSWaitForSource(t, h, uint64(len(originals)-3))
			require.Zero(t, h.processor.GetBufferStats().AbortedSessions, "TLS terminal draining must not frame ciphertext as SMTP lines")
			expected := len(originals)
			if cancelWithoutFIN {
				require.Positive(t, h.processor.GetBufferStats().ActiveBuffers, "open native halves retain their bounded drain lifetime")
				closed := make(chan struct{})
				go func() { h.processor.Close(); close(closed) }()
				select {
				case <-closed:
				case <-time.After(time.Second):
					t.Fatal("canceling native encrypted-input drain did not unblock workers without FIN")
				}
				expected -= 2
				for len(h.batches) > 0 {
					packets = append(packets, (<-h.batches).Packets...)
				}
			} else {
				h.feed(t, originals[len(originals)-2:])
				packets = append(packets, h.finish(t)...)
			}
			seen := assertNativeSharedOriginalFacts(t, originals, packets)
			require.Len(t, seen, expected)
			for sequence, env := range seen {
				require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
				require.Empty(t, env.InheritedMatchedFilterIDs)
				if sequence >= 3 {
					metadata := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
					require.Nil(t, metadata.Email)
					require.Empty(t, metadata.Info)
				}
			}
			final := h.processor.GetBufferStats()
			require.Zero(t, final.AbortedSessions)
			require.Zero(t, final.ActiveBuffers)
			require.Zero(t, final.TotalPackets)
			require.Zero(t, final.RetainedBytes)
			require.Zero(t, final.RetainedMetadataBytes)
			require.Zero(t, final.RetainedSelectionBytes)
			require.Zero(t, final.InFlightContentBytes)
		})
	}
}

func TestMailNativeSTARTTLSAbandonsUnfinishedEnvelopeBeforeFIN(t *testing.T) {
	for _, policy := range []struct {
		name      string
		ip, local bool
	}{{name: "subject and address"}, {name: "independent IP", ip: true}, {name: "IP with positive local", ip: true, local: true}} {
		t.Run(policy.name, func(t *testing.T) {
			originals, _ := nativeSTARTTLSMailOriginals(t, false, false, false, false)
			response := string(originals[4].Packet.TransportLayer().(*layers.TCP).Payload)
			originals = nativeQuitResequence(t, originals, map[int]string{3: "MAIL FROM:<abandoned@example.test>\r\nSTARTTLS\r\n", 4: "250 abandoned sender\r\n" + response})
			filters := []*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected-*", Enabled: true}, {Id: "forged-address", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "forged*@example.test", Enabled: true}}
			if policy.ip {
				filters = append(filters, &management.Filter{Id: "packet-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true})
			}
			var local *email.ContentFilter
			if policy.local {
				local = email.NewContentFilter(email.ContentFilterConfig{SubjectPatterns: []string{"selected-*"}})
			}
			h := newNativeSharedMailHarness(t, filters, local)
			h.feed(t, originals[:len(originals)-2])
			var packets []*pipeline.PacketEnvelope
			if policy.ip && !policy.local {
				packets = nativeSTARTTLSWaitForSource(t, h, uint64(len(originals)-3))
			}
			require.Eventually(t, func() bool { return h.processor.GetBufferStats().TotalPackets == 0 }, time.Second, time.Millisecond, "accepted upgrade must resolve the abandoned plaintext owner and drain captured encrypted originals before FIN")
			require.Zero(t, h.processor.GetBufferStats().AbortedSessions)
			if !policy.ip || policy.local {
				require.Empty(t, h.batches, "unfinished envelope and encrypted forged headers cannot satisfy message/local selection")
			}
			h.feed(t, originals[len(originals)-2:])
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
				require.Empty(t, seen)
			}
			final := h.processor.GetBufferStats()
			require.Zero(t, final.RetainedBytes)
			require.Zero(t, final.RetainedMetadataBytes)
			require.Zero(t, final.RetainedSelectionBytes)
		})
	}
}

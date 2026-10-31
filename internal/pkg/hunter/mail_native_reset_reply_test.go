//go:build hunter || all

package hunter

import (
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type nativeResetReplyTrace struct {
	originals                      []capture.PacketInfo
	old                            []uint64
	command, response, body, final uint64
	delayed                        bool
}

func nativeResetReplyOriginals(t *testing.T, reset, delayed bool) nativeResetReplyTrace {
	t.Helper()
	templates, _ := nativeSharedMailOriginals(t, []string{"selected-a"})
	type part struct {
		server, syn, fin bool
		text, label      string
	}
	oldCommands := "MAIL FROM:<old-target@example.test>\r\nRCPT TO:<old-recipient@example.test>\r\n"
	oldReplies := "250 old sender\r\n250 old recipient\r\n"
	newCommands := "MAIL FROM:<selected-new@example.test>\r\nRCPT TO:<new-recipient@example.test>\r\nDATA\r\n"
	newReplies := "250 new sender\r\n250 new recipient\r\n354 continue\r\n"
	if reset {
		newCommands = "RSET\r\n" + newCommands
		newReplies = "250 reset\r\n" + newReplies
	}
	parts := []part{{syn: true}, {server: true, syn: true}, {server: true, text: "220 ready\r\n"}, {text: oldCommands, label: "old"}}
	if !delayed {
		parts = append(parts, part{server: true, text: oldReplies, label: "old"})
	}
	parts = append(parts, part{text: newCommands, label: "command"})
	if delayed {
		newReplies = oldReplies + newReplies
	}
	parts = append(parts, part{server: true, text: newReplies, label: "response"}, part{text: "Subject: selected-new\r\n\r\nnew body\r\n.\r\n", label: "body"}, part{server: true, text: "250 new accepted\r\n", label: "final"}, part{fin: true}, part{server: true, fin: true})
	seq := [2]uint32{1000, 9000}
	start := templates[0].Packet.Metadata().Timestamp
	trace := nativeResetReplyTrace{delayed: delayed}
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
		trace.originals = append(trace.originals, info)
		switch p.label {
		case "old":
			trace.old = append(trace.old, uint64(i))
		case "command":
			trace.command = uint64(i)
		case "response":
			trace.response = uint64(i)
		case "body":
			trace.body = uint64(i)
		case "final":
			trace.final = uint64(i)
		}
		seq[dir] += uint32(len(p.text))
		if p.syn || p.fin {
			seq[dir]++
		}
	}
	return trace
}

func TestMailNativeResetAndReplacementPreserveLaterMessageAcrossOldReplies(t *testing.T) {
	for _, reset := range []bool{false, true} {
		for _, delayed := range []bool{false, true} {
			for _, policy := range []struct {
				name      string
				ip, local bool
			}{{name: "subject and address"}, {name: "independent IP", ip: true}, {name: "IP with positive local", ip: true, local: true}} {
				t.Run(fmt.Sprintf("RSET=%t/delayed old replies=%t/%s", reset, delayed, policy.name), func(t *testing.T) {
					trace := nativeResetReplyOriginals(t, reset, delayed)
					originals := trace.originals
					filters := []*management.Filter{{Id: "new-subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected-new", Enabled: true}, {Id: "new-address", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "selected-new@example.test", Enabled: true}, {Id: "old-address", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "old-target@example.test", Enabled: true}}
					var local *email.ContentFilter
					if policy.local {
						local = email.NewContentFilter(email.ContentFilterConfig{SubjectPatterns: []string{"selected-new"}})
					}
					h := newNativeSharedMailHarness(t, filters, local)
					// No IP authority exists on the abandoned originals. Even IP-policy cases
					// must first establish that the real parser abandoned them, rather than
					// passing a negative assertion while its callback is still pending.
					h.feed(t, originals[:trace.command+1])
					require.Eventually(t, func() bool { return h.processor.GetBufferStats().TotalPackets == 1 }, time.Second, time.Millisecond, "only the later command original remains behind its incomplete new message")
					require.GreaterOrEqual(t, h.processor.GetBufferStats().DiscardedPackets, uint64(trace.command), "old originals resolved before delayed replies are admitted")
					require.Empty(t, h.batches)
					if policy.ip {
						filters = append(filters, &management.Filter{Id: "packet-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true})
						require.NoError(t, h.filter.UpdateFiltersChecked(filters))
					}
					h.feed(t, originals[trace.command+1:])
					packets := h.finish(t)
					seen := assertNativeSharedOriginalFacts(t, originals, packets)
					for _, seq := range trace.old {
						require.False(t, seen[seq] != nil, "old MAIL/RCPT input or old replies cannot acquire completed replacement authority")
					}
					expectedIDs := []string{"new-address", "new-subject"}
					for _, seq := range []uint64{trace.body, trace.final} {
						env := seen[seq]
						require.NotNil(t, env, "later message original survives delayed old replies: source %d", seq)
						metadata := &data.PacketMetadata{}
						require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
						if metadata.Email == nil {
							require.True(t, policy.ip && !policy.local)
							require.Equal(t, []string{"packet-ip"}, env.MatchedFilterIDs)
							require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
							require.Empty(t, env.InheritedMatchedFilterIDs)
							require.Empty(t, metadata.Info)
						} else {
							require.Equal(t, "selected-new", metadata.Email.Subject)
							require.Equal(t, "selected-new@example.test", metadata.Email.MailFrom)
							require.Equal(t, []string{"new-recipient@example.test"}, metadata.Email.RcptTo)
							require.Equal(t, expectedIDs, env.InheritedMatchedFilterIDs)
							if policy.ip {
								require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
								require.Equal(t, []string{"new-address", "new-subject", "packet-ip"}, env.MatchedFilterIDs)
							} else {
								require.Empty(t, env.DirectMatchedFilterIDs)
								require.Equal(t, expectedIDs, env.MatchedFilterIDs)
							}
						}
					}
					// A reset response, or old replies coalesced with the new approval, makes
					// this server original indivisible across unavailable/control/new bytes.
					response := seen[trace.response]
					mixed := reset || delayed
					if mixed {
						if policy.ip && !policy.local {
							require.NotNil(t, response)
							metadata := &data.PacketMetadata{}
							require.NoError(t, proto.Unmarshal(response.Metadata.Payload, metadata))
							require.Nil(t, metadata.Email)
							require.Empty(t, metadata.Info)
							require.Equal(t, []string{"packet-ip"}, response.DirectMatchedFilterIDs)
							require.Equal(t, []string{"packet-ip"}, response.MatchedFilterIDs)
							require.Empty(t, response.InheritedMatchedFilterIDs)
						} else {
							require.False(t, response != nil, "indivisible old/control replies cannot borrow new message selection")
						}
					} else {
						require.NotNil(t, response, "separate new approval remains selected after replacement")
					}
					if reset {
						require.False(t, seen[trace.command] != nil, "RSET coalesced with a new envelope cannot borrow its message authority")
					} else {
						require.NotNil(t, seen[trace.command], "replacement's pure new commands retain their captured selecting lifetime")
					}
					for _, env := range seen {
						require.NotContains(t, env.MatchedFilterIDs, "old-address")
						metadata := &data.PacketMetadata{}
						require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
						capturedIP := policy.ip && env.Source.LogicalSequence > trace.command
						if metadata.Email != nil {
							require.Equal(t, "selected-new", metadata.Email.Subject)
							require.Equal(t, "selected-new@example.test", metadata.Email.MailFrom)
							require.Equal(t, []string{"new-recipient@example.test"}, metadata.Email.RcptTo)
							require.Equal(t, expectedIDs, env.InheritedMatchedFilterIDs)
							if capturedIP {
								require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
								require.Equal(t, []string{"new-address", "new-subject", "packet-ip"}, env.MatchedFilterIDs)
							} else {
								require.Empty(t, env.DirectMatchedFilterIDs)
								require.Equal(t, expectedIDs, env.MatchedFilterIDs)
							}
						} else {
							require.True(t, capturedIP && !policy.local, "flow-only publication requires this original's independent captured authority")
							require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
							require.Equal(t, []string{"packet-ip"}, env.MatchedFilterIDs)
							require.Empty(t, env.InheritedMatchedFilterIDs)
							require.Empty(t, metadata.Info)
						}
					}
					final := h.processor.GetBufferStats()
					require.Zero(t, final.RetainedBytes)
					require.Zero(t, final.RetainedMetadataBytes)
					require.Zero(t, final.RetainedSelectionBytes)
					require.Zero(t, final.LostPackets)
				})
			}
		}
	}
}

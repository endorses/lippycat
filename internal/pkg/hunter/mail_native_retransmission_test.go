//go:build hunter || all

package hunter

import (
	"fmt"
	"strings"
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

// A retransmission is another captured observation, not a second publication of
// an existing observation. Preserve its own source sequence and capture time,
// even when its complete raw bytes equal an earlier captured original.
func nativeMailRetransmission(t *testing.T, original capture.PacketInfo, begin, end int, conflict bool) capture.PacketInfo {
	t.Helper()
	info := original
	old := original.Packet.TransportLayer().(*layers.TCP)
	require.GreaterOrEqual(t, begin, 0)
	require.LessOrEqual(t, end, len(old.Payload))
	require.Less(t, begin, end)
	if begin == 0 && end == len(old.Payload) && !conflict {
		info.Packet = gopacket.NewPacket(append([]byte(nil), original.Packet.Data()...), layers.LayerTypeEthernet, gopacket.Default)
	} else {
		eth := *original.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
		ip := *original.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		tcp := *old
		tcp.Seq += uint32(begin)
		tcp.SYN, tcp.FIN = false, false
		payload := append([]byte(nil), old.Payload[begin:end]...)
		if conflict {
			payload[0] ^= 0x20
		}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
		wire := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(payload)))
		info.Packet = gopacket.NewPacket(wire.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	}
	info.Packet.Metadata().CaptureInfo = original.Packet.Metadata().CaptureInfo
	info.Packet.Metadata().CaptureLength = len(info.Packet.Data())
	info.Packet.Metadata().Length = len(info.Packet.Data())
	return info
}

func nativeMailRenumberObservations(originals []capture.PacketInfo) {
	start := originals[0].Packet.Metadata().Timestamp
	for i := range originals {
		originals[i].SourceSequence = uint64(i)
		originals[i].Packet.Metadata().Timestamp = start.Add(time.Duration(i) * time.Millisecond)
	}
}

func nativeMailInsertRetransmission(originals []capture.PacketInfo, at int, retrans capture.PacketInfo) []capture.PacketInfo {
	out := make([]capture.PacketInfo, 0, len(originals)+1)
	out = append(out, originals[:at]...)
	out = append(out, retrans)
	out = append(out, originals[at:]...)
	nativeMailRenumberObservations(out)
	return out
}

func assertNativeMailRetransmissionSelection(t *testing.T, env *pipeline.PacketEnvelope, ids []string, shared bool) {
	t.Helper()
	require.NotNil(t, env)
	require.Equal(t, ids, env.MatchedFilterIDs)
	require.Equal(t, ids, env.InheritedMatchedFilterIDs)
	require.Empty(t, env.DirectMatchedFilterIDs)
	m := &data.PacketMetadata{}
	require.NoError(t, proto.Unmarshal(env.Metadata.Payload, m))
	if shared {
		require.Nil(t, m.Email, "an indivisible retransmitted observation spanning owners remains flow-only")
		require.Empty(t, m.Info)
	} else {
		require.NotNil(t, m.Email)
		require.Equal(t, "selected-a", m.Email.Subject)
	}
}

func TestMailNativeRetransmissionBeforeTransactionCompletion(t *testing.T) {
	originals, _ := nativeSharedMailOriginals(t, []string{"selected-a", "selected-b"})
	command := originals[3]
	retrans := nativeMailRetransmission(t, command, 0, len(command.Packet.TransportLayer().(*layers.TCP).Payload), false)
	originals = nativeMailInsertRetransmission(originals, 4, retrans)
	h := newNativeSharedMailHarness(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected-*")}, nil)
	h.feed(t, originals[:5]) // no captured server DATA approval yet
	require.Zero(t, h.processor.GetBufferStats().AbortedSessions)
	h.feed(t, originals[5:])
	seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
	require.Equal(t, originals[3].Packet.Data(), originals[4].Packet.Data())
	for _, seq := range []uint64{3, 4} {
		require.Contains(t, seen, seq, "each separately captured command observation retains its native owner")
		assertNativeMailRetransmissionSelection(t, seen[seq], []string{"subject"}, false)
	}
}

func TestMailNativeSharedRetainedRetransmissionOwnership(t *testing.T) {
	for _, partial := range []bool{false, true} {
		for _, readd := range []bool{false, true} {
			t.Run(fmt.Sprintf("partial=%t/readd=%t", partial, readd), func(t *testing.T) {
				originals, _ := nativeSharedMailOriginals(t, []string{"selected-a", "selected-b"})
				shared := originals[5]
				payload := shared.Packet.TransportLayer().(*layers.TCP).Payload
				begin, end := 0, len(payload)
				if partial {
					begin = strings.Index(string(payload), "body\r\n")
					end = strings.Index(string(payload), "RCPT TO:") + len("RCPT")
				}
				retrans := nativeMailRetransmission(t, shared, begin, end, false)
				originals = nativeMailInsertRetransmission(originals, 6, retrans)
				rule := nativeSharedSubjectRule("subject", "selected-*")
				h := newNativeSharedMailHarness(t, []*management.Filter{rule}, nil)
				h.feed(t, originals[:6])
				require.Eventually(t, func() bool { return h.processor.GetBufferStats().TotalPackets == 1 }, time.Second, time.Millisecond, "A completed while A/B original remains retained for B")
				if readd {
					require.NoError(t, h.filter.UpdateFiltersChecked(nil))
					require.NoError(t, h.filter.UpdateFiltersChecked([]*management.Filter{rule}))
				}
				h.feed(t, originals[6:7])
				require.Eventually(t, func() bool {
					return h.processor.GetBufferStats().TotalPackets == 2
				}, time.Second, time.Millisecond, "pure retransmission without new SG remains queued with its retained source until B becomes ready")
				require.Zero(t, h.processor.GetBufferStats().RejectedPackets)
				h.feed(t, originals[7:])
				seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
				if readd {
					require.NotContains(t, seen, uint64(5))
					require.NotContains(t, seen, uint64(6), "newly captured duplicate cannot revive its older owners' withdrawn authority")
				} else {
					for _, seq := range []uint64{5, 6} {
						assertNativeMailRetransmissionSelection(t, seen[seq], []string{"subject"}, true)
					}
				}
			})
		}
	}
}

func TestMailNativeConflictingRetainedOverlapAbortsScopedGeneration(t *testing.T) {
	originals, _ := nativeSharedMailOriginals(t, []string{"selected-a", "selected-b"})
	shared := originals[5]
	payload := shared.Packet.TransportLayer().(*layers.TCP).Payload
	conflict := nativeMailRetransmission(t, shared, strings.Index(string(payload), "body\r\n"), len(payload), true)
	originals = nativeMailInsertRetransmission(originals, 6, conflict)
	h := newNativeSharedMailHarness(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected-*")}, nil)
	h.feed(t, originals[:6])
	require.Eventually(t, func() bool { return h.processor.GetBufferStats().TotalPackets == 1 }, time.Second, time.Millisecond)
	var packets []*pipeline.PacketEnvelope
	for len(h.batches) > 0 {
		packets = append(packets, (<-h.batches).Packets...)
	}
	h.feed(t, originals[6:])
	require.Eventually(t, func() bool { return h.processor.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
	h.manager.SendBatch()
	for len(h.batches) > 0 {
		packets = append(packets, (<-h.batches).Packets...)
	}
	seen := assertNativeSharedOriginalFacts(t, originals, packets)
	require.EqualValues(t, 1, h.processor.GetBufferStats().AbortedSessions, "conflicting retained bytes must invalidate this scoped native generation")
	require.Contains(t, seen, uint64(3), "previously completed standalone A observation was already truthful")
	for seq := uint64(5); seq < uint64(len(originals)); seq++ {
		require.NotContains(t, seen, seq, "conflict must prevent shared or subsequent B bytes acquiring contaminated message selection")
	}
	require.Zero(t, h.processor.GetBufferStats().RetainedMetadataBytes)
	require.Zero(t, h.processor.GetBufferStats().RetainedSelectionBytes)
	require.Zero(t, h.processor.GetBufferStats().RetainedBytes)
}

func TestMailNativeLateRetransmissionCannotRecreateRetiredOwner(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ip, local bool
	}{{name: "email only"}, {name: "independent IP", ip: true}, {name: "IP with positive local", ip: true, local: true}} {
		t.Run(tc.name, func(t *testing.T) {
			originals, _ := nativeSharedMailOriginals(t, []string{"selected-a", "selected-b"})
			shared := originals[5]
			retrans := nativeMailRetransmission(t, shared, 0, len(shared.Packet.TransportLayer().(*layers.TCP).Payload), false)
			// Both transaction-final replies precede this duplicate, but the TCP halves
			// remain live until the following original FIN observations.
			originals = nativeMailInsertRetransmission(originals, 9, retrans)
			filters := []*management.Filter{nativeSharedSubjectRule("subject", "selected-*")}
			var local *email.ContentFilter
			if tc.local {
				local = email.NewContentFilter(email.ContentFilterConfig{SubjectPatterns: []string{"selected-*"}})
			}
			h := newNativeSharedMailHarness(t, filters, local)
			h.feed(t, originals[:9])
			require.Eventually(t, func() bool { return h.processor.GetBufferStats().TotalPackets == 0 }, time.Second, time.Millisecond, "both resolved native owners release their originals before late observation")
			var packets []*pipeline.PacketEnvelope
			sawFinalReply := false
			for !sawFinalReply {
				select {
				case batch := <-h.batches:
					packets = append(packets, batch.Packets...)
					for _, env := range batch.Packets {
						sawFinalReply = sawFinalReply || env.Source.LogicalSequence == 8
					}
				case <-time.After(time.Second):
					t.Fatal("native final B reply did not establish closure/publication barrier")
				}
			}
			// Admit IP only after the email-only completion barrier. Thus even the
			// independent-IP case proves native owner closure before the duplicate.
			if tc.ip {
				filters = append(filters, &management.Filter{Id: "packet-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true})
				require.NoError(t, h.filter.UpdateFiltersChecked(filters))
			}
			h.feed(t, originals[9:])
			packets = append(packets, h.finish(t)...)
			seen := assertNativeSharedOriginalFacts(t, originals, packets)
			if tc.ip && !tc.local {
				env := seen[9]
				require.NotNil(t, env, "late unavailable history can use its own captured IP")
				require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
				require.Empty(t, env.InheritedMatchedFilterIDs)
				m := &data.PacketMetadata{}
				require.NoError(t, proto.Unmarshal(env.Metadata.Payload, m))
				require.Nil(t, m.Email)
				require.Empty(t, m.Info)
			} else {
				require.NotContains(t, seen, uint64(9), "retired semantic history cannot be attached to a current or newly invented owner")
			}
		})
	}
}

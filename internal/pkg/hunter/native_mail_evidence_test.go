//go:build hunter || all

package hunter

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"context"
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func drainNativeMailEvidenceBatches(h *nativeSharedMailHarness) []*pipeline.PacketEnvelope {
	h.manager.SendBatch()
	var result []*pipeline.PacketEnvelope
	for len(h.batches) > 0 {
		result = append(result, (<-h.batches).Packets...)
	}
	return result
}
func TestNativeMailEvidenceSurvivesIndependentOriginalPublication(t *testing.T) {
	for _, tc := range []struct {
		name, protocol, marker string
		target, cut            int
		wrap                   bool
	}{
		{"POP3 subject", "pop3", "selected", 6, 7, false}, {"POP3 preview", "pop3", "first", 6, 7, false},
		{"IMAP subject", "imap", "selected", 6, 7, false}, {"IMAP FETCH tag", "imap", "a2", 5, 7, false},
		{"IMAP selected mailbox", "imap", "shared inbox", 3, 5, false}, {"IMAP mailbox tagged OK", "imap", "OK", 4, 5, false},
		{"POP3 subject sequence wrap", "pop3", "selected", 6, 7, true},
		{"IMAP subject sequence wrap", "imap", "selected", 6, 7, true},
	} {
		for _, conflict := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "/identical", true: "/conflict"}[conflict], func(t *testing.T) {
				var originals []capture.PacketInfo
				if tc.protocol == "imap" {
					originals = imapNativeFetch(t, "OK")
				} else {
					originals = pop3NativeExchange(t)
				}
				if tc.wrap {
					nativeMailEvidenceWrap(t, originals)
				}
				source := originals[tc.target]
				payload := source.Packet.TransportLayer().(*layers.TCP).Payload
				begin := strings.Index(string(payload), tc.marker)
				require.NotEqual(t, -1, begin)
				retrans := nativeMailRetransmission(t, source, begin, begin+len(tc.marker), conflict)
				originals = nativeMailInsertRetransmission(originals, tc.cut, retrans)
				ip := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: originals[0].Packet.NetworkLayer().NetworkFlow().Src().String(), Enabled: true}
				subject := nativeSharedSubjectRule("subject", "selected*")
				h := newNativeSharedMailHarnessBatch(t, []*management.Filter{ip, subject}, nil, 1, tc.protocol)
				h.feed(t, originals[:tc.cut])
				require.Eventually(t, func() bool {
					return h.processor.GetBufferStats().TotalPackets == 0 && h.processor.GetBufferStats().GraphOriginals == 0
				}, time.Second, time.Millisecond, "raw original and output lease must be gone before retransmission")
				packets := drainNativeMailEvidenceBatches(h)
				require.NotEmpty(t, packets)
				require.Positive(t, h.processor.GetBufferStats().RetainedMetadataBytes, "pending semantic state still owns exact source evidence")
				if !conflict {
					require.NoError(t, h.filter.UpdateFiltersChecked([]*management.Filter{subject}))
				}
				h.feed(t, originals[tc.cut:])
				require.Eventually(t, func() bool { return h.processor.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
				packets = append(packets, drainNativeMailEvidenceBatches(h)...)
				seen := assertNativeSharedOriginalFacts(t, originals, packets)
				completed := 0
				for _, envelope := range seen {
					metadata := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, metadata))
					if metadata.Email != nil {
						completed++
					}
				}
				if conflict {
					require.EqualValues(t, 1, h.processor.GetBufferStats().AbortedSessions)
					require.Zero(t, completed, "retired raw output cannot hide contradictory evidence for still-pending fields")
					matched, ids := h.filter.MatchPacketLevelWithIDs(retrans.Packet)
					require.True(t, matched)
					require.Contains(t, ids, "ip", "integrity failure does not revoke independent packet authority")
				} else {
					require.Zero(t, h.processor.GetBufferStats().AbortedSessions)
					require.Positive(t, completed, "identical retained bytes preserve one truthful completion")
				}
				require.Zero(t, h.processor.GetBufferStats().RetainedBytes)
			})
		}
	}
}

func TestNativeIMAPFetchPinsPriorMailboxEvidenceAfterSelectionChanges(t *testing.T) {
	message := "Subject: selected\r\n\r\nbody\r\n"
	originals := pop3NativeOriginals(t, []pop3NativePart{
		{syn: true}, {server: true, syn: true}, {server: true, text: "* OK ready\r\n"},
		{text: "a1 SELECT first\r\n"}, {server: true, text: "a1 OK selected\r\n"},
		{text: "a2 FETCH 1 BODY[]\r\n"}, {server: true, text: fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s)\r\n", len(message), message)},
		{text: "a3 SELECT second\r\n"}, {server: true, text: "a3 OK selected\r\n"},
		{server: true, text: "a2 OK done\r\n"}, {fin: true}, {server: true, fin: true}}, 143)
	target := originals[3]
	payload := target.Packet.TransportLayer().(*layers.TCP).Payload
	begin := strings.Index(string(payload), "first")
	retrans := nativeMailRetransmission(t, target, begin, begin+len("first"), true)
	originals = nativeMailInsertRetransmission(originals, 9, retrans)
	ip := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: originals[0].Packet.NetworkLayer().NetworkFlow().Src().String(), Enabled: true}
	h := newNativeSharedMailHarnessBatch(t, []*management.Filter{ip, nativeSharedSubjectRule("subject", "selected")}, nil, 1, "imap")
	h.feed(t, originals[:9])
	require.Eventually(t, func() bool { return h.processor.GetBufferStats().TotalPackets == 0 }, time.Second, time.Millisecond)
	packets := drainNativeMailEvidenceBatches(h)
	h.feed(t, originals[9:])
	require.Eventually(t, func() bool { return h.processor.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
	packets = append(packets, drainNativeMailEvidenceBatches(h)...)
	require.EqualValues(t, 1, h.processor.GetBufferStats().AbortedSessions)
	for _, envelope := range assertNativeSharedOriginalFacts(t, originals, packets) {
		metadata := &data.PacketMetadata{}
		require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, metadata))
		require.Nil(t, metadata.Email)
	}
	require.Zero(t, h.processor.GetBufferStats().RetainedBytes)
}

func TestNativeMailEvidenceDoesNotKeepReleasedMessageHistory(t *testing.T) {
	for _, protocol := range []string{"pop3", "imap"} {
		t.Run(protocol, func(t *testing.T) {
			var originals []capture.PacketInfo
			var target, cut int
			if protocol == "pop3" {
				originals = pop3NativeOriginals(t, []pop3NativePart{{syn: true}, {server: true, syn: true}, {server: true, text: "+OK ready\r\n"}, {text: "RETR 1\r\n"}, {server: true, text: "+OK message\r\nSubject: selected-first\r\n\r\nbody\r\n.\r\n"}, {text: "RETR 2\r\n"}, {server: true, text: "+OK message\r\nSubject: selected-second\r\n\r\nbody\r\n.\r\n"}, {fin: true}, {server: true, fin: true}})
				target, cut = 4, 5
			} else {
				message := "Subject: selected-first\r\n\r\nbody\r\n"
				next := "Subject: selected-second\r\n\r\nbody\r\n"
				originals = pop3NativeOriginals(t, []pop3NativePart{{syn: true}, {server: true, syn: true}, {server: true, text: "* OK ready\r\n"}, {text: "a1 FETCH 1 BODY[]\r\n"}, {server: true, text: fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s)\r\na1 OK done\r\n", len(message), message)}, {text: "a2 FETCH 2 BODY[]\r\n"}, {server: true, text: fmt.Sprintf("* 2 FETCH (BODY[] {%d}\r\n%s)\r\na2 OK done\r\n", len(next), next)}, {fin: true}, {server: true, fin: true}}, 143)
				target, cut = 4, 5
			}
			payload := originals[target].Packet.TransportLayer().(*layers.TCP).Payload
			begin := strings.Index(string(payload), "selected-first")
			retrans := nativeMailRetransmission(t, originals[target], begin, begin+len("selected-first"), true)
			originals = nativeMailInsertRetransmission(originals, cut, retrans)
			h := newNativeSharedMailHarnessBatch(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected*")}, nil, 1, protocol)
			h.feed(t, originals[:cut])
			require.Eventually(t, func() bool { return h.processor.GetBufferStats().TotalPackets == 0 }, time.Second, time.Millisecond)
			packets := drainNativeMailEvidenceBatches(h)
			h.feed(t, originals[cut:])
			packets = append(packets, h.finish(t)...)
			seen := assertNativeSharedOriginalFacts(t, originals, packets)
			require.NotContains(t, seen, uint64(cut), "released history supplies no new subject authority")
			require.NotNil(t, seen[uint64(cut+2)], "late released-history bytes do not fence a new truthful message")
		})
	}
}

func nativeMailEvidenceWrap(t *testing.T, originals []capture.PacketInfo) {
	t.Helper()
	offsets := [2]uint32{0xffffffe0, 0xffffffd0}
	offsets[0] -= 1000
	offsets[1] -= 9000
	for i := range originals {
		info := &originals[i]
		eth := *info.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
		ip := *info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		tcp := *info.Packet.TransportLayer().(*layers.TCP)
		dir := 0
		if tcp.SrcPort == 110 || tcp.SrcPort == 143 {
			dir = 1
		}
		tcp.Seq += offsets[dir]
		if tcp.ACK {
			tcp.Ack += offsets[1-dir]
		}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
		wire := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(tcp.Payload)))
		ci := info.Packet.Metadata().CaptureInfo
		info.Packet = gopacket.NewPacket(wire.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
		info.Packet.Metadata().CaptureInfo = ci
	}
}
func TestNativeMailEvidenceNeverCrossesFileArgumentScope(t *testing.T) {
	originals := pop3NativeExchange(t)
	source := originals[6]
	payload := source.Packet.TransportLayer().(*layers.TCP).Payload
	begin := strings.Index(string(payload), "selected")
	foreign := nativeMailRetransmission(t, source, begin, begin+len("selected"), true)
	facts := foreign.ObservationScope.Facts()
	facts.FileArgumentIndex++
	var err error
	foreign.ObservationScope, err = observationscope.New(facts)
	require.NoError(t, err)
	foreign.SourceIndex = facts.FileArgumentIndex
	originals = nativeMailInsertRetransmission(originals, 7, foreign)
	subject := nativeSharedSubjectRule("subject", "selected*")
	ip := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: originals[0].Packet.NetworkLayer().NetworkFlow().Src().String(), Enabled: true}
	h := newNativeSharedMailHarnessBatch(t, []*management.Filter{ip, subject}, nil, 1, "pop3")
	h.feed(t, originals[:7])
	require.Eventually(t, func() bool { return h.processor.GetBufferStats().TotalPackets == 0 }, time.Second, time.Millisecond)
	packets := drainNativeMailEvidenceBatches(h)
	h.feed(t, originals[7:8])
	require.NoError(t, h.filter.UpdateFiltersChecked([]*management.Filter{subject}))
	h.feed(t, originals[8:])
	require.NoError(t, h.processor.FinishCapture(context.Background()))
	packets = append(packets, h.finish(t)...)
	completed := 0
	for _, envelope := range assertNativeSharedOriginalFacts(t, originals, packets) {
		metadata := &data.PacketMetadata{}
		require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, metadata))
		if metadata.Email != nil {
			completed++
		}
	}
	require.Positive(t, completed, "foreign file evidence cannot poison this source's pending message")
}

func TestNativeMailEvidenceSharedAllocationRetiresOnlyCompletedOwner(t *testing.T) {
	originals := pop3NativeOriginals(t, []pop3NativePart{
		{syn: true}, {server: true, syn: true}, {server: true, text: "+OK ready\r\n"},
		{text: "RETR 1\r\nRETR 2\r\n"},
		{server: true, text: "+OK first\r\nSubject: selected-first\r\n\r\none\r\n.\r\n+OK second\r\nSubject: selected-second\r\n\r\ntwo\r\n"},
		{server: true, text: ".\r\n"}, {fin: true}, {server: true, fin: true},
	})
	payload := originals[4].Packet.TransportLayer().(*layers.TCP).Payload
	begin := strings.Index(string(payload), "selected-first")
	require.GreaterOrEqual(t, begin, 0)
	retrans := nativeMailRetransmission(t, originals[4], begin, begin+len("selected-first"), true)
	originals = nativeMailInsertRetransmission(originals, 5, retrans)
	ip := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: originals[0].Packet.NetworkLayer().NetworkFlow().Src().String(), Enabled: true}
	subject := nativeSharedSubjectRule("subject", "selected*")
	h := newNativeSharedMailHarnessBatch(t, []*management.Filter{ip, subject}, nil, 1, "pop3")
	h.feed(t, originals[:5])
	require.Eventually(t, func() bool {
		return h.processor.GetBufferStats().TotalPackets == 0 && h.processor.GetBufferStats().GraphOriginals == 0
	}, time.Second, time.Millisecond)
	packets := drainNativeMailEvidenceBatches(h)
	require.Positive(t, h.processor.GetBufferStats().RetainedMetadataBytes, "second owner still pins shared backing")
	require.NoError(t, h.filter.UpdateFiltersChecked([]*management.Filter{subject}))
	h.feed(t, originals[5:])
	require.Eventually(t, func() bool { return h.processor.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
	packets = append(packets, drainNativeMailEvidenceBatches(h)...)
	require.Zero(t, h.processor.GetBufferStats().AbortedSessions, "retired first semantic interval cannot poison second owner")
	completedSecond := false
	seen := assertNativeSharedOriginalFacts(t, originals, packets)
	require.NotContains(t, seen, uint64(5), "released first message cannot select its later conflicting retransmission")
	for _, envelope := range seen {
		metadata := &data.PacketMetadata{}
		require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, metadata))
		if metadata.Email != nil && metadata.Email.Subject == "selected-second" {
			completedSecond = true
		}
	}
	require.True(t, completedSecond)
	require.Zero(t, h.processor.GetBufferStats().RetainedBytes)
}

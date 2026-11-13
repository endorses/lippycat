//go:build hunter || all

package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type pop3NativePart struct {
	server, syn, fin bool
	text             string
}

func pop3NativeOriginals(t *testing.T, parts []pop3NativePart, ports ...uint16) []capture.PacketInfo {
	t.Helper()
	templates, _ := nativeSharedMailOriginals(t, []string{"template"})
	scope, err := observationscope.New(observationscope.Facts{NodeID: "native-shared", ProducerSessionID: "producer", CaptureEpoch: "pop3-pass", InterfaceName: "mail", InputFile: "pop3.pcapng", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true})
	require.NoError(t, err)
	port := uint16(110)
	if len(ports) != 0 {
		port = ports[0]
	}
	seq := [2]uint32{1000, 9000}
	now := time.Now()
	result := make([]capture.PacketInfo, 0, len(parts))
	for i, part := range parts {
		dir := 0
		if part.server {
			dir = 1
		}
		original := templates[dir].Packet
		eth := *original.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
		ip := *original.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		tcp := *original.Layer(layers.LayerTypeTCP).(*layers.TCP)
		if part.server {
			tcp.SrcPort = layers.TCPPort(port)
		} else {
			tcp.DstPort = layers.TCPPort(port)
		}
		tcp.Seq, tcp.Ack = seq[dir], seq[1-dir]
		tcp.SYN, tcp.FIN, tcp.ACK = part.syn, part.fin, !part.syn || part.server
		require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
		wire := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(part.text)))
		packet := gopacket.NewPacket(wire.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: now.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(wire.Bytes()), Length: len(wire.Bytes())}
		result = append(result, capture.PacketInfo{Packet: packet, Interface: "mail", LinkType: layers.LinkTypeEthernet, ObservationScope: scope, SourcePath: "pop3.pcapng", SourceSequence: uint64(i)})
		seq[dir] += uint32(len(part.text))
		if part.syn || part.fin {
			seq[dir]++
		}
	}
	return result
}

func pop3NativeExchange(t *testing.T, tail ...pop3NativePart) []capture.PacketInfo {
	parts := []pop3NativePart{{syn: true}, {server: true, syn: true}, {server: true, text: "+OK ready\r\n"}, {text: "USER private-user\r\n"}, {server: true, text: "+OK user\r\n"}, {text: "RETR 1\r\n"}, {server: true, text: "+OK message\r\nFrom: Sender <sender@example.test>\r\nTo: one@example.test\r\nCc: two@example.test\r\nSubject: selected\r\n subject\r\n\r\nfirst\r\n"}, {server: true, text: "..second\r\n.\r\n"}}
	parts = append(parts, tail...)
	parts = append(parts, pop3NativePart{fin: true}, pop3NativePart{server: true, fin: true})
	return pop3NativeOriginals(t, parts)
}

func TestNativePOP3RetainsContributorsAndCompletedHeaderSelection(t *testing.T) {
	h := newNativeSharedMailHarnessBatch(t, []*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected subject", Enabled: true}}, nil, 1, "pop3")
	originals := pop3NativeExchange(t)
	h.feed(t, originals)
	seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
	require.Len(t, seen, 3)
	for _, sequence := range []uint64{5, 6, 7} {
		envelope := seen[sequence]
		require.NotNil(t, envelope)
		metadata := &data.PacketMetadata{}
		require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, metadata))
		require.Equal(t, "POP3", metadata.Protocol)
		require.Equal(t, "sender@example.test", metadata.Email.MailFrom)
		require.Equal(t, []string{"one@example.test", "two@example.test"}, metadata.Email.RcptTo)
		require.Equal(t, "selected subject", metadata.Email.Subject)
		require.Equal(t, "first\n.second", metadata.Email.BodyPreview)
		require.Equal(t, []string{"subject"}, envelope.MatchedFilterIDs)
	}
}

func TestNativePOP3WithdrawnPredicateCannotReviveAtCompletion(t *testing.T) {
	rule := &management.Filter{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected*", Enabled: true}
	h := newNativeSharedMailHarnessBatch(t, []*management.Filter{rule}, nil, 1, "pop3")
	originals := pop3NativeExchange(t)
	h.feed(t, originals[:7])
	require.NoError(t, h.filter.UpdateFiltersChecked(nil))
	require.NoError(t, h.filter.UpdateFiltersChecked([]*management.Filter{rule}))
	h.feed(t, originals[7:])
	require.Empty(t, h.finish(t))
}

func TestNativePOP3STLSStopsPlaintextAfterAcceptedPrefix(t *testing.T) {
	h := newNativeSharedMailHarnessBatch(t, []*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected*", Enabled: true}}, nil, 1, "pop3")
	originals := pop3NativeExchange(t, pop3NativePart{text: "STLS\r\n"}, pop3NativePart{server: true, text: "+OK begin TLS\r\n+OK injected\r\nSubject: selected-secret\r\n\r\nsecret\r\n.\r\n"}, pop3NativePart{text: "RETR 2\r\n"}, pop3NativePart{server: true, text: "+OK fake\r\nSubject: selected-secret\r\n\r\nsecret\r\n.\r\n"})
	h.feed(t, originals)
	seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
	require.Len(t, seen, 3)
	for sequence := range seen {
		require.LessOrEqual(t, sequence, uint64(7))
	}
}

func TestNativePOP3AUTHContinuationsDoNotConsumeFollowingRetrieval(t *testing.T) {
	h := newNativeSharedMailHarnessBatch(t, []*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected*", Enabled: true}}, nil, 1, "pop3")
	originals := pop3NativeOriginals(t, []pop3NativePart{
		{syn: true}, {server: true, syn: true}, {server: true, text: "+OK ready\r\n"},
		{text: "AUTH LOGIN\r\n"}, {server: true, text: "+ VXNlcm5hbWU6\r\n"}, {text: "dXNlcg==\r\n"},
		{server: true, text: "+ UGFzc3dvcmQ6\r\n"}, {text: "cGFzcw==\r\n"}, {server: true, text: "+OK authenticated\r\n"},
		{text: "RETR 1\r\n"}, {server: true, text: "+OK message\r\nSubject: selected-after-auth\r\n\r\nbody\r\n.\r\n"},
		{fin: true}, {server: true, fin: true},
	})
	h.feed(t, originals)
	seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
	require.Len(t, seen, 2)
	require.Contains(t, seen, uint64(9))
	require.Contains(t, seen, uint64(10))
}

func TestNativePOP3EOFAndReplayExpiryCannotCompleteTruncatedMessage(t *testing.T) {
	for _, expire := range []bool{false, true} {
		t.Run(map[bool]string{false: "EOF", true: "expiry"}[expire], func(t *testing.T) {
			h := newNativeSharedMailHarnessBatch(t, []*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected*", Enabled: true}}, nil, 1, "pop3")
			originals := pop3NativeExchange(t)
			h.feed(t, originals[:7])
			if expire {
				require.NoError(t, h.processor.AdvanceReplayObservation(originals[6].Packet.Metadata().Timestamp.Add(time.Hour)))
			}
			require.NoError(t, h.processor.FinishCapture(context.Background()))
			h.manager.SendBatch()
			require.Empty(t, h.batches)
			h.processor.Close()
			require.Zero(t, h.processor.GetBufferStats().RetainedMetadataBytes)
			if expire {
				require.Positive(t, h.processor.GetBufferStats().ExpiredSessions)
			}
		})
	}
}

func TestNativePOP3SenderHeaderOrderIsDeterministic(t *testing.T) {
	for _, headers := range []string{
		"From: fallback@example.test\r\nSender: malformed\r\n",
		"Sender: malformed\r\nFrom: fallback@example.test\r\n",
		"From: fallback@example.test\r\nSender: one@example.test,two@example.test\r\n",
		"Sender: one@example.test,two@example.test\r\nFrom: fallback@example.test\r\n",
	} {
		t.Run(headers, func(t *testing.T) {
			h := newNativeSharedMailHarnessBatch(t, []*management.Filter{{Id: "sender", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "fallback@example.test", Enabled: true}}, nil, 1, "pop3")
			originals := pop3NativeOriginals(t, []pop3NativePart{{syn: true}, {server: true, syn: true}, {server: true, text: "+OK ready\r\n"}, {text: "RETR 1\r\n"}, {server: true, text: "+OK message\r\n" + headers + "Subject: selected\r\n\r\nbody\r\n.\r\n"}, {fin: true}, {server: true, fin: true}})
			h.feed(t, originals)
			require.Empty(t, h.finish(t), "an unavailable authoritative Sender cannot inherit From")
		})
	}
}

func TestNativePOP3SharedCommandOriginalRequiresEveryCompletedOwner(t *testing.T) {
	for _, withdraw := range []bool{false, true} {
		t.Run(map[bool]string{false: "both owners", true: "withdraw pending owner"}[withdraw], func(t *testing.T) {
			a := nativeSharedSubjectRule("A", "selected-a")
			b := nativeSharedSubjectRule("B", "selected-b")
			h := newNativeSharedMailHarnessBatch(t, []*management.Filter{a, b}, nil, 1, "pop3")
			originals := pop3NativeOriginals(t, []pop3NativePart{
				{syn: true}, {server: true, syn: true}, {server: true, text: "+OK ready\r\n"},
				{text: "RETR 1\r\nTOP 2 0\r\n"},
				{server: true, text: "+OK message\r\nSubject: selected-a\r\n\r\nbody\r\n.\r\n"},
				{server: true, text: "+OK headers\r\nSubject: selected-b\r\n\r\n.\r\n"},
				{fin: true}, {server: true, fin: true}})
			h.feed(t, originals[:5])
			if withdraw {
				require.NoError(t, h.filter.UpdateFiltersChecked([]*management.Filter{a}))
			}
			h.feed(t, originals[5:])
			seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
			if withdraw {
				require.Len(t, seen, 1)
				require.NotNil(t, seen[4])
				return
			}
			require.Len(t, seen, 3)
			require.NotNil(t, seen[3])
			require.NotNil(t, seen[4])
			require.NotNil(t, seen[5])
			metadata := &data.PacketMetadata{}
			require.NoError(t, proto.Unmarshal(seen[3].Metadata.Payload, metadata))
			require.Nil(t, metadata.Email, "a shared command original cannot invent singular retrieval fields")
			require.Equal(t, "POP3", metadata.Protocol)
		})
	}
}

func TestNativePOP3CompletedHeaderAddresses(t *testing.T) {
	for _, headers := range []string{
		"From: one@example.test,two@example.test\r\nSender: chosen@example.test\r\n",
		"Sender: chosen@example.test\r\nFrom: one@example.test,two@example.test\r\n",
	} {
		t.Run(headers, func(t *testing.T) {
			h := newNativeSharedMailHarnessBatch(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected")}, nil, 1, "pop3")
			originals := pop3NativeOriginals(t, []pop3NativePart{{syn: true}, {server: true, syn: true}, {server: true, text: "+OK ready\r\n"}, {text: "TOP 1 0\r\n"}, {server: true, text: "+OK headers\r\n" + headers + "To: to1@example.test,to2@example.test\r\nCc: cc@example.test\r\nBcc: bcc@example.test\r\nSubject: selected\r\n\r\n.\r\n"}, {fin: true}, {server: true, fin: true}})
			h.feed(t, originals)
			seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
			require.Len(t, seen, 2)
			for _, envelope := range seen {
				metadata := &data.PacketMetadata{}
				require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, metadata))
				require.Equal(t, "chosen@example.test", metadata.Email.MailFrom)
				require.Equal(t, []string{"to1@example.test", "to2@example.test", "cc@example.test", "bcc@example.test"}, metadata.Email.RcptTo)
				require.Empty(t, metadata.Email.BodyPreview)
			}
		})
	}
}

func TestNativePOP3RemovesOneDotFromEveryNonterminatingDotLeadingLine(t *testing.T) {
	h := newNativeSharedMailHarnessBatch(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected")}, nil, 1, "pop3")
	originals := pop3NativeOriginals(t, []pop3NativePart{{syn: true}, {server: true, syn: true}, {server: true, text: "+OK ready\r\n"}, {text: "RETR 1\r\n"}, {server: true, text: "+OK message\r\n.Subject: selected\r\n\r\n.only\r\n..two\r\n.\r\n"}, {fin: true}, {server: true, fin: true}})
	h.feed(t, originals)
	seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
	require.Len(t, seen, 2)
	for _, envelope := range seen {
		metadata := &data.PacketMetadata{}
		require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, metadata))
		require.Equal(t, "selected", metadata.Email.Subject)
		require.Equal(t, "only\n.two", metadata.Email.BodyPreview)
	}
}

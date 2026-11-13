//go:build hunter || all

package hunter

import (
	"fmt"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func imapNativeFetch(t *testing.T, status string) []capture.PacketInfo {
	t.Helper()
	message := "From: sender@example.test\r\nTo: receiver@example.test\r\nSubject: selected\r\n\tfolded\r\n\r\nbody\r\n"
	return pop3NativeOriginals(t, []pop3NativePart{
		{syn: true}, {server: true, syn: true}, {server: true, text: "* OK ready\r\n"},
		{text: "a1 SELECT \"shared inbox\"\r\n"}, {server: true, text: "a1 OK selected\r\n"},
		{text: "a2 FETCH 1 BODY[]\r\n"},
		{server: true, text: fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s", len(message), message)},
		{server: true, text: ")\r\na2 " + status + " finished\r\n"},
		{fin: true}, {server: true, fin: true}}, 143)
}
func TestNativeIMAPCompletedFetchWaitsForCapturedTaggedOK(t *testing.T) {
	for _, status := range []string{"OK", "NO", "BAD"} {
		t.Run(status, func(t *testing.T) {
			local := email.NewContentFilter(email.ContentFilterConfig{MailboxPatterns: []string{"shared inbox"}, CommandPatterns: []string{"FETCH"}})
			h := newNativeSharedMailHarnessBatch(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected folded")}, local, 1, "imap")
			originals := imapNativeFetch(t, status)
			h.feed(t, originals[:7])
			h.manager.SendBatch()
			require.Empty(t, h.batches, "literal alone is not tagged command completion")
			h.feed(t, originals[7:])
			seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
			if status != "OK" {
				require.Empty(t, seen)
				return
			}
			require.Len(t, seen, 3)
			for _, envelope := range seen {
				metadata := &data.PacketMetadata{}
				require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, metadata))
				require.Equal(t, "IMAP", metadata.Protocol)
				require.Equal(t, "sender@example.test", metadata.Email.MailFrom)
				require.Equal(t, "selected folded", metadata.Email.Subject)
				require.Equal(t, "body", metadata.Email.BodyPreview)
			}
		})
	}
}
func TestNativeIMAPAppendLiteralAndStartTLSBoundary(t *testing.T) {
	message := "From: sender@example.test\r\nSubject: selected\r\n\r\nbody\r\n"
	local := email.NewContentFilter(email.ContentFilterConfig{MailboxPatterns: []string{"inbox"}, CommandPatterns: []string{"APPEND"}})
	h := newNativeSharedMailHarnessBatch(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected")}, local, 1, "imap")
	originals := pop3NativeOriginals(t, []pop3NativePart{
		{syn: true}, {server: true, syn: true}, {server: true, text: "* OK ready\r\n"},
		{text: fmt.Sprintf("a1 APPEND inbox {%d}\r\n", len(message))}, {server: true, text: "+ ready\r\n"},
		{text: message + "\r\n"}, {server: true, text: "a1 OK appended\r\n"},
		{text: "a2 STARTTLS\r\n"}, {server: true, text: "a2 OK begin TLS\r\n* 1 FETCH (BODY[] {20}\r\nSubject: selected\r\n"},
		{text: "a3 FETCH 1 BODY[]\r\n"}, {server: true, text: "a3 OK injected\r\n"},
		{fin: true}, {server: true, fin: true}}, 143)
	h.feed(t, originals)
	seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
	require.Len(t, seen, 4)
	for _, sequence := range []uint64{3, 4, 5, 6} {
		require.NotNil(t, seen[sequence])
	}
}

func TestNativeAllMailUsesOneProcessorForCompletedSMTPPOP3AndIMAP(t *testing.T) {
	h := newNativeSharedMailHarnessBatch(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected*")}, nil, 1, "all")
	smtp, _ := nativeSharedMailOriginals(t, []string{"selected-smtp"})
	pop3 := pop3NativeExchange(t)
	imap := imapNativeFetch(t, "OK")
	originals := append(append(smtp, pop3...), imap...)
	for i := range originals {
		originals[i].SourceSequence = uint64(i)
	}
	h.feed(t, originals)
	seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
	protocols := make(map[string]int)
	for _, envelope := range seen {
		metadata := &data.PacketMetadata{}
		require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, metadata))
		protocols[metadata.Protocol]++
	}
	require.Positive(t, protocols["SMTP"])
	require.Equal(t, 3, protocols["POP3"])
	require.Equal(t, 3, protocols["IMAP"])
	require.Zero(t, h.processor.GetBufferStats().RetainedBytes)
}

func TestNativeIMAPUnavailableEvidenceCannotSelectHeaders(t *testing.T) {
	message := "Subject: selected\r\n\r\nbody\r\n"
	response := fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s)\r\n", len(message), message)
	for _, tc := range []struct {
		name   string
		middle []pop3NativePart
	}{
		{"response first", []pop3NativePart{{server: true, text: response}, {text: "a1 FETCH 1 BODY[]\r\n"}, {server: true, text: "a1 OK done\r\n"}}},
		{"competing fetch", []pop3NativePart{{text: "a1 FETCH 1 BODY[]\r\na2 FETCH 2 BODY[]\r\n"}, {server: true, text: response + "a1 OK done\r\na2 OK done\r\n"}}},
		{"missing closing syntax", []pop3NativePart{{text: "a1 FETCH 1 BODY[]\r\n"}, {server: true, text: fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%sa1 OK done\r\n", len(message), message)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newNativeSharedMailHarnessBatch(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected")}, nil, 1, "imap")
			parts := []pop3NativePart{{syn: true}, {server: true, syn: true}, {server: true, text: "* OK ready\r\n"}}
			parts = append(parts, tc.middle...)
			parts = append(parts, pop3NativePart{fin: true}, pop3NativePart{server: true, fin: true})
			originals := pop3NativeOriginals(t, parts, 143)
			h.feed(t, originals)
			require.Empty(t, h.finish(t))
		})
	}
}

func TestNativeIMAPAUTHContinuationsAndRevokedPendingProof(t *testing.T) {
	for _, withdraw := range []bool{false, true} {
		t.Run(fmt.Sprint(withdraw), func(t *testing.T) {
			rule := nativeSharedSubjectRule("subject", "selected folded")
			h := newNativeSharedMailHarnessBatch(t, []*management.Filter{rule}, nil, 1, "imap")
			message := "Subject: selected folded\r\n\r\nbody\r\n"
			originals := pop3NativeOriginals(t, []pop3NativePart{{syn: true}, {server: true, syn: true}, {server: true, text: "* OK ready\r\n"}, {text: "auth AUTHENTICATE LOGIN\r\n"}, {server: true, text: "+ challenge\r\n"}, {text: "private-response\r\n"}, {server: true, text: "auth OK done\r\n"}, {text: "a1 FETCH 1 BODY[]\r\n"}, {server: true, text: fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s)\r\n", len(message), message)}, {server: true, text: "a1 OK done\r\n"}, {fin: true}, {server: true, fin: true}}, 143)
			h.feed(t, originals[:9])
			if withdraw {
				require.NoError(t, h.filter.UpdateFiltersChecked(nil))
				require.NoError(t, h.filter.UpdateFiltersChecked([]*management.Filter{rule}))
			}
			h.feed(t, originals[9:])
			seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
			if withdraw {
				require.Empty(t, seen)
			} else {
				require.Len(t, seen, 3)
			}
		})
	}
}

func TestNativeIMAPEarlyAppendRejectionRetiresLiteralState(t *testing.T) {
	message := "Subject: rejected\r\n\r\nbody\r\n"
	accepted := "Subject: selected\r\n\r\nbody\r\n"
	for _, sync := range []bool{false, true} {
		t.Run(fmt.Sprint(sync), func(t *testing.T) {
			h := newNativeSharedMailHarnessBatch(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected")}, nil, 1, "imap")
			marker := fmt.Sprintf("a1 APPEND inbox {%d+}\r\n", len(message))
			client := marker + message[:20]
			if sync {
				client = fmt.Sprintf("a1 APPEND inbox {%d}\r\n", len(message))
			}
			parts := []pop3NativePart{{syn: true}, {server: true, syn: true}, {server: true, text: "* OK ready\r\n"}, {text: client}, {server: true, text: "a1 NO refused\r\n"}}
			if !sync {
				parts = append(parts, pop3NativePart{text: message[20:] + "\r\n"})
			}
			parts = append(parts, pop3NativePart{text: "a2 FETCH 1 BODY[]\r\n"}, pop3NativePart{server: true, text: fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s)\r\na2 OK done\r\n", len(accepted), accepted)}, pop3NativePart{fin: true}, pop3NativePart{server: true, fin: true})
			originals := pop3NativeOriginals(t, parts, 143)
			h.feed(t, originals)
			seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
			require.Len(t, seen, 2)
			for _, envelope := range seen {
				metadata := &data.PacketMetadata{}
				require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, metadata))
				require.Equal(t, "selected", metadata.Email.Subject)
			}
		})
	}
}

func TestNativeIMAPIndependentPacketSelectionKeepsProtocolWithoutMessageFields(t *testing.T) {
	originals := imapNativeFetch(t, "OK")
	rule := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: originals[0].Packet.NetworkLayer().NetworkFlow().Src().String(), Enabled: true}
	h := newNativeSharedMailHarnessBatch(t, []*management.Filter{rule}, nil, 1, "imap")
	h.feed(t, originals)
	seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
	require.Len(t, seen, len(originals))
	for _, envelope := range seen {
		metadata := &data.PacketMetadata{}
		require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, metadata))
		require.Equal(t, "IMAP", metadata.Protocol)
	}
}
func TestNativeAllIMAPCommandWildcardCannotSelectOtherProtocols(t *testing.T) {
	local := email.NewContentFilter(email.ContentFilterConfig{CommandPatterns: []string{"*"}, IMAPCommandsOnly: true})
	h := newNativeSharedMailHarnessBatch(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected*")}, local, 1, "all")
	smtp, _ := nativeSharedMailOriginals(t, []string{"selected-smtp"})
	originals := append(append(smtp, pop3NativeExchange(t)...), imapNativeFetch(t, "OK")...)
	for i := range originals {
		originals[i].SourceSequence = uint64(i)
	}
	h.feed(t, originals)
	seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
	require.Len(t, seen, 3)
	for _, envelope := range seen {
		metadata := &data.PacketMetadata{}
		require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, metadata))
		require.Equal(t, "IMAP", metadata.Protocol)
	}
}

func TestNativeIMAPFetchRequiresExactCapturedMessageAndSection(t *testing.T) {
	message := "Subject: selected\r\n\r\nbody\r\n"
	for _, tc := range []struct {
		name, request, prefix string
		selected              bool
	}{
		{"wrong sequence", "FETCH 2 BODY[]", "* 1 FETCH (BODY[]", false},
		{"unrequested literal", "FETCH 1 FLAGS", "* 1 FETCH (BODY[]", false},
		{"sequence range unavailable", "FETCH 1:2 BODY[]", "* 1 FETCH (BODY[]", false},
		{"quoted lookalike attribute", "FETCH 1 BODY[]", "* 1 FETCH (X \"BODY[]\"", false},
		{"partial response", "FETCH 1 BODY[]", "* 1 FETCH (BODY[]<0>", false},
		{"wrong section", "FETCH 1 BODY[HEADER]", "* 1 FETCH (BODY[]", false},
		{"UID absent", "UID FETCH 42 BODY.PEEK[]", "* 1 FETCH (BODY[]", false},
		{"UID wrong", "UID FETCH 42 BODY.PEEK[]", "* 1 FETCH (UID 41 BODY[]", false},
		{"UID exact", "UID FETCH 42 (UID BODY.PEEK[])", "* 1 FETCH (UID 42 BODY[]", true},
		{"sequence exact", "FETCH 1 (BODY.PEEK[])", "* 1 FETCH (BODY[]", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newNativeSharedMailHarnessBatch(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected")}, nil, 1, "imap")
			originals := pop3NativeOriginals(t, []pop3NativePart{{syn: true}, {server: true, syn: true}, {server: true, text: "* OK ready\r\n"}, {text: "a1 " + tc.request + "\r\n"}, {server: true, text: fmt.Sprintf("%s {%d}\r\n%s)\r\na1 OK done\r\n", tc.prefix, len(message), message)}, {fin: true}, {server: true, fin: true}}, 143)
			h.feed(t, originals)
			seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
			if tc.selected {
				require.Len(t, seen, 2)
			} else {
				require.Empty(t, seen)
			}
		})
	}
}

package eventanalysis

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	emailparser "github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func smtpOwnershipRuntime(t *testing.T) (*Runtime, *applicationStream, func(uint32, string)) {
	t.Helper()
	r, d, _ := testRuntime(t, 128)
	t.Cleanup(func() { r.EOF(); require.NoError(t, d.Close(context.Background())) })
	now := time.Unix(12000, 0)
	source := Source{NodeID: "node", CaptureSource: "smtp", CaptureEpoch: "generation"}
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 25, 1000, true, nil, now)))
	var stream *applicationStream
	for _, s := range r.activeTCPFlows {
		stream = s
	}
	require.NotNil(t, stream)
	nextClient := uint32(1001)
	serverSeq := uint32(20000)
	inData := false
	return r, stream, func(seq uint32, text string) {
		if seq < nextClient {
			require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 25, seq, false, []byte(text), now)))
			return
		}
		for text != "" {
			line, rest, found := strings.Cut(text, "\n")
			chunk := text
			if found {
				chunk = line + "\n"
			}
			require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 25, seq, false, []byte(chunk), now)))
			seq += uint32(len(chunk))
			nextClient = seq
			trimmed := strings.TrimRight(chunk, "\r\n")
			if inData {
				if trimmed == "." {
					inData = false
					reply := "250 accepted\r\n"
					require.NoError(t, r.ObservePacket(source, smtpParityPacket(t, true, serverSeq, false, reply, now)))
					serverSeq += uint32(len(reply))
				}
			} else if found {
				parsed := types.EmailMetadata{}
				if emailparser.NewParser().ParseLine(trimmed, &parsed, false) {
					reply := "250 accepted\r\n"
					if parsed.Command == "DATA" {
						reply = "354 continue\r\n"
						inData = true
					}
					require.NoError(t, r.ObservePacket(source, smtpParityPacket(t, true, serverSeq, false, reply, now)))
					serverSeq += uint32(len(reply))
				}
			}
			if !found {
				break
			}
			text = rest
		}
	}

}

func TestSMTPOwnershipNativePendingConflict(t *testing.T) {
	tests := []struct {
		name, prefix string
		offset       int
	}{
		{"mail", "MAIL FROM:<alice@example.test>\r\n", 12},
		{"recipient", "RCPT TO:<bob@example.test>\r\n", 10},
		{"header-normalization", "DATA\r\nSubject:   original   \r\n", len("DATA\r\nSubject:")},
		{"header-crlf", "DATA\r\nSubject: original\r\n", len("DATA\r\nSubject: original")},
		{"body-without-preview", "DATA\r\n\r\noriginal\r\n", len("DATA\r\n\r\n")},
		{"data-command", "DATA\r\n\r\nbody\r\n", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, s, send := smtpOwnershipRuntime(t)
			send(1001, tt.prefix)
			require.NotEmpty(t, s.smtpEvidence)
			changed := []byte(tt.prefix)
			changed[tt.offset] ^= 1
			send(1001, string(changed))
			require.True(t, s.integrityFailed)
			require.Empty(t, s.smtpEvidence)
			require.Empty(t, s.smtpRanges)
			require.Empty(t, s.emailMetadata.MailFrom)
			require.EqualValues(t, 1, r.Stats().ReassemblyAborts)
			require.EqualValues(t, 1, r.tcpAssembler.LimitStats().ConflictingOverlapBytes)
		})
	}
}

func TestSMTPOwnershipDuplicateReleaseAndResets(t *testing.T) {
	_, s, send := smtpOwnershipRuntime(t)
	seq := uint32(1001)
	add := func(text string) { send(seq, text); seq += uint32(len(text)) }
	mail := "MAIL FROM:<alice@example.test>\r\n"
	add(mail)
	send(1001, mail)
	require.Equal(t, mail, string(s.smtpEvidence), "identical retransmission adds no evidence")
	add("RCPT TO:<bob@example.test>\r\n")
	add("MAIL FROM:<new@example.test>\r\n")
	require.Equal(t, "new@example.test", s.emailMetadata.MailFrom)
	require.Empty(t, s.emailMetadata.RcptTo)
	require.NotContains(t, string(s.smtpEvidence), "alice")
	require.Zero(t, s.CompareRetainedOverlap(reassembly.TCPDirClientToServer, 1001, []byte("DIFFERENT RELEASED HISTORY")))
	add("RSET\r\n")
	require.Empty(t, s.smtpEvidence)
	require.Empty(t, s.emailMetadata.MailFrom)
	add("MAIL FROM:<third@example.test>\r\nDATA\r\nSubject: old\r\nMessage-ID: <old>\r\n\r\nbody\r\n.\r\n")
	require.False(t, s.smtpInData)
	require.Empty(t, s.smtpEvidence)
	require.Empty(t, s.emailMetadata.Subject)
	require.Empty(t, s.emailMetadata.MailFrom)
	add("DATA\r\n\r\nnew\r\n")
	require.Empty(t, s.emailMetadata.Subject)
	require.Equal(t, 4, s.smtpBodySize)
	require.False(t, s.integrityFailed)
}

func TestSMTPOwnershipConnectionEnvelopeAcrossCallbacks(t *testing.T) {
	_, s, send := smtpOwnershipRuntime(t)
	prefix := "DATA\r\n\r\n"
	send(1001, prefix)
	seq := uint32(1001 + len(prefix))
	line := strings.Repeat("x", 4094) + "\r\n"
	for len(s.smtpEvidence)+2*len(line)+len(s.reverse.smtpEvidence)+s.smtpControl.ControlBytes() <= maxReassembledApplicationBytes {
		send(seq, line)
		seq += uint32(len(line))
	}
	require.False(t, s.integrityFailed)
	require.Greater(t, len(s.smtpEvidence), maxReassembledApplicationBytes-3*len(line))
	send(seq, line)
	require.True(t, s.integrityFailed)
	require.Empty(t, s.smtpEvidence)
	require.Empty(t, smtpPreviewForTest(s))
}

func TestSMTPOwnershipEnvelopeIncludesOppositeHalf(t *testing.T) {
	_, s, send := smtpOwnershipRuntime(t)
	send(1001, "DATA\r\n\r\n")
	// This is real owned framing storage in the opposite half, not a second
	// independent quota. The next incoming forward byte must see it.
	s.reverse = &applicationStream{owner: s, runtime: s.runtime, buffer: make([]byte, maxReassembledApplicationBytes-len(s.smtpEvidence))}
	send(1009, "x")
	require.True(t, s.integrityFailed)
	require.Empty(t, s.reverse.buffer)
}

func TestSMTPOwnershipBodySizeRepresentability(t *testing.T) {
	_, s, send := smtpOwnershipRuntime(t)
	send(1001, "DATA\r\n\r\n")
	s.smtpBodySize = math.MaxInt32 - 1
	require.True(t, s.canAddSMTPBody(""))
	require.False(t, s.canAddSMTPBody("x"))
	send(1009, "x\r\n")
	require.True(t, s.integrityFailed)
	require.Zero(t, s.smtpBodySize)
}

func TestSMTPOwnershipEOFReleasesEvidence(t *testing.T) {
	r, s, send := smtpOwnershipRuntime(t)
	send(1001, "MAIL FROM:<alice@example.test>\r\nDATA\r\n\r\npending\r\n")
	require.NotEmpty(t, s.smtpEvidence)
	r.EOF()
	require.Empty(t, s.smtpEvidence)
	require.Empty(t, s.smtpRanges)
	require.Empty(t, s.emailMetadata.MailFrom)
	require.Empty(t, smtpPreviewForTest(s))
}

func TestSMTPOwnershipCompletedFieldsDoNotLeakIntoLaterEvents(t *testing.T) {
	r, d, sink := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	now := time.Unix(13000, 0)
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 25, 1000, true, nil, now)))
	commands := "MAIL FROM:<alice@example.test>\r\nDATA\r\n"
	body := "Subject: old\r\n\r\nbody\r\n.\r\n"
	first := commands + body
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 25, 1001, false, []byte(commands), now)))
	require.NoError(t, r.ObservePacket(source, smtpParityPacket(t, true, 20000, false, "250 sender\r\n354 continue\r\n", now)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 25, 1001+uint32(len(commands)), false, []byte(body), now)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 25, 1001+uint32(len(first)), false, []byte("NOOP\r\n"), now)))
	r.EOF()
	require.NoError(t, d.Close(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var smtp []events.SMTPEvent
	for _, event := range sink.events {
		if e, ok := event.(events.SMTPEvent); ok && e.Envelope().Flow.SourcePort != 25 {
			smtp = append(smtp, e)
		}
	}
	require.Len(t, smtp, 4)
	require.Equal(t, "old", smtp[2].Subject)
	require.Empty(t, smtp[3].MailFrom)
	require.Empty(t, smtp[3].Recipients)
	require.Empty(t, smtp[3].Subject)
}

func TestSMTPOwnershipNewGenerationAfterConflict(t *testing.T) {
	r, old, send := smtpOwnershipRuntime(t)
	send(1001, "MAIL FROM:<alice@example.test>\r\n")
	send(1001, "MAIL FROM:<other@example.test>\r\n")
	require.True(t, old.integrityFailed)
	source := Source{NodeID: "node", CaptureSource: "smtp", CaptureEpoch: "generation"}
	now := time.Unix(12000, 0)
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 25, 9000, true, nil, now)))
	send(9001, "MAIL FROM:<new@example.test>\r\n")
	require.Len(t, r.activeTCPFlows, 1)
	for _, current := range r.activeTCPFlows {
		require.NotSame(t, old, current)
		require.False(t, current.integrityFailed)
		require.Equal(t, "new@example.test", current.emailMetadata.MailFrom)
	}
	require.Empty(t, old.smtpEvidence)
}

func TestSMTPOwnershipTransactionProvenanceIncludesEnvelopeCommands(t *testing.T) {
	for _, command := range []string{"MAIL", "RCPT"} {
		for _, provenance := range []string{"full", "partial", "filtered"} {
			t.Run(command+"/"+provenance, func(t *testing.T) {
				r, dispatcher, sink := testRuntime(t, 64)
				base := Source{NodeID: "smtp-provenance", CaptureScope: events.CaptureScopeFull}
				at := time.Unix(14000, 0)
				require.NoError(t, r.ObservePacket(base, tcpPacket(t, 40000, 25, 1000, true, nil, at)))
				seq := uint32(1001)
				lines := []string{"MAIL FROM:<alice@example.test>\r\n", "RCPT TO:<bob@example.test>\r\n", "NOOP\r\n", "DATA\r\n", "Subject: owned\r\n\r\nbody\r\n.\r\n"}
				for i, text := range lines {
					source := base
					if (command == "MAIL" && i == 0) || (command == "RCPT" && i == 1) {
						source.Partial = provenance == "partial"
						if provenance == "filtered" {
							source.CaptureScope = events.CaptureScopeFiltered
						}
					}
					require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 25, seq, false, []byte(text), at.Add(time.Duration(i+1)*time.Second))))
					seq += uint32(len(text))
					if i == 3 {
						require.NoError(t, r.ObservePacket(base, smtpParityPacket(t, true, 20000, false, "250 sender\r\n250 recipient\r\n250 noop\r\n354 continue\r\n", at.Add(4*time.Second))))
					}
				}
				r.EOF()
				require.NoError(t, dispatcher.Close(context.Background()))
				sink.mu.Lock()
				defer sink.mu.Unlock()
				var smtp []events.SMTPEvent
				for _, event := range sink.events {
					if e, ok := event.(events.SMTPEvent); ok && e.Envelope().Flow.SourcePort != 25 {
						smtp = append(smtp, e)
					}
				}
				require.Len(t, smtp, 5)
				for _, index := range []int{2, 4} { // NOOP diagnostic and DATA completion
					require.Equal(t, "alice@example.test", smtp[index].MailFrom)
					require.Equal(t, []string{"bob@example.test"}, smtp[index].Recipients)
					wantScope := events.CaptureScopeFull
					if provenance == "filtered" {
						wantScope = events.CaptureScopeFiltered
					}
					require.Equal(t, wantScope, smtp[index].Envelope().CaptureScope)
					require.Equal(t, provenance != "full", smtp[index].Envelope().Partial)
					require.Equal(t, at.Add(time.Duration(index+1)*time.Second), smtp[index].Envelope().Timestamp)
				}
			})
		}
	}
}

func TestSMTPOwnershipTransactionProvenanceResets(t *testing.T) {
	for _, reset := range []string{"MAIL FROM:<new@example.test>\r\n", "RSET\r\n", "QUIT\r\n", "DATA\r\n\r\nold\r\n.\r\n"} {
		t.Run(strings.TrimSpace(reset), func(t *testing.T) {
			r, dispatcher, sink := testRuntime(t, 64)
			at := time.Unix(15000, 0)
			base := Source{NodeID: "smtp-reset", CaptureScope: events.CaptureScopeFull}
			require.NoError(t, r.ObservePacket(base, tcpPacket(t, 40000, 25, 1000, true, nil, at)))
			seq := uint32(1001)
			serverSeq := uint32(20000)
			inData := false
			send := func(source Source, text string) {
				for text != "" {
					line, rest, found := strings.Cut(text, "\n")
					chunk := text
					if found {
						chunk = line + "\n"
					}
					require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 25, seq, false, []byte(chunk), at)))
					seq += uint32(len(chunk))
					trimmed := strings.TrimRight(chunk, "\r\n")
					reply := ""
					if inData {
						if trimmed == "." {
							inData = false
							reply = "250 accepted\r\n"
						}
					} else if found {
						parsed := types.EmailMetadata{}
						if emailparser.NewParser().ParseLine(trimmed, &parsed, false) {
							reply = "250 accepted\r\n"
							if parsed.Command == "DATA" {
								reply = "354 continue\r\n"
								inData = true
							}
						}
					}
					if reply != "" {
						require.NoError(t, r.ObservePacket(base, smtpParityPacket(t, true, serverSeq, false, reply, at)))
						serverSeq += uint32(len(reply))
					}
					if !found {
						break
					}
					text = rest
				}
			}
			flagged := base
			flagged.Partial, flagged.CaptureScope = true, events.CaptureScopeFiltered
			send(flagged, "MAIL FROM:<old@example.test>\r\nRCPT TO:<old-recipient@example.test>\r\n")
			send(base, reset)
			send(base, "DATA\r\nSubject: fresh\r\n\r\nnew\r\n.\r\n")
			r.EOF()
			require.NoError(t, dispatcher.Close(context.Background()))
			sink.mu.Lock()
			defer sink.mu.Unlock()
			if reset == "QUIT\r\n" {
				for _, event := range sink.events {
					if e, ok := event.(events.SMTPEvent); ok {
						// Pre-QUIT envelope/response diagnostics remain valid;
						// only a later DATA completion could supply this subject.
						require.Empty(t, e.Subject, "QUIT must not emit a new SMTP transaction from later DATA")
					}
				}
				return
			}
			for _, event := range sink.events {
				if e, ok := event.(events.SMTPEvent); ok && e.Subject == "fresh" {
					require.Equal(t, events.CaptureScopeFull, e.Envelope().CaptureScope)
					require.False(t, e.Envelope().Partial)
					require.Empty(t, e.Recipients)
					if strings.HasPrefix(reset, "MAIL") {
						require.Equal(t, "new@example.test", e.MailFrom)
					} else {
						require.Empty(t, e.MailFrom)
					}
					return
				}
			}
			t.Fatal("missing fresh SMTP completion")
		})
	}
}

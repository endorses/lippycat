package eventanalysis

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func selectedSMTPRuntime(t *testing.T, profile *SMTPConfig, logs bool) (*Runtime, *events.Dispatcher, *memorySink) {
	t.Helper()
	producer, err := events.NewLiveProducer("smtp-selection")
	require.NoError(t, err)
	d, err := events.NewDispatcher(events.Config{QueueSize: 128, SinkQueueSize: 128, Producer: producer})
	require.NoError(t, err)
	sink := &memorySink{}
	require.NoError(t, d.Register(sink))
	r, err := New(Config{Dispatcher: d, SMTP: profile, IncludeEmailBodyPreview: logs})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
	return r, d, sink
}

func sendSelectedSMTP(t *testing.T, r *Runtime, port uint16) func(bool, string) {
	t.Helper()
	seq := [2]uint32{101, 501}
	at := time.Unix(50000, 0)
	return func(server bool, text string) {
		i := 0
		if server {
			i = 1
		}
		info := inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", server, seq[i], 0, "A", text, at, port)
		require.NoError(t, r.ObservePacket(Source{NodeID: "native-smtp", CaptureEpoch: "epoch"}, info))
		seq[i] += uint32(len(text))
		at = at.Add(time.Millisecond)
	}
}

func TestSMTPSelectionProfileValidationOwnershipAndHints(t *testing.T) {
	require.NoError(t, (*SMTPConfig)(nil).Validate())
	require.NoError(t, (&SMTPConfig{}).Validate(), "empty dedicated profile disables SMTP application output")
	for _, profile := range []*SMTPConfig{
		{Ports: []uint16{0}}, {Ports: []uint16{465}}, {Ports: []uint16{993}}, {Ports: []uint16{995}},
		{MaxBodySize: -1}, {MaxBodySize: MaxReassembledApplicationBytes + 1}, {CaptureBody: true},
	} {
		require.Error(t, profile.Validate())
	}
	profile := &SMTPConfig{Ports: []uint16{18825}}
	r, _, _ := selectedSMTPRuntime(t, profile, false)
	profile.Ports[0] = 80
	require.True(t, r.smtpServerPort(18825))
	require.False(t, r.smtpServerPort(80))
	for _, protocol := range []string{"IMAP", "POP3", "imap", "pop3"} {
		require.Empty(t, applicationProtocolHint(&data.PacketMetadata{Protocol: protocol, Email: &data.EmailMetadata{Subject: "not SMTP"}}))
	}
	require.Equal(t, "smtp", applicationProtocolHint(&data.PacketMetadata{Protocol: "SMTP", Email: &data.EmailMetadata{}}))
}

func TestSMTPSelectionConfiguredRolesAndCompletedBoundedPreview(t *testing.T) {
	for _, port := range []uint16{25, 80, 443, 18825} {
		for _, tc := range []struct {
			name        string
			capture     bool
			limit, want int
		}{
			{"disabled", false, 0, 0}, {"bounded", true, 3, 0}, {"complete", true, 6, 1},
		} {
			t.Run(fmt.Sprintf("%d/%s", port, tc.name), func(t *testing.T) {
				calls := 0
				profile := &SMTPConfig{Ports: []uint16{port}, CaptureBody: tc.capture, MaxBodySize: tc.limit,
					Selector: SMTPMessageSelectorFunc(func(m *types.EmailMetadata) bool {
						calls++
						require.Equal(t, "SMTP", m.Protocol)
						require.Equal(t, "a@example.test", m.MailFrom)
						require.Equal(t, []string{"b@example.test"}, m.RcptTo)
						require.Equal(t, "selected", m.Subject)
						require.Equal(t, "needle"[:tc.limit], m.BodyPreview)
						require.Equal(t, 7, m.BodySize)
						require.True(t, m.BodyTruncated)
						return strings.Contains(m.BodyPreview, "needle")
					})}
				r, d, sink := selectedSMTPRuntime(t, profile, false)
				send := sendSelectedSMTP(t, r, port)
				send(false, "MAIL FROM:<a@example.test>\r\nRCPT TO:<b@example.test>\r\nDATA\r\n")
				send(true, "250 sender\r\n250 recipient\r\n354 continue\r\n")
				send(false, "Subject: selected\r\n\r\nnee")
				require.Zero(t, calls, "an incomplete transaction cannot reach completed selection")
				send(false, "dle\r\n.\r\n")
				all := selectionEvents(t, r, d, sink)
				require.Equal(t, 1, calls)
				count := 0
				for _, event := range all {
					if smtp, ok := event.(events.SMTPEvent); ok {
						count++
						require.Equal(t, "selected", smtp.Subject)
						require.True(t, events.HasValidDeliveryIdentity(smtp.Envelope()))
					}
					require.NotEqual(t, events.KindHTTP, event.Kind())
					require.NotEqual(t, events.KindTLS, event.Kind())
				}
				require.Equal(t, tc.want, count)
				require.Zero(t, r.Stats().ReassemblyRetention.Used)
			})
		}
	}
}

func TestSMTPSelectionGatesFileAnalysisAndRejectsTransportedCompletion(t *testing.T) {
	for _, accept := range []bool{false, true} {
		t.Run(fmt.Sprint(accept), func(t *testing.T) {
			profile := &SMTPConfig{Ports: []uint16{18825}, CaptureBody: true, MaxBodySize: 4096,
				Selector: SMTPMessageSelectorFunc(func(m *types.EmailMetadata) bool { return accept })}
			r, d, sink := selectedSMTPRuntime(t, profile, true)
			r.emitMetadata(smtpFileEnvelope(t, r), &data.PacketMetadata{Email: &data.EmailMetadata{Subject: "forged completion"}})
			send := sendSelectedSMTP(t, r, 18825)
			send(false, "MAIL FROM:<a@example.test>\r\nDATA\r\n")
			send(true, "250 sender\r\n354 continue\r\n")
			send(false, "Subject: native\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Disposition: attachment; filename=a\r\n\r\nhello\r\n--x--\r\n.\r\n")
			counts := map[events.Kind]int{}
			for _, event := range selectionEvents(t, r, d, sink) {
				counts[event.Kind()]++
				if smtp, ok := event.(events.SMTPEvent); ok {
					require.Equal(t, "native", smtp.Subject)
				}
			}
			want := 0
			if accept {
				want = 1
			}
			require.Equal(t, want, counts[events.KindSMTP])
			require.Equal(t, want, counts[events.KindFileMetadata])
			require.Zero(t, r.Stats().ReassemblyRetention.Used)
		})
	}
}

func TestSMTPSelectionEmptyPortsCannotBootstrapFromMetadata(t *testing.T) {
	r, d, sink := selectedSMTPRuntime(t, &SMTPConfig{}, false)
	send := sendSelectedSMTP(t, r, 25)
	send(false, "MAIL FROM:<a@example.test>\r\nDATA\r\n")
	send(true, "250 sender\r\n354 continue\r\n")
	send(false, "Subject: unavailable\r\n\r\nbody\r\n.\r\n")
	for _, event := range selectionEvents(t, r, d, sink) {
		require.NotEqual(t, events.KindSMTP, event.Kind())
	}
	require.Zero(t, r.Stats().ReassemblyRetention.Used)
}

func TestSMTPSelectionConfiguredRoleAmbiguityCannotBorrowSYNRole(t *testing.T) {
	for _, syn := range []bool{false, true} {
		t.Run(fmt.Sprint(syn), func(t *testing.T) {
			r, d, sink := selectedSMTPRuntime(t, &SMTPConfig{Ports: []uint16{25, 42000}}, false)
			if syn {
				require.NoError(t, r.ObservePacket(Source{NodeID: "native-smtp", CaptureEpoch: "epoch"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 100, 0, "S", "", time.Unix(50000, 0), 25)))
			}
			send := sendSelectedSMTP(t, r, 25)
			send(false, "MAIL FROM:<a@example.test>\r\nDATA\r\n")
			send(true, "250 sender\r\n354 continue\r\n")
			send(false, "Subject: ambiguous\r\n\r\nbody\r\n.\r\n")
			for _, event := range selectionEvents(t, r, d, sink) {
				require.NotEqual(t, events.KindSMTP, event.Kind())
			}
			require.Positive(t, r.Stats().ReassemblyAborts)
			require.Zero(t, r.Stats().ReassemblyRetention.Used)
		})
	}
}

func TestSMTPSelectionPreviewKeepsUTF8BoundaryWithLargerLogPreview(t *testing.T) {
	calls := 0
	profile := &SMTPConfig{Ports: []uint16{18825}, CaptureBody: true, MaxBodySize: 1,
		Selector: SMTPMessageSelectorFunc(func(m *types.EmailMetadata) bool {
			calls++
			require.True(t, utf8.ValidString(m.BodyPreview))
			require.Empty(t, m.BodyPreview, "a one-byte selection limit cannot retain half of a two-byte character")
			require.True(t, m.BodyTruncated)
			return true
		})}
	// A separate log opt-in can retain more preview bytes than local selection.
	r, d, sink := selectedSMTPRuntime(t, profile, true)
	send := sendSelectedSMTP(t, r, 18825)
	send(false, "MAIL FROM:<a@example.test>\r\nDATA\r\n")
	send(true, "250 sender\r\n354 continue\r\n")
	send(false, "Subject: unicode\r\n\r\néneedle\r\n.\r\n")
	all := selectionEvents(t, r, d, sink)
	require.Equal(t, 1, calls)
	count := 0
	for _, event := range all {
		if _, ok := event.(events.SMTPEvent); ok {
			count++
		}
	}
	require.Equal(t, 1, count)
	require.Zero(t, r.Stats().ReassemblyRetention.Used)
}

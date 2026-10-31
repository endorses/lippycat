package email

import (
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type ownedSMTPHandler struct {
	mu           sync.Mutex
	messages     []*types.EmailMetadata
	blockCommand string
	entered      chan struct{}
	release      chan struct{}
}

func (h *ownedSMTPHandler) HandleSMTPLine(_ string, m *types.EmailMetadata, _ string, _ gopacket.Flow) {
	h.mu.Lock()
	h.messages = append(h.messages, m)
	h.mu.Unlock()
	if h.entered != nil && h.blockCommand == m.Command {
		close(h.entered)
		<-h.release
	}
}
func (h *ownedSMTPHandler) snapshot() []*types.EmailMetadata {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]*types.EmailMetadata(nil), h.messages...)
}
func (h *ownedSMTPHandler) completed() []*types.EmailMetadata {
	var out []*types.EmailMetadata
	for _, m := range h.snapshot() {
		if m.Command == "DATA_COMPLETE" {
			out = append(out, m)
		}
	}
	return out
}

type ownedSMTPFactory struct {
	ctx        context.Context
	handler    *ownedSMTPHandler
	stream     *SMTPStream
	reader     *capture.TCPStreamReader
	connection *capture.TCPStreamConnection
	done       chan struct{}
	limit      int
	preview    bool
}

func (f *ownedSMTPFactory) New(net, transport gopacket.Flow, _ *layers.TCP, _ reassembly.AssemblerContext) reassembly.Stream {
	f.connection = capture.NewTCPStreamConnection(func(c *capture.TCPStreamConnection, d reassembly.TCPFlowDirection) bool {
		f.reader = c.NewHalf(d)
		f.stream = createSMTPStream(f.reader, f.ctx, &smtpStreamFactory{handler: f.handler, maxPendingBytes: f.limit, captureBody: f.preview, maxBodySize: 3}, net, transport, false, "owned")
		go func() { defer close(f.done); f.stream.run() }()
		return true
	})
	return f.connection
}
func nativeOwnedSMTP(t *testing.T, limit int, preview bool) (*ownedSMTPFactory, *capture.TCPAssembler, func(uint32, bool, string)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	f := &ownedSMTPFactory{ctx: ctx, handler: &ownedSMTPHandler{}, done: make(chan struct{}), limit: limit, preview: preview}
	a := capture.NewTCPAssembler(f)
	net := gopacket.NewFlow(layers.EndpointIPv4, []byte{10, 0, 0, 1}, []byte{10, 0, 0, 2})
	feed := func(seq uint32, syn bool, text string) {
		tcp := &layers.TCP{SrcPort: 40000, DstPort: 25, Seq: seq, SYN: syn, BaseLayer: layers.BaseLayer{Payload: []byte(text)}}
		tcp.SetInternalPortsForTesting()
		a.Assemble(net, tcp, time.Unix(100, 0))
	}
	t.Cleanup(func() {
		a.FlushAll()
		cancel()
		if f.reader != nil {
			require.NoError(t, f.reader.Close())
		}
		select {
		case <-f.done:
		case <-time.After(time.Second):
			t.Error("SMTP reader did not stop")
		}
	})
	return f, a, feed
}

func TestSMTPReaderNativePendingTransactionConflict(t *testing.T) {
	for _, part := range []string{"MAIL", "header", "body"} {
		t.Run(part, func(t *testing.T) {
			f, a, feed := nativeOwnedSMTP(t, 0, false)
			prefix := "MAIL FROM:<alice@example.test>\r\nRCPT TO:<bob@example.test>\r\nDATA\r\nSubject: retained\r\n\r\nbody"
			feed(100, true, prefix)
			require.Eventually(t, func() bool { return len(f.handler.snapshot()) == 3 }, time.Second, time.Millisecond)
			offset := 0
			if part == "header" {
				offset = strings.Index(prefix, "retained")
			} else if part == "body" {
				offset = strings.Index(prefix, "body")
			}
			feed(uint32(101+offset), false, "X")
			require.True(t, f.reader.IntegrityFailed())
			a.FlushAll()
			select {
			case <-f.done:
			case <-time.After(time.Second):
				t.Fatal("fenced SMTP reader did not stop")
			}
			require.Empty(t, f.handler.completed())
			require.EqualValues(t, 1, a.LimitStats().ConflictingOverlapEvents)
		})
	}
}

func TestSMTPReaderClientDATACompletesWithoutServer354(t *testing.T) {
	for _, preview := range []bool{false, true} {
		t.Run(map[bool]string{false: "without_preview", true: "bounded_preview"}[preview], func(t *testing.T) {
			f, a, feed := nativeOwnedSMTP(t, 0, preview)
			prefix := "MAIL FROM:<alice@example.test>\r\nRCPT TO:<bob@example.test>\r\nDATA\r\nSubject: message\r\n\r\nabcdef\r\n"
			feed(100, true, prefix)
			require.Eventually(t, func() bool { return len(f.handler.snapshot()) == 3 }, time.Second, time.Millisecond)
			feed(101, false, prefix+".\r\n") // exact duplicate plus new terminator
			require.Eventually(t, func() bool { return len(f.handler.completed()) == 1 }, time.Second, time.Millisecond)
			m := f.handler.completed()[0]
			require.Equal(t, "alice@example.test", m.MailFrom)
			require.Equal(t, []string{"bob@example.test"}, m.RcptTo)
			require.Equal(t, "message", m.Subject)
			require.Equal(t, 7, m.BodySize)
			if preview {
				require.Equal(t, "abc", m.BodyPreview)
				require.True(t, m.BodyTruncated)
			} else {
				require.Empty(t, m.BodyPreview)
			}
			// A completed transaction is released input, not retransmission history.
			feed(101, false, "X"+prefix[1:])
			require.False(t, f.reader.IntegrityFailed())
			a.FlushAll()
		})
	}
}

func TestSMTPReaderTransactionAndLineBounds(t *testing.T) {
	for _, mode := range []string{"transaction", "line"} {
		t.Run(mode, func(t *testing.T) {
			f, _, feed := nativeOwnedSMTP(t, 64, false)
			text := "DATA\r\n\r\n" + strings.Repeat("x\r\n", 20) + ".\r\n"
			if mode == "line" {
				text = "DATA\r\n" + strings.Repeat("x", 65) + "\r\n.\r\n"
			}
			feed(100, true, text)
			select {
			case <-f.done:
			case <-time.After(time.Second):
				t.Fatal("SMTP bound did not stop parser")
			}
			require.Empty(t, f.handler.completed())
			require.False(t, f.reader.BeginHandoff(0))
		})
	}
}

func TestSMTPReaderAdmittedDiagnosticDoesNotAuthorizeLaterCompletion(t *testing.T) {
	f, _, feed := nativeOwnedSMTP(t, 0, false)
	f.handler.blockCommand = "DATA"
	f.handler.entered, f.handler.release = make(chan struct{}), make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(f.handler.release) }) }
	defer unblock()
	message := "DATA\r\nSubject: pending\r\n\r\nbody\r\n.\r\n"
	feed(100, true, message)
	select {
	case <-f.handler.entered:
	case <-time.After(time.Second):
		t.Fatal("DATA diagnostic was not admitted")
	}
	feed(uint32(101+strings.Index(message, "body")), false, "X")
	require.True(t, f.reader.IntegrityFailed())
	unblock()
	select {
	case <-f.done:
	case <-time.After(time.Second):
		t.Fatal("fenced SMTP worker did not stop after its admitted handler returned")
	}
	require.Empty(t, f.handler.completed())
}

func TestSMTPReaderResetsAndServerResponses(t *testing.T) {
	for _, reset := range []string{"MAIL FROM:<new@example.test>\r\n", "RSET\r\n", "QUIT\r\n"} {
		t.Run(strings.TrimSpace(reset), func(t *testing.T) {
			h := &ownedSMTPHandler{}
			text := "MAIL FROM:<old@example.test>\r\nRCPT TO:<old@example.test>\r\n" + reset + "DATA\r\nSubject: fresh\r\n\r\nbody\r\n.\r\n"
			s := createSMTPStream(io.NopCloser(strings.NewReader(text)), context.Background(), &smtpStreamFactory{handler: h}, gopacket.Flow{}, gopacket.Flow{}, false, "test")
			s.run()
			if reset == "QUIT\r\n" {
				require.Empty(t, h.completed(), "QUIT ends the SMTP session rather than opening a new empty envelope")
				return
			}
			require.Len(t, h.completed(), 1)
			m := h.completed()[0]
			require.Empty(t, m.RcptTo)
			if strings.HasPrefix(reset, "MAIL") {
				require.Equal(t, "new@example.test", m.MailFrom)
			} else {
				require.Empty(t, m.MailFrom)
			}
			require.Equal(t, "fresh", m.Subject)
		})
	}
	h := &ownedSMTPHandler{}
	s := createSMTPStream(io.NopCloser(strings.NewReader("354 Ready\r\n250 Accepted\r\n")), context.Background(), &smtpStreamFactory{handler: h}, gopacket.Flow{}, gopacket.Flow{}, true, "server")
	s.run()
	require.Len(t, h.snapshot(), 2)
	require.Equal(t, 250, h.snapshot()[1].ResponseCode)
	require.Empty(t, h.completed())
}

func TestSMTPReaderCancellationAndBodyRepresentability(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	ctx, cancel := context.WithCancel(context.Background())
	s := createSMTPStream(pr, ctx, nil, gopacket.Flow{}, gopacket.Flow{}, false, "cancel")
	done := make(chan struct{})
	go func() { defer close(done); s.run() }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("SMTP cancellation did not join reader")
	}
	s = &SMTPStream{bodySize: int(^uint(0)>>1) - 1}
	require.True(t, s.captureBodyLine(""))
	require.False(t, s.captureBodyLine("x"))
	s = &SMTPStream{factory: &smtpStreamFactory{captureBody: true, maxBodySize: 2}}
	require.True(t, s.captureBodyLine("a"))
	require.True(t, s.captureBodyLine("b"))
	require.Equal(t, "a\n", s.bodyBuffer.String())
	require.True(t, s.bodyTruncated)
}

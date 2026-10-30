package email

import (
	"context"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type mailReaderHandler struct {
	messages         chan lifecycleEmailMessage
	block            string
	entered, release chan struct{}
	once             sync.Once
}

func (h *mailReaderHandler) receive(line string, m *types.EmailMetadata, s string, f gopacket.Flow) {
	h.messages <- lifecycleEmailMessage{line, s, m, f}
	if h.entered != nil && line == h.block {
		h.once.Do(func() { close(h.entered) })
		<-h.release
	}
}
func (h *mailReaderHandler) HandleSMTPLine(l string, m *types.EmailMetadata, s string, f gopacket.Flow) {
	h.receive(l, m, s, f)
}
func (h *mailReaderHandler) HandleIMAPLine(l string, m *types.EmailMetadata, s string, f gopacket.Flow) {
	h.receive(l, m, s, f)
}
func (h *mailReaderHandler) HandlePOP3Line(l string, m *types.EmailMetadata, s string, f gopacket.Flow) {
	h.receive(l, m, s, f)
}
func readMailMessage(t *testing.T, h *mailReaderHandler) lifecycleEmailMessage {
	t.Helper()
	select {
	case m := <-h.messages:
		return m
	case <-time.After(time.Second):
		t.Fatal("missing email message")
		return lifecycleEmailMessage{}
	}
}
func nativeMailReaders(t *testing.T, protocol string, limit int, h *mailReaderHandler) (*capture.TCPAssembler, *emailWorkerLifecycle, func(bool, uint32, bool, string)) {
	t.Helper()
	var f lifecycleEmailFixture
	switch protocol {
	case "IMAP":
		v := NewIMAPStreamFactory(context.Background(), h, IMAPStreamFactoryConfig{MaxPendingBytes: limit}).(*imapStreamFactory)
		f = lifecycleEmailFixture{v, v.workers, v.Shutdown, v.GetActiveGoroutines, 143}
	default:
		v := NewPOP3StreamFactory(context.Background(), h, POP3StreamFactoryConfig{MaxPendingBytes: limit, CaptureBody: true, MaxBodySize: 3}).(*pop3StreamFactory)
		f = lifecycleEmailFixture{v, v.workers, v.Shutdown, v.GetActiveGoroutines, 110}
	}
	a := capture.NewTCPAssembler(f.factory)
	t.Cleanup(func() { a.FlushAll(); require.NoError(t, f.shutdown()) })
	feed := func(server bool, seq uint32, syn bool, text string) {
		net, src, dst := lifecycleEmailNet, uint16(12345), uint16(f.port)
		if server {
			net = net.Reverse()
			src, dst = dst, src
		}
		a.Assemble(net, lifecycleEmailTCP(layers.TCPPort(src), layers.TCPPort(dst), seq, syn, text), time.Unix(100, 0))
	}
	return a, f.workers, feed
}
func waitMailDelivered(t *testing.T, w *emailWorkerLifecycle, n int) {
	t.Helper()
	require.Eventually(t, func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		for r := range w.readers {
			if r.DeliveredOffset() >= int64(n) {
				return true
			}
		}
		return false
	}, time.Second, time.Millisecond)
}
func TestIMAPReaderExactLiteralAndFollowingResponse(t *testing.T) {
	h := &mailReaderHandler{messages: make(chan lifecycleEmailMessage, 8)}
	a, w, feed := nativeMailReaders(t, "IMAP", 0, h)
	literal := "Subject: exact\r\n\r\nA\x00B"
	input := fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s)\r\nA1 OK done\r\n", len(literal), literal)
	feed(true, 100, true, input)
	require.Equal(t, "* 1 FETCH (BODY[] ", readMailMessage(t, h).line)
	message := readMailMessage(t, h)
	require.Equal(t, literal, message.line)
	require.Equal(t, "exact", message.metadata.Subject)
	require.Equal(t, "A1", readMailMessage(t, h).metadata.IMAPTag)
	a.FlushAll()
	w.drain()
	require.Empty(t, h.messages)
}
func TestIMAPReaderRetainsMarkerAndBinaryLiteral(t *testing.T) {
	for _, offset := range []int{0, len("* 1 FETCH (BODY[] {10}\r\n")} {
		t.Run(fmt.Sprint(offset), func(t *testing.T) {
			h := &mailReaderHandler{messages: make(chan lifecycleEmailMessage, 8)}
			a, w, feed := nativeMailReaders(t, "IMAP", 0, h)
			input := "* 1 FETCH (BODY[] {10}\r\nabc"
			feed(true, 100, true, input)
			waitMailDelivered(t, w, len(input))
			feed(true, uint32(101+offset), false, "X")
			require.EqualValues(t, 1, a.LimitStats().ConflictingOverlapEvents)
			a.FlushAll()
			w.drain()
			for len(h.messages) > 0 {
				require.Equal(t, "* 1 FETCH (BODY[] ", (<-h.messages).line)
			}
		})
	}
}
func TestIMAPReaderLiteralBoundsAndInvalidLengths(t *testing.T) {
	for _, size := range []string{"-1", "+1", "10x", "18446744073709551616", "100"} {
		t.Run(size, func(t *testing.T) {
			h := &mailReaderHandler{messages: make(chan lifecycleEmailMessage, 8)}
			a, w, feed := nativeMailReaders(t, "IMAP", 64, h)
			feed(true, 100, true, "* 1 FETCH (BODY[] {"+size+"}\r\n")
			a.FlushAll()
			w.drain()
			require.Empty(t, h.messages)
		})
	}
	for _, extra := range []int{0, 1} {
		t.Run(fmt.Sprintf("boundary%d", extra), func(t *testing.T) {
			h := &mailReaderHandler{messages: make(chan lifecycleEmailMessage, 8)}
			prefix := "* 1 FETCH (BODY[] {10}\r\n"
			a, w, feed := nativeMailReaders(t, "IMAP", len(prefix)+10-extra, h)
			feed(true, 100, true, prefix+"0123456789")
			a.FlushAll()
			w.drain()
			if extra == 0 {
				require.Equal(t, "* 1 FETCH (BODY[] ", readMailMessage(t, h).line)
				require.Equal(t, "0123456789", readMailMessage(t, h).line)
			} else {
				require.Empty(t, h.messages)
			}
		})
	}
}
func TestPOP3ReaderCommandEvidenceSurvivesClientDiagnostic(t *testing.T) {
	h := &mailReaderHandler{messages: make(chan lifecycleEmailMessage, 16)}
	a, w, feed := nativeMailReaders(t, "POP3", 0, h)
	feed(false, 100, true, "RETR 1\r\n")
	require.Equal(t, "RETR", readMailMessage(t, h).metadata.POP3Command)
	feed(true, 900, false, "+OK message\r\nSubject: kept\r\n\r\nabcdef\r\n")
	readMailMessage(t, h)
	readMailMessage(t, h)
	feed(false, 101, false, "X")
	require.EqualValues(t, 1, a.LimitStats().ConflictingOverlapEvents)
	a.FlushAll()
	w.drain()
	for len(h.messages) > 0 {
		require.NotEmpty(t, (<-h.messages).line, "conflict completed a POP3 body")
	}
}
func TestPOP3ReaderPipeliningSingleLineAndContent(t *testing.T) {
	h := &mailReaderHandler{messages: make(chan lifecycleEmailMessage, 32)}
	a, w, feed := nativeMailReaders(t, "POP3", 0, h)
	feed(false, 100, true, "LIST 1\r\nRETR 1\r\nNOOP\r\n")
	feed(true, 900, false, "+OK 1 20\r\n+OK message\r\nSubject: kept\r\n\r\n..abc\r\n.\r\n+OK done\r\n")
	a.FlushAll()
	w.drain()
	var complete []*types.EmailMetadata
	for len(h.messages) > 0 {
		m := <-h.messages
		if m.line == "" {
			complete = append(complete, m.metadata)
		}
	}
	require.Len(t, complete, 1)
	require.Equal(t, "RETR", complete[0].POP3Command)
	require.Equal(t, "Sub", complete[0].BodyPreview)
	require.True(t, complete[0].BodyTruncated)
	require.Equal(t, len("Subject: kept")+1+1+len(".abc")+1, complete[0].BodySize)
}
func TestPOP3ReaderGreetingBeforeQueuedCommandKeepsNativeOrder(t *testing.T) {
	h := &mailReaderHandler{messages: make(chan lifecycleEmailMessage, 32), block: "+OK greeting", entered: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	unblock := func() { once.Do(func() { close(h.release) }) }
	defer unblock()
	a, w, feed := nativeMailReaders(t, "POP3", 0, h)
	// Holding an already admitted greeting handler lets the client and reply be
	// queued while the server worker is paused, without changing native order.
	feed(true, 900, true, "+OK greeting\r\n")
	select {
	case <-h.entered:
	case <-time.After(time.Second):
		t.Fatal("greeting handler not reached")
	}
	queued := "+OK queued banner\r\n"
	feed(true, 901+uint32(len("+OK greeting\r\n")), false, queued)
	feed(false, 100, false, "RETR 1\r\n")
	feed(true, 901+uint32(len("+OK greeting\r\n"))+uint32(len(queued)), false, "+OK content\r\n\r\nbody\r\n.\r\n")
	unblock()
	a.FlushAll()
	w.drain()
	count := 0
	for len(h.messages) > 0 {
		m := <-h.messages
		if m.line == "" {
			require.Equal(t, 6, m.metadata.BodySize)
			count++
		}
	}
	require.Equal(t, 1, count)
}
func TestMailReaderCancellationAndRepresentableConsumption(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	ctx, cancel := context.WithCancel(context.Background())
	r := newSafeMailReader(pr, ctx)
	done := make(chan struct{})
	go func() { defer close(done); _, _ = r.ReadLine() }()
	cancel()
	r.close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("email read did not cancel")
	}
	r = newSafeMailReader(strings.NewReader("ab\n"), context.Background())
	defer r.close()
	r.consumed = math.MaxInt64 - 1
	_, err := r.ReadLine()
	require.Error(t, err)
	require.Equal(t, int64(math.MaxInt64-1), r.consumed)
}

func TestPOP3ReaderNonStatusDoesNotRetireCommand(t *testing.T) {
	h := &mailReaderHandler{messages: make(chan lifecycleEmailMessage, 32)}
	a, w, feed := nativeMailReaders(t, "POP3", 0, h)
	feed(false, 100, true, "RETR 1\r\n")
	feed(true, 900, false, "Subject: diagnostic\r\n1 42\r\n+OKAY nonstatus\r\n+OK message\r\n\r\nbody\r\n.\r\n")
	a.FlushAll()
	w.drain()
	count := 0
	for len(h.messages) > 0 {
		m := <-h.messages
		if m.line == "" {
			count++
			require.Equal(t, 6, m.metadata.BodySize)
		}
	}
	require.Equal(t, 1, count)
}
func TestPOP3ReaderSASLContinuationDoesNotShiftNextCommand(t *testing.T) {
	h := &mailReaderHandler{messages: make(chan lifecycleEmailMessage, 32)}
	a, w, feed := nativeMailReaders(t, "POP3", 0, h)
	auth := "AUTH PLAIN\r\n"
	token := "NOOP\r\n" // valid base64 can resemble a command
	feed(false, 100, true, auth)
	challenge := "+ continue\r\n"
	feed(true, 900, false, challenge)
	feed(false, 101+uint32(len(auth)), false, token)
	final := "+OK authenticated\r\n"
	feed(true, 900+uint32(len(challenge)), false, final)
	feed(false, 101+uint32(len(auth)+len(token)), false, "RETR 1\r\n")
	feed(true, 900+uint32(len(challenge)+len(final)), false, "+OK content\r\n\r\nbody\r\n.\r\n")
	a.FlushAll()
	w.drain()
	count := 0
	for len(h.messages) > 0 {
		m := <-h.messages
		if m.line == "" {
			count++
			require.Equal(t, 6, m.metadata.BodySize)
		}
	}
	require.Equal(t, 1, count)
}

func TestIMAPReaderZeroLiteralAndFollowingLine(t *testing.T) {
	h := &mailReaderHandler{messages: make(chan lifecycleEmailMessage, 8)}
	a, w, feed := nativeMailReaders(t, "IMAP", 64, h)
	feed(true, 100, true, "* 1 FETCH (BODY[] {0}\r\n)\r\nA1 OK done\r\n")
	a.FlushAll()
	w.drain()
	require.Equal(t, "* 1 FETCH (BODY[] ", readMailMessage(t, h).line)
	require.Empty(t, readMailMessage(t, h).line)
	require.Equal(t, "A1", readMailMessage(t, h).metadata.IMAPTag)
	require.Empty(t, h.messages)
}
func TestPOP3ReaderRawBodyAndNormalizedHeaderConflict(t *testing.T) {
	for _, needle := range []string{"Subject", "abcdef"} {
		t.Run(needle, func(t *testing.T) {
			h := &mailReaderHandler{messages: make(chan lifecycleEmailMessage, 16)}
			a, w, feed := nativeMailReaders(t, "POP3", 0, h)
			feed(false, 100, true, "RETR 1\r\n")
			readMailMessage(t, h)
			prefix := "+OK message\r\nSubject: kept\r\n\r\nabcdef\r\n"
			feed(true, 900, false, prefix)
			readMailMessage(t, h)
			readMailMessage(t, h)
			waitMailDelivered(t, w, len(prefix))
			offset := strings.Index(prefix, needle)
			feed(true, uint32(900+offset), false, "X")
			require.EqualValues(t, 1, a.LimitStats().ConflictingOverlapEvents)
			a.FlushAll()
			w.drain()
			for len(h.messages) > 0 {
				require.NotEmpty(t, (<-h.messages).line, "conflict completed content")
			}
		})
	}
}
func TestPOP3ReaderPendingCommandAndContentBounds(t *testing.T) {
	for _, side := range []string{"commands", "content"} {
		t.Run(side, func(t *testing.T) {
			h := &mailReaderHandler{messages: make(chan lifecycleEmailMessage, 32)}
			a, w, feed := nativeMailReaders(t, "POP3", 128, h)
			if side == "commands" {
				feed(false, 100, true, strings.Repeat("NOOP\r\n", 3))
				require.EqualValues(t, 0, a.LimitStats().ConflictingOverlapEvents)
			} else {
				feed(false, 100, true, "RETR 1\r\n")
				feed(true, 900, false, "+OK message\r\n\r\n"+strings.Repeat("x\r\n", 45)+".\r\n")
			}
			a.FlushAll()
			w.drain()
			for len(h.messages) > 0 {
				require.NotEmpty(t, (<-h.messages).line, "over-limit content completed")
			}
		})
	}
}

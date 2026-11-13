//go:build hunter || all

package email

import (
	"context"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

// A next-read barrier observes completed parser work, without polling parser
// fields concurrently or depending on worker scheduling. Each step is smaller
// than the reader buffer and ends on a complete SMTP line.
type smtpBudgetReadStep struct {
	text string
	err  error
}

type smtpBudgetReader struct {
	steps   chan smtpBudgetReadStep
	reading chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func newSMTPBudgetReader() *smtpBudgetReader {
	return &smtpBudgetReader{steps: make(chan smtpBudgetReadStep), reading: make(chan struct{}, 1), closed: make(chan struct{})}
}

func (r *smtpBudgetReader) Read(p []byte) (int, error) {
	r.reading <- struct{}{}
	select {
	case step := <-r.steps:
		if len(step.text) > len(p) {
			panic("SMTP budget test step exceeds read buffer")
		}
		return copy(p, step.text), step.err
	case <-r.closed:
		return 0, io.EOF
	}
}

func (r *smtpBudgetReader) Close() error {
	r.once.Do(func() { close(r.closed) })
	return nil
}

func smtpBudgetAwaitRead(t *testing.T, reader *smtpBudgetReader) {
	t.Helper()
	select {
	case <-reader.reading:
	case <-time.After(5 * time.Second):
		t.Fatal("SMTP parser did not reach its next read barrier")
	}
}

type smtpBudgetWorker struct {
	reader  *smtpBudgetReader
	stream  *SMTPStream
	handler *ownedSMTPHandler
	cancel  context.CancelFunc
	done    chan smtpRunResult
	exited  chan struct{}
	started bool
}

func newSMTPBudgetWorker(t *testing.T) *smtpBudgetWorker {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := newSMTPBudgetReader()
	h := &ownedSMTPHandler{}
	stream := createSMTPStream(r, ctx, &smtpStreamFactory{handler: h, captureBody: true, maxBodySize: 64 << 10}, gopacket.Flow{}, gopacket.Flow{}, false, "budget")
	w := &smtpBudgetWorker{reader: r, stream: stream, handler: h, cancel: cancel, done: make(chan smtpRunResult, 1), exited: make(chan struct{})}
	t.Cleanup(func() {
		cancel()
		require.NoError(t, r.Close())
		if w.started {
			select {
			case <-w.exited:
			case <-time.After(5 * time.Second):
				t.Error("SMTP budget worker did not join during cleanup")
			}
		}
	})
	return w
}

func (w *smtpBudgetWorker) start(t *testing.T) {
	t.Helper()
	w.started = true
	go func() { defer close(w.exited); w.done <- w.stream.run() }()
	smtpBudgetAwaitRead(t, w.reader)
}

func (w *smtpBudgetWorker) step(t *testing.T, text string) {
	t.Helper()
	select {
	case w.reader.steps <- smtpBudgetReadStep{text: text}:
	case <-time.After(5 * time.Second):
		t.Fatal("SMTP parser did not accept test input")
	}
	smtpBudgetAwaitRead(t, w.reader)
}

func (w *smtpBudgetWorker) finish(t *testing.T, cancel bool) smtpRunResult {
	t.Helper()
	if cancel {
		w.cancel()
	} else {
		select {
		case w.reader.steps <- smtpBudgetReadStep{err: io.EOF}:
		case <-time.After(5 * time.Second):
			t.Fatal("SMTP parser did not accept EOF")
		}
	}
	select {
	case result := <-w.done:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("SMTP parser did not release retained state")
		return smtpRunFailed
	}
}

type smtpBudgetQuota struct {
	*MailMetadataReservation
	bytes atomic.Int64
}

func (q *smtpBudgetQuota) Grow(n int) bool {
	if !q.MailMetadataReservation.Grow(n) {
		return false
	}
	q.bytes.Add(int64(n))
	return true
}

func (q *smtpBudgetQuota) Shrink(n int) bool {
	if !q.MailMetadataReservation.Shrink(n) {
		return false
	}
	q.bytes.Add(-int64(n))
	return true
}

func (q *smtpBudgetQuota) Release() {
	q.MailMetadataReservation.Release()
	q.bytes.Store(0)
}

func smtpBudgetBind(t *testing.T, w *smtpBudgetWorker, store *MailBufferStore, name string) (*smtpBudgetQuota, *MailBufferSession) {
	t.Helper()
	session := store.Open(MailSessionKey{Flow: name}, time.Unix(100, 0))
	require.NotNil(t, session)
	reservation := store.ReserveMetadata(session, 0)
	require.NotNil(t, reservation)
	require.True(t, store.WorkerStart(session))
	quota := &smtpBudgetQuota{MailMetadataReservation: reservation}
	w.stream.retention = newSMTPParserRetention(quota)
	require.NotNil(t, w.stream.retention)
	return quota, session
}

func TestSMTPParserBudgetConcurrentIncompleteStateSharesAggregateLimit(t *testing.T) {
	for _, state := range []string{"recipient", "folded-header", "header", "body"} {
		t.Run(state, func(t *testing.T) {
			const limit = 128 << 10
			store := mailStore(t, MailBufferConfig{MaxBytes: limit, MaxSessionBytes: limit, MaxContentBytes: limit})
			first, second := newSMTPBudgetWorker(t), newSMTPBudgetWorker(t)
			q1, s1 := smtpBudgetBind(t, first, store, "first")
			q2, s2 := smtpBudgetBind(t, second, store, "second")
			first.start(t)
			second.start(t)
			prefix := "MAIL FROM:<sender@example.test>\r\nRCPT TO:<first@example.test>\r\n"
			growth := "RCPT TO:<" + strings.Repeat("r", 256) + "@example.test>\r\n"
			switch state {
			case "folded-header":
				prefix += "DATA\r\nSubject: " + strings.Repeat("h", 256) + "\r\n"
				growth = " " + strings.Repeat("f", 256) + "\r\n"
			case "header":
				prefix += "DATA\r\nSubject: " + strings.Repeat("h", 256) + "\r\nX-Test: retained\r\n"
				growth = "From: " + strings.Repeat("f", 256) + "@example.test\r\nX-Test: next\r\n"
			case "body":
				prefix += "DATA\r\nSubject: retained\r\n\r\n" + strings.Repeat("b", 256) + "\r\n"
				growth = strings.Repeat("b", 256) + "\r\n"
			}
			first.step(t, prefix)
			second.step(t, prefix)
			require.Positive(t, q1.bytes.Load())
			require.Equal(t, q1.bytes.Load(), q2.bytes.Load(), "separate workers retain the same parser state")
			siblingBytes := q2.bytes.Load()
			// Fill the remaining shared envelope with an independently owned
			// metadata reservation. Each parser still has ample per-session and
			// content headroom; only aggregate admission can reject this growth.
			fillerSession := store.Open(MailSessionKey{Flow: "filler"}, time.Unix(100, 0))
			require.NotNil(t, fillerSession)
			filler := store.ReserveMetadata(fillerSession, limit-int(store.Stats().RetainedBytes))
			require.NotNil(t, filler)
			require.EqualValues(t, limit, store.Stats().RetainedBytes)
			select {
			case first.reader.steps <- smtpBudgetReadStep{text: growth}:
			case <-time.After(5 * time.Second):
				t.Fatal("live parser did not accept refused-growth input")
			}
			select {
			case result := <-first.done:
				require.Equal(t, smtpRunFailed, result)
			case <-time.After(5 * time.Second):
				t.Fatal("aggregate exhaustion did not stop the parser")
			}
			require.Zero(t, q1.bytes.Load(), "refused parser releases all of its derived state")
			require.Equal(t, siblingBytes, q2.bytes.Load(), "refusal cannot evict another live worker")
			require.Empty(t, first.handler.completed(), "incomplete/refused DATA cannot publish message metadata")
			require.Empty(t, second.handler.completed())
			filler.Release()
			store.End(fillerSession)
			require.Equal(t, smtpRunEOF, second.finish(t, false))
			require.Zero(t, q2.bytes.Load())
			store.End(s1)
			store.End(s2)
			store.WorkerDone(s1)
			store.WorkerDone(s2)
			require.Zero(t, store.Stats().RetainedMetadataBytes)
			require.Zero(t, store.Stats().RetainedBytes)
			require.Zero(t, store.Stats().ActiveBuffers)
		})
	}
}

func TestSMTPParserBudgetIncompleteDataReleasesOnEOFAndCancellation(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		t.Run(map[bool]string{false: "eof", true: "cancel"}[cancel], func(t *testing.T) {
			store := mailStore(t, MailBufferConfig{})
			worker := newSMTPBudgetWorker(t)
			quota, session := smtpBudgetBind(t, worker, store, "terminal")
			worker.start(t)
			worker.step(t, "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\nSubject: retained\r\n folded\r\n\r\nbody without terminator\r\n")
			require.Positive(t, quota.bytes.Load())
			store.End(session)
			require.Equal(t, 1, store.Stats().ActiveBuffers, "parser ownership pins terminal session")
			result := worker.finish(t, cancel)
			if cancel {
				require.Equal(t, smtpRunCanceled, result)
			} else {
				require.Equal(t, smtpRunEOF, result)
			}
			require.Empty(t, worker.handler.completed())
			require.Zero(t, quota.bytes.Load())
			store.WorkerDone(session)
			require.Zero(t, store.Stats().RetainedBytes)
			require.Zero(t, store.Stats().ActiveBuffers)
		})
	}
}

type smtpBudgetNativeProvider struct {
	processorMailForwarder
	loss chan string
}

func (p *smtpBudgetNativeProvider) RecordEmailLoss(reason string, n uint64) {
	p.losses.Add(n)
	p.loss <- reason
}

func TestNativeSMTPParserBudgetRefusesPreviewBeforePublication(t *testing.T) {
	provider := &smtpBudgetNativeProvider{
		processorMailForwarder: processorMailForwarder{results: make(chan processorMailResult, 32)},
		loss:                   make(chan string, 32),
	}
	clock := &processorMailClock{now: time.Unix(100, 0)}
	p, err := newEmailPacketProcessor(context.Background(), provider, nil, SMTPStreamFactoryConfig{
		CaptureBody: true, MaxBodySize: 64 << 10,
		HunterBuffer: MailBufferConfig{MaxContentBytes: 96 << 10},
	}, clock)
	require.NoError(t, err)
	t.Cleanup(p.Close)
	scope := mailScope(t, "native-parser-budget")
	var sourceSequence uint64
	process := func(info capture.PacketInfo) {
		info.SourceSequence = sourceSequence
		sourceSequence++
		p.ProcessPacket(info)
	}
	process(processorMailPacket(t, scope, 100, true, "", clock.Now()))
	p.generationsMu.Lock()
	var generation *hunterMailGeneration
	for _, g := range p.generations {
		generation = g
	}
	p.generationsMu.Unlock()
	require.NotNil(t, generation)
	// Block the ordinary command handoff while queueing both directions and
	// their FINs. Native framing only keeps short lines/coalesced ranges. The
	// body preview and tracked reader input share the content envelope. Give
	// queued input room so this fixture reaches the parser's preview reservation.
	generation.publication.Lock()
	locked := true
	defer func() {
		if locked {
			generation.publication.Unlock()
		}
	}()
	commands := "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n"
	replies := "250 sender\r\n250 recipient\r\n354 continue\r\n"
	body := "Subject: selected\r\n\r\n" + strings.Repeat("body preview must be owned\r\n", 2000) + ".\r\n"
	process(processorMailPacket(t, scope, 101, false, commands, clock.Now()))
	process(processorMailDirectionalPacket(t, scope, 40100, false, true, replies, clock.Now()))
	process(processorMailPacket(t, scope, 101+uint32(len(commands)), false, body, clock.Now()))
	generation.smtp.mu.Lock()
	protocolFailed := generation.smtp.protocolFailed
	nativeBytes := generation.smtp.controlBytesLocked()
	generation.smtp.mu.Unlock()
	require.False(t, protocolFailed, "native framing accepted the short body lines")
	require.Less(t, nativeBytes, 96<<10, "observer ownership is below the content limit")
	process(parserOutcomeFIN(t, processorMailPacket(t, scope, 101+uint32(len(commands)+len(body)), false, "", clock.Now())))
	process(parserOutcomeFIN(t, processorMailDirectionalPacket(t, scope, 40100+uint32(len(replies)), false, true, "", clock.Now())))
	require.Zero(t, p.GetBufferStats().AbortedSessions)
	generation.publication.Unlock()
	locked = false
	select {
	case reason := <-provider.loss:
		require.Equal(t, "parser_end", reason, "native parser content reservation must own this failure")
	case <-time.After(5 * time.Second):
		t.Fatalf("native parser did not report configured content exhaustion: stats=%+v results=%d", p.GetBufferStats(), len(provider.results))
	}
	p.Close()
	require.Empty(t, provider.results, "refused preview must not publish selected metadata or originals")
	stats := p.GetBufferStats()
	require.EqualValues(t, 1, stats.AbortedSessions)
	require.Zero(t, stats.RetainedBytes)
	require.Zero(t, stats.RetainedMetadataBytes)
	require.Zero(t, stats.RetainedSelectionBytes)
	require.Zero(t, stats.InFlightPackets)
	require.Zero(t, stats.ActiveBuffers)
}

type smtpBudgetNativeFactory struct {
	ctx     context.Context
	quota   *smtpBudgetQuota
	handler *ownedSMTPHandler
	reader  *capture.TCPStreamReader
	done    chan smtpRunResult
}

func (f *smtpBudgetNativeFactory) New(net, transport gopacket.Flow, _ *layers.TCP, _ reassembly.AssemblerContext) reassembly.Stream {
	return capture.NewTCPStreamConnection(func(connection *capture.TCPStreamConnection, direction reassembly.TCPFlowDirection) bool {
		f.reader = connection.NewHalf(direction)
		stream := createSMTPStream(f.reader, f.ctx, &smtpStreamFactory{handler: f.handler, captureBody: true, maxBodySize: 4096}, net, transport, false, "native-budget-fence")
		stream.retention = newSMTPParserRetention(f.quota)
		if stream.retention == nil {
			return false
		}
		go func() { f.done <- stream.run() }()
		return true
	})
}

func TestSMTPParserBudgetNativeConflictKeepsAdmittedStateUntilWorkerReturns(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	session := store.Open(MailSessionKey{Flow: "native-conflict"}, time.Unix(100, 0))
	require.NotNil(t, session)
	reservation := store.ReserveMetadata(session, 0)
	require.NotNil(t, reservation)
	require.True(t, store.WorkerStart(session))
	quota := &smtpBudgetQuota{MailMetadataReservation: reservation}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handler := &ownedSMTPHandler{blockCommand: "DATA", entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	unblock := func() { release.Do(func() { close(handler.release) }) }
	defer unblock()
	factory := &smtpBudgetNativeFactory{ctx: ctx, quota: quota, handler: handler, done: make(chan smtpRunResult, 1)}
	assembler := capture.NewTCPAssembler(factory)
	defer assembler.FlushAll()
	network := gopacket.NewFlow(layers.EndpointIPv4, []byte{10, 0, 0, 1}, []byte{10, 0, 0, 2})
	feed := func(seq uint32, syn bool, text string) {
		tcp := &layers.TCP{SrcPort: 40000, DstPort: 25, Seq: seq, SYN: syn, BaseLayer: layers.BaseLayer{Payload: []byte(text)}}
		tcp.SetInternalPortsForTesting()
		assembler.Assemble(network, tcp, time.Unix(100, 0))
	}
	message := "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\nSubject: pending\r\n\r\nbody\r\n.\r\n"
	feed(100, true, message)
	select {
	case <-handler.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("native parser did not reach admitted DATA callback")
	}
	held := quota.bytes.Load()
	require.Greater(t, held, int64(smtpParserStartupBytes), "live envelope/header and callback scratch stay charged")
	feed(uint32(101+strings.Index(message, "body")), false, "X")
	require.True(t, factory.reader.IntegrityFailed())
	store.Abort(session, "integrity")
	store.End(session)
	require.Equal(t, held, quota.bytes.Load(), "a fence cannot release state still held by an admitted callback")
	unblock()
	select {
	case result := <-factory.done:
		require.Equal(t, smtpRunFenced, result)
	case <-time.After(5 * time.Second):
		t.Fatal("fenced native parser did not return")
	}
	require.Empty(t, handler.completed())
	require.Zero(t, quota.bytes.Load())
	store.WorkerDone(session)
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
	require.Zero(t, store.Stats().ActiveBuffers)
}

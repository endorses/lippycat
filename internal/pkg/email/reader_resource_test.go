//go:build cli || all

package email

import (
	"context"
	"math"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestMailReaderReservationBoundaryAndDetachedPin(t *testing.T) {
	bound := mailReaderSessionBytes + uint64(unsafe.Sizeof(mailReaderQuota{})) + 10
	o, err := newMailReaderOwner(ReaderResourceConfig{MaxSessions: 1, MaxBytes: bound, MaxSessionBytes: bound})
	require.NoError(t, err)
	s := o.open()
	require.NotNil(t, s)
	quota := s.quota(true)
	require.NotNil(t, quota)
	s.constructed()
	require.True(t, quota.Grow(10))
	require.Equal(t, bound, o.snapshot().RetainedBytes)
	require.False(t, quota.Grow(1))
	require.Nil(t, o.open())
	s.end()
	require.Equal(t, 1, o.snapshot().ActiveSessions, "EOF cannot release a detached reservation")
	require.Equal(t, bound, o.snapshot().RetainedBytes)
	quota.Release()
	quota.Release()
	require.Zero(t, o.snapshot().ActiveSessions)
	require.Zero(t, o.snapshot().RetainedBytes)
	next := o.open()
	require.NotNil(t, next)
	next.constructed()
	next.end()
	o.stats.SessionLimitRefusals = math.MaxUint64
	last := o.open()
	require.NotNil(t, last)
	last.constructed()
	require.Nil(t, o.open())
	require.True(t, o.snapshot().Saturated)
	o.close()
	require.Zero(t, o.snapshot().RetainedBytes)
}

func readerMulti(t *testing.T, handler EmailMessageHandler, resources ReaderResourceConfig) *MultiProtocolFactory {
	t.Helper()
	f, err := NewMultiProtocolFactoryChecked(context.Background(), handler, MultiProtocolFactoryConfig{ReaderResources: resources, MaxGoroutines: 8, SMTPPorts: map[uint16]bool{25: true}, IMAPPorts: map[uint16]bool{143: true}, POP3Ports: map[uint16]bool{110: true}, CaptureBody: true, MaxBodySize: 4096})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.Shutdown()) })
	return f
}

func startupReaderBytes(t *testing.T, port layers.TCPPort) uint64 {
	t.Helper()
	f := readerMulti(t, nil, ReaderResourceConfig{})
	tcp := lifecycleEmailTCP(12345, port, 100, true, "")
	stream := f.New(lifecycleEmailNet, tcp.TransportFlow(), tcp, nil)
	require.NotNil(t, stream)
	bytes := f.ReaderStats().RetainedBytes
	stream.ReassemblyComplete(nil)
	require.Eventually(t, func() bool { return f.ReaderStats().RetainedBytes == 0 }, time.Second, time.Millisecond)
	return bytes
}

func TestMailReaderMultiSharesSessionAndAggregateBudgets(t *testing.T) {
	smtpBytes := startupReaderBytes(t, 25)
	imapBytes := startupReaderBytes(t, 143)
	f := readerMulti(t, nil, ReaderResourceConfig{MaxSessions: 2, MaxBytes: smtpBytes + imapBytes - 1})
	tcp := lifecycleEmailTCP(12345, 25, 100, true, "")
	first := f.New(lifecycleEmailNet, tcp.TransportFlow(), tcp, nil)
	require.NotNil(t, first)
	tcp = lifecycleEmailTCP(12346, 143, 100, true, "")
	require.Nil(t, f.New(lifecycleEmailNet, tcp.TransportFlow(), tcp, nil))
	require.Equal(t, 1, f.ReaderStats().ActiveSessions)
	require.Equal(t, smtpBytes, f.ReaderStats().RetainedBytes, "refusing IMAP preserves admitted SMTP")
	require.Positive(t, f.ReaderStats().AggregateLimitRefusals)
	require.LessOrEqual(t, f.ReaderStats().PeakRetainedBytes, smtpBytes+imapBytes-1)
	first.ReassemblyComplete(nil)
	require.Eventually(t, func() bool { return f.ReaderStats().RetainedBytes == 0 }, time.Second, time.Millisecond)
	tcp = lifecycleEmailTCP(12347, 110, 100, true, "")
	next := f.New(lifecycleEmailNet, tcp.TransportFlow(), tcp, nil)
	require.NotNil(t, next)
	next.ReassemblyComplete(nil)
}

func TestMailReaderHandoffRetainsBytesThroughEOFAndReleases(t *testing.T) {
	h := &mailReaderHandler{messages: make(chan lifecycleEmailMessage, 8), block: "A1 NOOP", entered: make(chan struct{}), release: make(chan struct{})}
	f := readerMulti(t, h, ReaderResourceConfig{MaxSessions: 1})
	release := sync.OnceFunc(func() { close(h.release) })
	t.Cleanup(release)
	a := capture.NewTCPAssembler(f)
	defer a.FlushAll()
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 143, 100, true, "A1 NOOP\r\n"), time.Unix(100, 0))
	select {
	case <-h.entered:
	case <-time.After(time.Second):
		t.Fatal("parser did not enter handoff")
	}
	held := f.ReaderStats()
	require.Positive(t, held.RetainedBytes)
	a.FlushAll()
	require.Equal(t, 1, f.ReaderStats().ActiveSessions)
	tcp := lifecycleEmailTCP(12346, 110, 100, true, "")
	require.Nil(t, f.New(lifecycleEmailNet, tcp.TransportFlow(), tcp, nil))
	require.EqualValues(t, 1, f.ReaderStats().SessionLimitRefusals)
	release()
	require.Eventually(t, func() bool { return f.ReaderStats().ActiveSessions == 0 }, time.Second, time.Millisecond)
	require.Zero(t, f.ReaderStats().RetainedBytes)
	require.NoError(t, f.Shutdown())
	require.Zero(t, f.ReaderStats().RetainedBytes)
}

func TestMailReaderLargeLiteralQuotaFailsWithoutCompletion(t *testing.T) {
	h := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 8)}
	f := readerMulti(t, h, ReaderResourceConfig{MaxSessionBytes: 32 << 10})
	a := capture.NewTCPAssembler(f)
	defer a.FlushAll()
	a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(143, 12345, 100, true, ""), time.Unix(100, 0))
	require.Equal(t, 1, f.ReaderStats().ActiveSessions)
	require.EqualValues(t, 1, f.GetActiveGoroutines(), "reader startup must succeed before literal precharge")
	a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(143, 12345, 101, false, "* 1 FETCH (BODY[] {8192}\r\n"), time.Unix(100, 0))
	require.Eventually(t, func() bool { return f.GetActiveGoroutines() == 0 }, time.Second, time.Millisecond)
	require.Positive(t, f.ReaderStats().SessionByteLimitRefusals)
	require.EqualValues(t, 1, f.ReaderStats().ParserFailures, "declared literal reservation refuses before content is available")
	a.FlushAll()
	require.NoError(t, f.Shutdown())
	require.Empty(t, h.messages, "unreserved literal cannot publish headers or completed content")
	require.Zero(t, f.ReaderStats().RetainedBytes)
}

func TestMailReaderMultiSessionLimitSpansAllProtocols(t *testing.T) {
	f := readerMulti(t, nil, ReaderResourceConfig{MaxSessions: 2})
	for i, port := range []layers.TCPPort{25, 143, 110} {
		tcp := lifecycleEmailTCP(layers.TCPPort(12345+i), port, 100, true, "")
		stream := f.New(lifecycleEmailNet, tcp.TransportFlow(), tcp, nil)
		if i < 2 {
			require.NotNil(t, stream)
		} else {
			require.Nil(t, stream)
		}
	}
	require.Equal(t, 2, f.ReaderStats().ActiveSessions)
	require.EqualValues(t, 1, f.ReaderStats().SessionLimitRefusals)
	require.NoError(t, f.Shutdown())
	require.Zero(t, f.ReaderStats().RetainedBytes)
}

func TestMailReaderQueueRefusalPreservesAdmittedHandoffUntilRelease(t *testing.T) {
	h := &mailReaderHandler{messages: make(chan lifecycleEmailMessage, 8), block: "A1 NOOP", entered: make(chan struct{}), release: make(chan struct{})}
	const limit = 32 << 10
	f := readerMulti(t, h, ReaderResourceConfig{MaxSessionBytes: limit})
	release := sync.OnceFunc(func() { close(h.release) })
	t.Cleanup(release)
	a := capture.NewTCPAssembler(f)
	defer a.FlushAll()
	first := "A1 NOOP\r\n"
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 143, 100, true, first), time.Unix(100, 0))
	select {
	case <-h.entered:
	case <-time.After(time.Second):
		t.Fatal("parser did not enter handoff")
	}
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 143, uint32(101+len(first)), false, strings.Repeat("X", limit)+"\r\nA2 NOOP\r\n"), time.Unix(100, 0))
	require.Positive(t, f.ReaderStats().SessionByteLimitRefusals)
	require.LessOrEqual(t, f.ReaderStats().PeakRetainedBytes, uint64(limit))
	require.Equal(t, 1, f.ReaderStats().ActiveSessions)
	a.FlushAll()
	release()
	require.Eventually(t, func() bool { return f.ReaderStats().ActiveSessions == 0 }, time.Second, time.Millisecond)
	require.Zero(t, f.ReaderStats().RetainedBytes)
	require.Len(t, h.messages, 1, "no parser output can cross the refused queue generation")
}

package logstream

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

type counterLogHandler struct{ handle func(slog.Record) }

func (h counterLogHandler) Enabled(context.Context, slog.Level) bool      { return true }
func (h counterLogHandler) Handle(_ context.Context, r slog.Record) error { h.handle(r); return nil }
func (h counterLogHandler) WithAttrs([]slog.Attr) slog.Handler            { return h }
func (h counterLogHandler) WithGroup(string) slog.Handler                 { return h }

func qualifiedSink(t *testing.T) *Sink {
	t.Helper()
	s, err := New(Config{Directory: t.TempDir(), Format: FormatJSON, QueueSize: 1, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	require.NoError(t, err)
	return s
}

func TestSinkCounterActualWriteFormatRotationAndAsyncHook(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "dns.log"), []byte("#separator \\x09\nold\n"), 0o640))
	hookEntered, releaseHook, hookAccounted := make(chan Stats, 1), make(chan struct{}), make(chan struct{})
	var releaseOnce, accountOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseHook) }) }
	defer release()
	var s *Sink
	logger := slog.New(counterLogHandler{handle: func(r slog.Record) {
		// Stats must be callable from logging too; no diagnostic lock spans it.
		if r.Message == "structured log post-rotate hook failed" {
			_ = s.Stats()
			accountOnce.Do(func() { close(hookAccounted) })
		}
	}})
	var err error
	s, err = New(Config{Directory: dir, Format: FormatJSON, QueueSize: 2, Logger: logger, PostRotate: func(context.Context, string) error {
		hookEntered <- s.Stats()
		<-releaseHook
		return errors.New("hook refused")
	}})
	require.NoError(t, err)
	epoch := s.Stats().CounterEpoch
	require.NotEmpty(t, epoch)
	require.NoError(t, s.Register(events.KindDNS, "dns", func(events.Event) (Record, bool, error) {
		require.Equal(t, epoch, s.Stats().CounterEpoch)
		return dnsRecord(t), true, nil
	}))
	require.NoError(t, s.Start(t.Context()))
	t.Cleanup(func() { require.NoError(t, s.Close(context.Background())) })
	require.NoError(t, s.HandleEvent(t.Context(), events.NewDNSEvent(events.Envelope{})))
	require.NoError(t, s.Flush(t.Context()))
	select {
	case snap := <-hookEntered:
		require.Equal(t, epoch, snap.CounterEpoch)
		require.EqualValues(t, 1, snap.Rotations)
	case <-time.After(5 * time.Second):
		t.Fatal("actual format-change hook did not start")
	}
	snap := s.Stats()
	require.EqualValues(t, 1, snap.Enqueued)
	require.EqualValues(t, 1, snap.Written)
	require.EqualValues(t, 1, snap.Rotations)
	require.Zero(t, snap.Errors)
	require.Zero(t, snap.Dropped)
	require.False(t, snap.CountersSaturated)
	require.Zero(t, s.QueueDepth())
	require.Equal(t, 2, s.QueueCapacity())
	// Existing asynchronous hook ownership is unchanged: Close joins writers,
	// while an admitted hook may finish and record its error afterwards.
	require.NoError(t, s.Close(t.Context()))
	release()
	select {
	case <-hookAccounted:
	case <-time.After(5 * time.Second):
		t.Fatal("hook completion was not accounted")
	}
	require.EqualValues(t, 1, s.Stats().Errors)
	require.Equal(t, epoch, s.Stats().CounterEpoch)
	require.Error(t, s.HandleEvent(t.Context(), events.NewDNSEvent(events.Envelope{})))
	require.EqualValues(t, 1, s.Stats().Enqueued)
	require.NotEqual(t, epoch, qualifiedSink(t).Stats().CounterEpoch)
}

type blockingCounterEncoder struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (*blockingCounterEncoder) Open(time.Time) error { return nil }
func (e *blockingCounterEncoder) Encode(Record) error {
	e.once.Do(func() { close(e.entered); <-e.release })
	return nil
}
func (*blockingCounterEncoder) Close(time.Time) error { return nil }
func (*blockingCounterEncoder) Flush() error          { return nil }

func TestSinkCounterActualQueueRefusalAndWriterDrain(t *testing.T) {
	s := qualifiedSink(t)
	require.NoError(t, s.Register(events.KindDNS, "dns", func(events.Event) (Record, bool, error) { return dnsRecord(t), true, nil }))
	require.NoError(t, s.Start(t.Context()))
	f, err := os.Create(filepath.Join(s.cfg.Directory, "dns.log"))
	require.NoError(t, err)
	enc := &blockingCounterEncoder{entered: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(enc.release) }) }
	t.Cleanup(func() { release(); require.NoError(t, s.Close(context.Background())) })
	w := &streamWriter{name: "dns", sink: s, queue: make(chan item, 1), file: f, enc: enc}
	s.streams["dns"] = w
	s.wg.Add(1)
	go w.run()
	ev := events.NewDNSEvent(events.Envelope{})
	require.NoError(t, s.HandleEvent(t.Context(), ev))
	select {
	case <-enc.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not take first record")
	}
	require.NoError(t, s.HandleEvent(t.Context(), ev))
	require.NoError(t, s.HandleEvent(t.Context(), ev))
	before := s.Stats()
	require.EqualValues(t, 2, before.Enqueued)
	require.EqualValues(t, 1, before.Dropped)
	require.Zero(t, before.Written)
	require.Equal(t, 1, s.QueueDepth())
	require.Equal(t, 1, s.QueueCapacity())
	dropped, saturated := w.dropSnapshot()
	require.EqualValues(t, 1, dropped)
	require.False(t, saturated)
	release()
	require.NoError(t, s.Flush(t.Context()))
	require.NoError(t, s.Close(t.Context()))
	after := s.Stats()
	require.Equal(t, before.CounterEpoch, after.CounterEpoch)
	require.EqualValues(t, 2, after.Written)
	require.Equal(t, before.Dropped, after.Dropped)
	require.Zero(t, after.Errors)
}

func TestSinkCounterActualWriteError(t *testing.T) {
	s := qualifiedSink(t)
	require.NoError(t, os.WriteFile(filepath.Join(s.cfg.Directory, "dns.log"), []byte("unrecognized\n"), 0o640))
	require.NoError(t, s.Register(events.KindDNS, "dns", func(events.Event) (Record, bool, error) { return dnsRecord(t), true, nil }))
	require.NoError(t, s.Start(t.Context()))
	t.Cleanup(func() { require.NoError(t, s.Close(context.Background())) })
	require.NoError(t, s.HandleEvent(t.Context(), events.NewDNSEvent(events.Envelope{})))
	require.NoError(t, s.Flush(t.Context()))
	snap := s.Stats()
	require.EqualValues(t, 1, snap.Enqueued)
	require.EqualValues(t, 1, snap.Errors)
	require.Zero(t, snap.Written)
	require.Zero(t, snap.Rotations)
	content, err := os.ReadFile(filepath.Join(s.cfg.Directory, "dns.log"))
	require.NoError(t, err)
	require.Equal(t, "unrecognized\n", string(content))
}

func TestSinkCounterSaturatedWarningRunsOutsideBarrier(t *testing.T) {
	s := qualifiedSink(t)
	s.cfg.WarningInterval = time.Millisecond
	warnings := make(chan bool, 1)
	s.cfg.Logger = slog.New(counterLogHandler{handle: func(r slog.Record) {
		if r.Message != "structured log records dropped" {
			return
		}
		// A logger may inspect diagnostics; the warning sample is detached.
		_ = s.Stats()
		var saturated bool
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "counters_saturated" {
				saturated = a.Value.Bool()
			}
			return true
		})
		select {
		case warnings <- saturated:
		default:
		}
	}})
	require.NoError(t, s.Start(t.Context()))
	w := &streamWriter{name: "dns", sink: s, queue: make(chan item, 1)}
	s.streams["dns"] = w
	w.dropped.Store(math.MaxUint64)
	s.recordDrop(w)
	s.wg.Add(1)
	go w.run()
	t.Cleanup(func() { require.NoError(t, s.Close(context.Background())) })
	select {
	case saturated := <-warnings:
		require.True(t, saturated)
	case <-time.After(5 * time.Second):
		t.Fatal("saturated warning was not published")
	}
	require.EqualValues(t, 1, s.Stats().Dropped)
	require.True(t, s.Stats().CountersSaturated)
}

func TestSinkCounterEveryMaximumAndStickyOverflow(t *testing.T) {
	for _, name := range []string{"Enqueued", "Written", "Dropped", "Errors", "Rotations"} {
		t.Run(name, func(t *testing.T) {
			s := qualifiedSink(t)
			fields := map[string]*atomic.Uint64{"Enqueued": &s.enqueued, "Written": &s.written, "Dropped": &s.dropped, "Errors": &s.failures, "Rotations": &s.rotations}
			value := fields[name]
			s.addCounter(value, math.MaxUint64)
			require.False(t, s.Stats().CountersSaturated)
			s.addCounter(value, 0)
			require.False(t, s.Stats().CountersSaturated)
			s.addCounter(value, 1)
			s.addCounter(value, 0)
			require.Equal(t, uint64(math.MaxUint64), value.Load())
			require.True(t, s.Stats().CountersSaturated)
		})
	}
	s := qualifiedSink(t)
	w := &streamWriter{sink: s}
	w.dropped.Store(math.MaxUint64)
	require.False(t, s.Stats().CountersSaturated)
	s.recordDrop(w)
	dropped, saturated := w.dropSnapshot()
	require.Equal(t, uint64(math.MaxUint64), dropped)
	require.True(t, saturated)
	require.True(t, s.Stats().CountersSaturated)
	require.EqualValues(t, 1, s.Stats().Dropped)
}

func TestSinkCounterPassiveNilLiteralDetachedAndConcurrentReads(t *testing.T) {
	var absent *Sink
	require.Equal(t, Stats{}, absent.Stats())
	var literal Sink
	require.Equal(t, Stats{}, literal.Stats())
	literal.addCounter(&literal.written, 1)
	require.Empty(t, literal.Stats().CounterEpoch)
	s := qualifiedSink(t)
	epoch := s.Stats().CounterEpoch
	s.addCounter(&s.written, math.MaxUint64)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				s.addCounter(&s.written, 1)
				s.addCounter(&s.enqueued, 1)
				snap := s.Stats()
				if snap.CounterEpoch != epoch || !snap.CountersSaturated || snap.Written != math.MaxUint64 {
					t.Errorf("incoherent snapshot: %+v", snap)
					return
				}
			}
		}()
	}
	wg.Wait()
	snap := s.Stats()
	require.EqualValues(t, 800, snap.Enqueued)
	snap.CounterEpoch = "changed"
	snap.CountersSaturated = false
	require.NotEqual(t, snap, s.Stats())
}

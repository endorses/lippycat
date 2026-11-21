//go:build linux

package admissionintegration

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/endorses/lippycat/internal/pkg/admissiontelemetry"
	"github.com/endorses/lippycat/internal/pkg/capture/ebpfadmission"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
)

func evidenceCounterSession(t *testing.T, capacity int) *Session {
	t.Helper()
	cfg := mediaadmission.DefaultConfig()
	cfg.Enabled, cfg.Mode, cfg.ShadowEvidenceCapacity = true, mediaadmission.ModeShadow, capacity
	s := &Session{Config: cfg, telemetry: &sessionTelemetry{
		evidence:    mediaadmission.EvidenceStats{Capacity: capacity, SampleEvery: cfg.ShadowSampleEvery},
		diagnostics: mediaadmission.NewDiagnostics(cfg.OwnerCapacity, cfg.MissingMediaInterval),
		correlator:  mediaadmission.NewSampledShadowCorrelator(capacity, cfg.OwnerCapacity, uint64(cfg.PendingTTL), cfg.ShadowSampleEvery),
		clock:       newSessionClock(),
	}}
	s.telemetry.initializeEvidenceReaderCounters()
	return s
}

func evidenceDecision(t *testing.T, generation uint64) []byte {
	t.Helper()
	raw := make([]byte, 344)
	now := newSessionClock().now()
	require.NotZero(t, now)
	binary.NativeEndian.PutUint64(raw, now)
	binary.NativeEndian.PutUint64(raw[8:], generation)
	binary.NativeEndian.PutUint32(raw[20:], 9)
	binary.NativeEndian.PutUint32(raw[24:], 4)
	binary.NativeEndian.PutUint32(raw[80:], 4)
	copy(raw[84:], []byte{1, 2, 3, byte(generation)})
	binary.NativeEndian.PutUint32(raw[340:], 1)
	return raw
}

func TestEvidenceCountersActualRecordRetentionProjectionAndClose(t *testing.T) {
	s := evidenceCounterSession(t, 2)
	epoch := s.Status().Evidence.CounterEpoch
	require.NotEmpty(t, epoch)
	for generation := uint64(1); generation <= 3; generation++ {
		raw := evidenceDecision(t, generation)
		s.telemetry.handleEvidenceRecord(raw, s.Config.ShadowEvidenceCapacity)
		raw[84] = 99 // Retained samples must not borrow the ring record backing.
	}
	before := s.Status()
	require.EqualValues(t, 3, before.Evidence.Received)
	require.EqualValues(t, 1, before.Evidence.Overwritten)
	require.Equal(t, 2, before.Evidence.Retained)
	require.Equal(t, 2, before.Evidence.Capacity)
	require.EqualValues(t, 1, before.Evidence.SampleEvery)
	require.True(t, before.Evidence.Incomplete)
	require.False(t, before.Evidence.CountersSaturated)
	samples := s.ShadowEvidence()
	require.Len(t, samples, 2)
	require.EqualValues(t, 2, samples[0].Generation)
	require.EqualValues(t, 3, samples[1].Generation)
	for _, sample := range samples {
		require.Zero(t, sample.IdentityLength)
		require.Equal(t, [256]byte{}, sample.Identity)
	}
	samples[0].Generation = 99
	require.EqualValues(t, 2, s.ShadowEvidence()[0].Generation)
	s.telemetry.handleEvidenceRecord([]byte("malformed"), 2)
	s.telemetry.handleEvidenceReadError(errors.New("synthetic ring failure"))
	status := s.Status()
	wire := admissiontelemetry.ToProto(status)
	require.NotNil(t, wire.EvidenceCounters)
	require.EqualValues(t, 1, wire.EvidenceCounters.Version)
	require.Equal(t, epoch, wire.EvidenceCounters.CounterEpoch)
	require.False(t, wire.EvidenceCounters.CountersSaturated)
	require.EqualValues(t, 3, wire.EvidenceReceived)
	require.EqualValues(t, 1, wire.EvidenceOverwritten)
	require.EqualValues(t, 1, wire.EvidenceMalformed)
	require.EqualValues(t, 1, wire.EvidenceReadErrors)
	require.Zero(t, wire.EvidenceKernelLost)
	require.Zero(t, wire.EvidenceClockReadErrors)
	// Simulate the reader's already-established close ownership, not a fake
	// decision source: Session.Close must retain this owner's final counters.
	s.telemetry.done = make(chan struct{})
	stop := sync.OnceFunc(func() { close(s.telemetry.done) })
	s.telemetry.stop = func() error { stop(); return nil }
	require.NoError(t, s.Close())
	require.NoError(t, s.Close())
	require.Equal(t, status.Evidence, s.Status().Evidence)
	wire.EvidenceCounters.CounterEpoch = "changed"
	require.Equal(t, epoch, admissiontelemetry.ToProto(s.Status()).EvidenceCounters.CounterEpoch)
	require.NotEqual(t, epoch, evidenceCounterSession(t, 2).Status().Evidence.CounterEpoch)
}

func TestEvidenceCountersActualFourBoundariesAtMaximum(t *testing.T) {
	for _, tt := range []struct {
		name    string
		field   func(*mediaadmission.EvidenceStats) *uint64
		trigger func(*testing.T, *Session, uint64)
	}{
		{"received", func(s *mediaadmission.EvidenceStats) *uint64 { return &s.Received }, func(t *testing.T, s *Session, n uint64) { s.telemetry.handleEvidenceRecord(evidenceDecision(t, n), 2) }},
		{"overwritten", func(s *mediaadmission.EvidenceStats) *uint64 { return &s.Overwritten }, func(t *testing.T, s *Session, n uint64) { s.telemetry.handleEvidenceRecord(evidenceDecision(t, n), 1) }},
		{"malformed", func(s *mediaadmission.EvidenceStats) *uint64 { return &s.Malformed }, func(_ *testing.T, s *Session, _ uint64) { s.telemetry.handleEvidenceRecord([]byte{1}, 2) }},
		{"read errors", func(s *mediaadmission.EvidenceStats) *uint64 { return &s.ReadErrors }, func(_ *testing.T, s *Session, _ uint64) {
			s.telemetry.handleEvidenceReadError(errors.New("ring failure"))
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			capacity := 2
			if tt.name == "overwritten" {
				capacity = 1
			}
			s := evidenceCounterSession(t, capacity)
			if tt.name == "overwritten" {
				s.telemetry.handleEvidenceRecord(evidenceDecision(t, 0), capacity)
			}
			epoch := s.Status().Evidence.CounterEpoch
			s.telemetry.mu.Lock()
			*tt.field(&s.telemetry.evidence) = math.MaxUint64 - 1
			s.telemetry.mu.Unlock()
			for n := uint64(1); n <= 2; n++ {
				tt.trigger(t, s, n)
				got := s.Status().Evidence
				require.Equal(t, uint64(math.MaxUint64), *tt.field(&got))
				require.Equal(t, n == 2, got.CountersSaturated)
				require.Equal(t, epoch, got.CounterEpoch)
				s.telemetry.mu.Lock()
				s.telemetry.addEvidenceCounter(tt.field(&s.telemetry.evidence), 0)
				s.telemetry.mu.Unlock()
				require.Equal(t, n == 2, s.Status().Evidence.CountersSaturated)
			}
			require.LessOrEqual(t, s.Status().Evidence.Retained, capacity)
			require.Equal(t, capacity, s.Status().Evidence.Capacity)
			require.Zero(t, s.Status().Evidence.KernelLost)
			require.Zero(t, s.Status().Evidence.ClockReadErrors)
		})
	}
}

func TestEvidenceCountersAbsentFailedEnforcementAndClosedReaders(t *testing.T) {
	var absent *Session
	require.Empty(t, absent.Status().Evidence.CounterEpoch)
	literal := &Session{telemetry: &sessionTelemetry{diagnostics: mediaadmission.NewDiagnostics(1, time.Second)}}
	require.Empty(t, literal.Status().Evidence.CounterEpoch)
	cfg := mediaadmission.DefaultConfig()
	cfg.Enabled, cfg.ShadowSampleEvery, cfg.ShadowEvidenceCapacity = true, 7, 2
	s := &Session{Config: cfg}
	require.NoError(t, s.initTelemetry(t.Context(), &ebpfadmission.Backend{}))
	require.Empty(t, s.Status().Evidence.CounterEpoch, "enforcement has no decision reader")
	require.EqualValues(t, 7, s.Status().Evidence.SampleEvery)
	require.Equal(t, 2, s.Status().Evidence.Capacity)
	cfg.Mode = mediaadmission.ModeShadow
	failed := &Session{Config: cfg}
	require.ErrorIs(t, failed.initTelemetry(t.Context(), &ebpfadmission.Backend{}), mediaadmission.ErrClosed)
	require.Empty(t, failed.Status().Evidence.CounterEpoch, "failed reader setup cannot qualify measured zero")
	active := evidenceCounterSession(t, 2)
	before := active.Status().Evidence
	active.telemetry.handleEvidenceReadError(nil)
	active.telemetry.handleEvidenceReadError(fmt.Errorf("reader closed: %w", ringbuf.ErrClosed))
	require.Equal(t, before, active.Status().Evidence)
	active.telemetry.initializeEvidenceReaderCounters()
	require.Equal(t, before.CounterEpoch, active.Status().Evidence.CounterEpoch)
}

func TestEvidenceCountersConcurrentPassiveSnapshotAndInvalidation(t *testing.T) {
	s := evidenceCounterSession(t, 2)
	s.telemetry.handleEvidenceRecord(evidenceDecision(t, 1), 2)
	require.Equal(t, 1, s.telemetry.correlator.Snapshot().Pending)
	s.telemetry.mu.Lock()
	s.telemetry.evidence.ReadErrors = math.MaxUint64
	s.telemetry.mu.Unlock()
	_, beforeClock, _ := s.telemetry.clock.snapshot()
	epoch := s.Status().Evidence.CounterEpoch
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				s.telemetry.handleEvidenceReadError(errors.New("ring failure"))
				got := s.Status().Evidence
				if got.CounterEpoch != epoch || !got.CountersSaturated || got.ReadErrors != math.MaxUint64 {
					t.Errorf("incoherent reader snapshot: %+v", got)
					return
				}
			}
		}()
	}
	wg.Wait()
	_, afterClock, _ := s.telemetry.clock.snapshot()
	require.Equal(t, beforeClock, afterClock, "diagnostic overflow cannot mutate clock failure accounting")
	s.telemetry.correlator.Advance(newSessionClock().now() + 2*uint64(s.Config.PendingTTL) + 1)
	require.NotZero(t, s.telemetry.correlator.Snapshot().Incomplete, "real read errors must still invalidate pending correlation")
	copy := s.Status().Evidence
	copy.CounterEpoch = "changed"
	copy.CountersSaturated = false
	require.NotEqual(t, copy, s.Status().Evidence)
}

func TestEvidenceCountersLossPreservesCorrelationInvalidation(t *testing.T) {
	for _, reason := range []string{"closed", "malformed", "read failure"} {
		t.Run(reason, func(t *testing.T) {
			s := evidenceCounterSession(t, 2)
			raw := evidenceDecision(t, 3)
			eventTime := binary.NativeEndian.Uint64(raw)
			owner := mediaadmission.OwnerID{Session: 1, Generation: 1}
			c := s.telemetry.correlator
			c.Selection(owner, 0, eventTime-20)
			c.Expectation(owner, 0, true, true, 1, eventTime-10, 3)
			s.telemetry.handleEvidenceRecord(raw, 2)
			frame := raw[84:88]
			c.Observed(0, frame, newSessionClock().now())
			c.Attributed(owner, 0, frame, newSessionClock().now())
			switch reason {
			case "closed":
				s.telemetry.handleEvidenceReadError(ringbuf.ErrClosed)
			case "malformed":
				s.telemetry.handleEvidenceRecord(nil, 2)
			case "read failure":
				s.telemetry.handleEvidenceReadError(errors.New("ring failure"))
			}
			c.Advance(newSessionClock().now() + 2*uint64(s.Config.PendingTTL) + 1)
			result := c.Snapshot()
			if reason == "closed" {
				require.EqualValues(t, 1, result.Admitted)
				require.Zero(t, result.Incomplete)
			} else {
				require.Zero(t, result.Admitted)
				require.EqualValues(t, 1, result.Incomplete)
			}
			require.Zero(t, result.Pending)
		})
	}
}

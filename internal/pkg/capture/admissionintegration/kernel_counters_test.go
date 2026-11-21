//go:build linux

package admissionintegration

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

type kernelStatusBackend struct{}

func (kernelStatusBackend) PutEndpoint(context.Context, mediaadmission.EndpointKey) error { return nil }
func (kernelStatusBackend) DeleteEndpoint(context.Context, mediaadmission.EndpointKey) error {
	return nil
}
func (kernelStatusBackend) ListEndpoints(context.Context, mediaadmission.DomainID) ([]mediaadmission.EndpointKey, error) {
	return nil, nil
}
func (kernelStatusBackend) SetControl(context.Context, mediaadmission.DomainID, mediaadmission.Control) error {
	return nil
}

func rawKernelSnapshot(epoch string, cells ...mediaadmission.KernelCounterCell) mediaadmission.KernelCounterSnapshot {
	s := mediaadmission.KernelCounterSnapshot{CounterEpoch: epoch, EvidenceLost: cells}
	for _, cell := range cells {
		next, overflow := counterutil.Sum(s.Counters[11], cell.Value)
		s.Counters[11] = next
		s.EvidenceLostSaturated = s.EvidenceLostSaturated || overflow || cell.Overflow != 0
	}
	s.CountersSaturated = s.EvidenceLostSaturated
	return s
}

type kernelCounterReader struct {
	mu        sync.Mutex
	snapshots map[mediaadmission.DomainID]mediaadmission.KernelCounterSnapshot
	errors    map[mediaadmission.DomainID]error
}

func (r *kernelCounterReader) read(domain mediaadmission.DomainID) (mediaadmission.KernelCounterSnapshot, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.snapshots[domain]
	s.EvidenceLost = append([]mediaadmission.KernelCounterCell(nil), s.EvidenceLost...)
	return s, r.errors[domain]
}
func (r *kernelCounterReader) set(domain mediaadmission.DomainID, s mediaadmission.KernelCounterSnapshot) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.snapshots[domain] = s
}
func (r *kernelCounterReader) fail(domain mediaadmission.DomainID, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errors[domain] = err
}

func kernelCounterSession(t *testing.T, domains int) (*Session, *kernelCounterReader, *atomic.Uint64) {
	t.Helper()
	cfg := mediaadmission.DefaultConfig()
	cfg.Enabled, cfg.Mode = true, mediaadmission.ModeShadow
	cfg.PendingTTL = 100 * time.Nanosecond
	cfg.InterfaceDomains = make(map[string]mediaadmission.DomainID)
	for i := 1; i < domains; i++ {
		cfg.InterfaceDomains[fmt.Sprintf("test%d", i)] = mediaadmission.DomainID(i)
	}
	controller, err := mediaadmission.NewController(t.Context(), cfg, kernelStatusBackend{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, controller.Close(context.Background())) })
	r := &kernelCounterReader{snapshots: make(map[mediaadmission.DomainID]mediaadmission.KernelCounterSnapshot), errors: make(map[mediaadmission.DomainID]error)}
	for _, domain := range cfg.Domains() {
		r.set(domain, rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{}))
	}
	now := &atomic.Uint64{}
	now.Store(1000)
	s := &Session{Config: cfg, Controller: controller, telemetry: &sessionTelemetry{
		counters: r.read, diagnostics: mediaadmission.NewDiagnostics(cfg.OwnerCapacity, cfg.MissingMediaInterval),
		correlator: mediaadmission.NewSampledShadowCorrelator(8, 8, uint64(cfg.PendingTTL), 1),
		clock:      newSessionClockWithReader(func(_ int32, ts *unix.Timespec) error { *ts = unix.NsecToTimespec(int64(now.Load())); return nil }),
	}}
	return s, r, now
}

func pendingKernelEvidence(t *testing.T, s *Session, base uint64) {
	t.Helper()
	c := s.telemetry.correlator
	owner := mediaadmission.OwnerID{Session: base, Generation: 1}
	frame := []byte{1, 2, 3, 4, byte(base)}
	c.Selection(owner, 0, base+20)
	c.Expectation(owner, 0, true, true, 1, base+30, 3)
	sample := mediaadmission.ShadowSample{SampleEvery: 1, Domain: 0, Generation: 3, EventMonotonicNS: base + 40, Length: uint32(len(frame)), IdentityLength: uint32(len(frame))}
	copy(sample.Identity[:], frame)
	c.Sample(sample, base+45)
	c.Observed(0, frame, base+46)
	c.Attributed(owner, 0, frame, base+47)
	require.Equal(t, 1, c.Snapshot().Pending)
}

func settleKernelEvidence(t *testing.T, s *Session, now *atomic.Uint64, base uint64, incomplete bool) {
	t.Helper()
	before := s.telemetry.correlator.Snapshot()
	pendingKernelEvidence(t, s, base)
	now.Store(base + 300)
	s.maintainTelemetry()
	after := s.telemetry.correlator.Snapshot()
	require.Zero(t, after.Pending)
	if incomplete {
		require.Equal(t, before.Incomplete+1, after.Incomplete)
		require.Equal(t, before.RejectedAfterPublication, after.RejectedAfterPublication)
	} else {
		require.Equal(t, before.Incomplete, after.Incomplete)
		require.Equal(t, before.RejectedAfterPublication+1, after.RejectedAfterPublication)
	}
}

func TestKernelLossRawVectorsFenceBeforeSettlement(t *testing.T) {
	for _, state := range []string{"first zero", "first nonzero", "unchanged nonzero", "changed", "sum overflow unchanged", "sum overflow additional loss", "per CPU compensation", "domain compensation", "persistent cell overflow", "epoch replacement", "read error", "empty epoch", "empty vector", "bad flag", "flag without maximum", "inconsistent sum", "inconsistent marker", "mismatched domain epoch", "mismatched domain layout"} {
		t.Run(state, func(t *testing.T) {
			s, r, now := kernelCounterSession(t, 2)
			initial := rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{})
			changed := initial
			wantIncomplete := true
			switch state {
			case "first zero":
				wantIncomplete = false
			case "first nonzero":
				changed = rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: 1})
			case "unchanged nonzero":
				initial = rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: 1})
				changed, wantIncomplete = initial, false
			case "changed":
				changed = rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: 1})
			case "sum overflow unchanged", "sum overflow additional loss":
				initial = rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: math.MaxUint64}, mediaadmission.KernelCounterCell{Value: 1})
				changed = rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: math.MaxUint64}, mediaadmission.KernelCounterCell{Value: 1})
				wantIncomplete = state != "sum overflow unchanged"
				if wantIncomplete {
					changed = rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: math.MaxUint64}, mediaadmission.KernelCounterCell{Value: 2})
				}
			case "per CPU compensation":
				initial = rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: 1}, mediaadmission.KernelCounterCell{Value: 2})
				changed = rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: 2}, mediaadmission.KernelCounterCell{Value: 1})
			case "domain compensation":
				initial = rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: 1})
				r.set(1, rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: 2}))
				changed = rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: 2})
			case "persistent cell overflow":
				initial = rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: math.MaxUint64, Overflow: 1})
				changed = initial
			case "epoch replacement":
				changed.CounterEpoch = "replacement"
			case "empty epoch":
				changed.CounterEpoch = ""
			case "empty vector":
				changed.EvidenceLost = nil
			case "bad flag":
				changed = rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: math.MaxUint64, Overflow: 2})
			case "flag without maximum":
				changed = rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: 1, Overflow: 1})
			case "inconsistent sum":
				changed.Counters[11] = 1
			case "inconsistent marker":
				changed = rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: math.MaxUint64, Overflow: 1})
				changed.EvidenceLostSaturated = false
			}
			r.set(0, initial)
			// The successful backend lifetime fixes a common CPU layout for all
			// domains, even when the individual values differ.
			if len(initial.EvidenceLost) == 2 {
				r.set(1, rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{}, mediaadmission.KernelCounterCell{}))
			}
			if state != "first zero" && state != "first nonzero" {
				s.maintainTelemetry()
			}
			r.set(0, changed)
			if state == "domain compensation" {
				r.set(1, rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: 1}))
			}
			if state == "read error" {
				r.fail(0, errors.New("counter read failed"))
			}
			if state == "epoch replacement" {
				r.set(1, rawKernelSnapshot("replacement", mediaadmission.KernelCounterCell{}))
			}
			if state == "mismatched domain epoch" {
				r.set(1, rawKernelSnapshot("other", mediaadmission.KernelCounterCell{}))
			}
			if state == "mismatched domain layout" {
				r.set(1, rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{}, mediaadmission.KernelCounterCell{}))
			}
			settleKernelEvidence(t, s, now, 2000, wantIncomplete)
			if state == "persistent cell overflow" || state == "mismatched domain epoch" || state == "mismatched domain layout" {
				settleKernelEvidence(t, s, now, 4000, true)
			}
		})
	}
}

func TestKernelLossReadRecoveryLayoutAndDetachedBaseline(t *testing.T) {
	s, r, now := kernelCounterSession(t, 1)
	s.maintainTelemetry()
	r.fail(0, errors.New("counter temporarily unavailable"))
	s.maintainTelemetry()
	r.fail(0, nil)
	settleKernelEvidence(t, s, now, 2000, true)
	settleKernelEvidence(t, s, now, 4000, false)
	r.set(0, rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{}, mediaadmission.KernelCounterCell{}))
	settleKernelEvidence(t, s, now, 6000, true)
	require.Len(t, s.telemetry.kernelLoss[0].cells, 1, "unexpected shape must not grow the baseline")
	r.set(0, rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{}))
	settleKernelEvidence(t, s, now, 8000, true)
	settleKernelEvidence(t, s, now, 10000, false)
	r.set(0, rawKernelSnapshot("new backend", mediaadmission.KernelCounterCell{}, mediaadmission.KernelCounterCell{}))
	settleKernelEvidence(t, s, now, 12000, true)
	require.Len(t, s.telemetry.kernelLoss[0].cells, 2)
	settleKernelEvidence(t, s, now, 14000, false)

	raw := []mediaadmission.KernelCounterCell{{}}
	s.telemetry.counters = func(mediaadmission.DomainID) (mediaadmission.KernelCounterSnapshot, error) {
		return rawKernelSnapshot("borrowed provider", raw...), nil
	}
	s.maintainTelemetry()
	raw[0].Value = 1
	require.Zero(t, s.telemetry.kernelLoss[0].cells[0].Value, "baseline owns its raw vector")
	settleKernelEvidence(t, s, now, 16000, true)
}

func TestKernelCounterStatusIsPassiveAndSeparatesMetadata(t *testing.T) {
	s, r, now := kernelCounterSession(t, 2)
	s.telemetry.initializeEvidenceReaderCounters()
	s.telemetry.evidence.KernelCounterEpoch = "reader must not lend this epoch"
	r.set(0, rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: math.MaxUint64}))
	r.set(1, rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: 1}))
	s.maintainTelemetry()
	before := s.telemetry.kernelLoss[0].cells[0]
	status := s.Status()
	require.Equal(t, uint64(math.MaxUint64), status.Evidence.KernelLost)
	require.True(t, status.Evidence.KernelCountersSaturated, "cross-domain sum saturates")
	require.Equal(t, "backend", status.Evidence.KernelCounterEpoch)
	require.NotEqual(t, status.Evidence.KernelCounterEpoch, status.Evidence.CounterEpoch)
	require.NotEqual(t, status.Evidence.KernelCounterEpoch, status.Evidence.ClockCounterEpoch)
	require.False(t, status.Evidence.CountersSaturated)
	require.False(t, status.Evidence.ClockCountersSaturated)
	for _, scope := range status.Scopes {
		require.Equal(t, "backend", scope.DecisionCounterEpoch)
		require.False(t, scope.DecisionCountersSaturated)
		require.False(t, scope.KernelLossSaturated)
	}
	status.Scopes[0].Counters[11] = 0
	require.Equal(t, uint64(math.MaxUint64), s.Status().Scopes[0].Counters[11], "scope values are detached")
	r.set(0, rawKernelSnapshot("backend", mediaadmission.KernelCounterCell{Value: math.MaxUint64, Overflow: 1}))
	s.Status()
	s.Status()
	require.Equal(t, before, s.telemetry.kernelLoss[0].cells[0], "status must not consume changed evidence")
	settleKernelEvidence(t, s, now, 2000, true)
	r.fail(1, errors.New("partial read failure"))
	partial := s.Status()
	require.Empty(t, partial.Evidence.KernelCounterEpoch)
	require.True(t, partial.Evidence.Incomplete)
	require.Equal(t, uint64(math.MaxUint64), partial.Evidence.KernelLost)
	r.fail(1, nil)
	r.set(1, rawKernelSnapshot("different backend", mediaadmission.KernelCounterCell{}))
	require.Empty(t, s.Status().Evidence.KernelCounterEpoch)
	r.set(0, rawKernelSnapshot("", mediaadmission.KernelCounterCell{}))
	r.set(1, rawKernelSnapshot("", mediaadmission.KernelCounterCell{}))
	require.Empty(t, s.Status().Evidence.KernelCounterEpoch, "reader epoch cannot qualify unavailable kernel data")
	status.Evidence.KernelCounterEpoch = "caller mutation"
	status.Scopes[0].Counters[11] = 0
	require.Equal(t, uint64(math.MaxUint64), before.Value)
}

func TestKernelCounterStatusAndMaintenanceConcurrent(t *testing.T) {
	s, _, _ := kernelCounterSession(t, 2)
	baseReader := s.telemetry.counters
	s.telemetry.counters = func(domain mediaadmission.DomainID) (mediaadmission.KernelCounterSnapshot, error) {
		// Neither observational callbacks nor maintenance reads hold the reader
		// telemetry mutex across external counter collection.
		if !s.telemetry.mu.TryLock() {
			t.Error("counter callback under telemetry.mu")
		} else {
			s.telemetry.mu.Unlock()
		}
		return baseReader(domain)
	}
	s.maintainTelemetry()
	s.Status()
	// The sequential probe above identifies this call's lock ownership. During
	// concurrent reads a failed TryLock could instead belong to another caller.
	s.telemetry.counters = baseReader
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 50 {
				s.maintainTelemetry()
				s.Status()
			}
		})
	}
	wg.Wait()
	require.Len(t, s.telemetry.kernelLoss, 2)
	require.Empty(t, s.telemetry.correlator.Snapshot().Pending)
	for _, baseline := range s.telemetry.kernelLoss {
		require.Equal(t, "backend", baseline.epoch)
		require.False(t, baseline.gap)
		require.Len(t, baseline.cells, 1)
	}
}

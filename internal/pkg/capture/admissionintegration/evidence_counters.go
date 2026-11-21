//go:build linux

package admissionintegration

import (
	"crypto/rand"
	"errors"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/endorses/lippycat/internal/pkg/capture/ebpfadmission"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
)

// initializeEvidenceReaderCounters establishes the actual reader's diagnostic
// lifetime after successful reader construction, before its worker starts.
// Enforcement-only telemetry and passive reads never create an epoch.
func (t *sessionTelemetry) initializeEvidenceReaderCounters() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.evidence.CounterEpoch == "" {
		t.evidence.CounterEpoch = rand.Text()
	}
}

// addEvidenceCounter requires mu and cannot affect kernel/clock counters or
// the correlator's exact identity and loss-invalidation state.
func (t *sessionTelemetry) addEvidenceCounter(value *uint64, count uint64) {
	next, overflow := counterutil.Sum(*value, count)
	*value = next
	t.evidence.CountersSaturated = t.evidence.CountersSaturated || overflow
}

func (t *sessionTelemetry) handleEvidenceReadError(err error) {
	if err == nil || errors.Is(err, ringbuf.ErrClosed) {
		return
	}
	t.correlator.EvidenceLost(monotonicNow())
	t.mu.Lock()
	t.addEvidenceCounter(&t.evidence.ReadErrors, 1)
	t.evidence.Incomplete = true
	t.mu.Unlock()
}

// handleEvidenceRecord preserves the ring consumer's decode, correlation and
// bounded redacted-retention order. Raw bytes are borrowed only for this call.
func (t *sessionTelemetry) handleEvidenceRecord(raw []byte, capacity int) {
	decision, err := ebpfadmission.DecodeDecision(raw)
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		t.correlator.EvidenceLost(monotonicNow())
		t.addEvidenceCounter(&t.evidence.Malformed, 1)
		t.evidence.Incomplete = true
		return
	}
	monotonic := monotonicNow()
	if monotonic == 0 {
		t.evidence.Incomplete = true
	}
	sample := mediaadmission.ShadowSample{Domain: decision.Domain, Generation: decision.Generation, EventMonotonicNS: decision.TimeNS, ObservedMonotonicNS: monotonic, ObservedAt: time.Now(), Reason: decision.Reason, Length: decision.Length, Fingerprint: decision.Fingerprint, Source: decision.Source, Destination: decision.Destination, IdentityLength: decision.IdentityLength, Identity: decision.Identity, SampleEvery: decision.SampleEvery}
	t.correlator.Sample(sample, sample.ObservedMonotonicNS)
	// Retained diagnostic samples contain no frame bytes. The bounded
	// correlator exclusively owns full identity until its expiry.
	sample.IdentityLength = 0
	sample.Identity = [256]byte{}
	t.addEvidenceCounter(&t.evidence.Received, 1)
	if len(t.samples) < capacity {
		t.samples = append(t.samples, sample)
	} else {
		t.samples[t.next] = sample
		t.next = (t.next + 1) % len(t.samples)
		t.addEvidenceCounter(&t.evidence.Overwritten, 1)
		t.evidence.Incomplete = true
	}
	t.evidence.Retained = len(t.samples)
}

//go:build (processor || tap || all) && li

package processor

import (
	"crypto/rand"
	"sync"
	"sync/atomic"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
)

// These existing counters belong to the process, including delayed callbacks
// from retired LI runtimes. A Processor or resolver epoch cannot qualify them.
var (
	liEncodingDiagnostics = newLIDiagnosticOwner()
	liPolicyDiagnostics   = newLIDiagnosticOwner()
)

type liDiagnosticOwner struct {
	mu        sync.Mutex
	epoch     string
	saturated bool
}

func newLIDiagnosticOwner() *liDiagnosticOwner {
	return &liDiagnosticOwner{epoch: rand.Text()}
}

type liDiagnosticCounter struct {
	owner *liDiagnosticOwner
	value atomic.Uint64
}

func newLIDiagnosticCounter(owner *liDiagnosticOwner) *liDiagnosticCounter {
	return &liDiagnosticCounter{owner: owner}
}

func (c *liDiagnosticCounter) Load() uint64 { return c.value.Load() }

func (c *liDiagnosticCounter) Add(delta uint64) uint64 {
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	next, overflow := counterutil.Sum(c.value.Load(), delta)
	c.value.Store(next)
	c.owner.saturated = c.owner.saturated || overflow
	return next
}

func snapshotLIEncodingCounters() LIEncodingStats {
	liEncodingDiagnostics.mu.Lock()
	stats := LIEncodingStats{
		CounterEpoch: liEncodingDiagnostics.epoch, CountersSaturated: liEncodingDiagnostics.saturated,
		X2Encoded: liX2Encoded.Load(), X2Errors: liX2Errors.Load(), X2Skipped: liX2Skipped.Load(),
		X3Encoded: liX3Encoded.Load(), X3Errors: liX3Errors.Load(), X3Skipped: liX3Skipped.Load(),
		NoEncoder: liNoEncoder.Load(), X3FinalizedSuppressed: liX3FinalizedSuppressed.Load(), X3BufferedDiscarded: liX3BufferedDiscarded.Load(),
	}
	liEncodingDiagnostics.mu.Unlock()
	liPolicyDiagnostics.mu.Lock()
	stats.PolicyCounterEpoch, stats.PolicyCountersSaturated = liPolicyDiagnostics.epoch, liPolicyDiagnostics.saturated
	stats.IRIPolicySuppressed, stats.IRIPolicyErrors = liIRIPolicySuppressed.Load(), liIRIPolicyErrors.Load()
	liPolicyDiagnostics.mu.Unlock()
	return stats
}

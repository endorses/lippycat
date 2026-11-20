//go:build hunter || all

package stats

import "github.com/endorses/lippycat/internal/pkg/tcpsipcount"

// EnsureTCPDiagnostics allocates a run-owned diagnostic lifetime at explicit
// protocol composition, never during a statistics read. All pass/shard factories
// for this collector borrow the same owner.
func (c *Collector) EnsureTCPDiagnostics() *tcpsipcount.Owner {
	c.tcpDiagnosticsMu.Lock()
	defer c.tcpDiagnosticsMu.Unlock()
	if c.tcpDiagnostics == nil {
		c.tcpDiagnostics = tcpsipcount.New()
		c.SetTCPDiagnosticsProvider(c.tcpDiagnostics.Snapshot)
	}
	return c.tcpDiagnostics
}

// SetTCPDiagnosticsProvider publishes one passive scoped snapshot. Nil clears
// availability; no history is copied into the source packet/loss counters.
func (c *Collector) SetTCPDiagnosticsProvider(provider func() tcpsipcount.Snapshot) {
	if provider == nil {
		provider = func() tcpsipcount.Snapshot { return tcpsipcount.Snapshot{} }
	}
	c.tcpDiagnosticsProvider.Store(provider)
}

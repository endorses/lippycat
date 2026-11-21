//go:build li

package li

// Processing counts describe existing observation and admission boundaries, not
// distinct packets, delivery products or authority. In particular, one RADIUS
// input may match multiple independently admitted tasks.
type managerProcessingSnapshot struct {
	CounterEpoch          string
	CountersSaturated     bool
	PacketsProcessed      uint64
	PacketsMatched        uint64
	MatchErrors           uint64
	RejectedCombinations  uint64
	RADIUSStaleReferences uint64
}

// The same private diagnostic lock covers all five counter populations and this
// snapshot. No authority lock, callback or external work is acquired under it.
// Stop retains this owner; only a separately constructed Manager starts anew.
func (m *Manager) processingCounterSnapshot() managerProcessingSnapshot {
	o := &m.processingDiagnostics
	o.mu.Lock()
	defer o.mu.Unlock()
	return managerProcessingSnapshot{
		CounterEpoch: o.epoch, CountersSaturated: o.saturated,
		PacketsProcessed:      m.stats.packetsProcessed.Load(),
		PacketsMatched:        m.stats.packetsMatched.Load(),
		MatchErrors:           m.stats.matchErrors.Load(),
		RejectedCombinations:  m.stats.rejectedCombinations.Load(),
		RADIUSStaleReferences: m.stats.radiusStaleReferences.Load(),
	}
}

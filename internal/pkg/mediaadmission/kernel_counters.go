package mediaadmission

// KernelCounterCell is one raw per-CPU reason counter. Overflow is zero until a
// positive increment at MaxUint64, then remains one for the map lifetime. Raw
// cells are private observation inputs, not additive packet-loss populations.
type KernelCounterCell struct {
	Value    uint64
	Overflow uint64
}

// KernelCounterSnapshot belongs to a successfully initialized backend/map set.
// Counters are checked per-reason sums. EvidenceLost retains a detached CPU
// vector for reason 11 so a capped sum cannot hide subsequent evidence loss.
// Counter reads do not consume or advance the maintenance baseline.
type KernelCounterSnapshot struct {
	CounterEpoch          string
	Counters              [16]uint64
	CountersSaturated     bool
	EvidenceLost          []KernelCounterCell
	EvidenceLostSaturated bool
}

package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
)

// TCPDiagnostics is one independent TCP SIP owner observation. Counts retain
// control/chunk/byte units and are not additional source packet losses.
type TCPDiagnostics struct {
	Counters                  *management.DiagnosticCounterMetadata
	EstablishedIdleRetentions uint64
	PreRearmDiscardedChunks   uint64
	RearmRejectedChunks       uint64
	RearmKeepaliveChunks      uint64
	OrphanControls            uint64
	AcceptRejectedControls    uint64
	ReplacementDroppedBytes   uint64
}

func (d TCPDiagnostics) Clone() TCPDiagnostics {
	d.Counters = processorcount.CloneMetadata(d.Counters)
	return d
}

func HunterTCPDiagnostics(h HunterInfo) TCPDiagnostics {
	return TCPDiagnostics{
		Counters:                  processorcount.CloneMetadata(h.TCPCounters),
		EstablishedIdleRetentions: h.TCPEstablishedIdleRetentions,
		PreRearmDiscardedChunks:   h.TCPPreRearmDiscardedChunks,
		RearmRejectedChunks:       h.TCPRearmRejectedChunks,
		RearmKeepaliveChunks:      h.TCPRearmKeepaliveChunks,
		OrphanControls:            h.TCPOrphanControls,
		AcceptRejectedControls:    h.TCPAcceptRejectedControls,
		ReplacementDroppedBytes:   h.TCPReplacementDroppedBytes,
	}
}

// SetHunterTCPDiagnostics replaces only this diagnostic population; absent
// metadata never acquires the source collector's epoch or overflow marker.
func SetHunterTCPDiagnostics(h *HunterInfo, stats *management.HunterStats) {
	h.TCPCounters = processorcount.CloneMetadata(stats.GetTcpCounters())
	h.TCPEstablishedIdleRetentions = stats.GetTcpEstablishedIdleRetentions()
	h.TCPPreRearmDiscardedChunks = stats.GetTcpPreRearmDiscardedChunks()
	h.TCPRearmRejectedChunks = stats.GetTcpRearmRejectedChunks()
	h.TCPRearmKeepaliveChunks = stats.GetTcpRearmKeepaliveChunks()
	h.TCPOrphanControls = stats.GetTcpOrphanControls()
	h.TCPAcceptRejectedControls = stats.GetTcpAcceptRejectedControls()
	h.TCPReplacementDroppedBytes = stats.GetTcpReplacementDroppedBytes()
}

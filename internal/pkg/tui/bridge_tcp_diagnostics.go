//go:build tui || all

package tui

import (
	"sync"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/tcpsipcount"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// One current bridge stage owns publication. A retired stage can finish its own
// counters without replacing a newer stage or resurrecting a cleared snapshot.
var bridgeTCPDiagnostics struct {
	sync.Mutex
	stage *tuiSIPReassemblyStage
	value types.TCPDiagnostics
}

func scopedTCPDiagnostics(value tcpsipcount.Snapshot) types.TCPDiagnostics {
	return types.TCPDiagnostics{
		Counters:                  &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: value.CounterEpoch, CountersSaturated: value.CountersSaturated},
		EstablishedIdleRetentions: value.EstablishedIdleRetentions,
		PreRearmDiscardedChunks:   value.PreRearmDiscardedChunks,
		RearmRejectedChunks:       value.RearmRejectedChunks,
		RearmKeepaliveChunks:      value.RearmKeepaliveChunks,
		OrphanControls:            value.OrphanControls,
		AcceptRejectedControls:    value.AcceptRejectedControls,
		ReplacementDroppedBytes:   value.ReplacementDroppedBytes,
	}
}

func currentTUISIPDiagnostics() types.TCPDiagnostics {
	bridgeTCPDiagnostics.Lock()
	defer bridgeTCPDiagnostics.Unlock()
	return bridgeTCPDiagnostics.value.Clone()
}

// withCurrentTUISIPStage serializes sampling and publication, including the
// final close sample. The private callback must not reenter bridge publication.
func withCurrentTUISIPStage(stage *tuiSIPReassemblyStage, publish func()) {
	bridgeTCPDiagnostics.Lock()
	defer bridgeTCPDiagnostics.Unlock()
	if bridgeTCPDiagnostics.stage == stage {
		publish()
	}
}

func resetTUISIPDiagnostics() {
	bridgeTCPDiagnostics.Lock()
	defer bridgeTCPDiagnostics.Unlock()
	bridgeTCPDiagnostics.stage = nil
	bridgeTCPDiagnostics.value = types.TCPDiagnostics{}
}

//go:build tui || all

package components

import (
	"fmt"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
)

func kernelDecisionLines(scope *management.MediaAdmissionScope) []string {
	metadata := scope.GetKernelCounters()
	if scope.GetCounterReadFailed() || !processorcount.ValidMetadata(metadata) {
		return []string{"Kernel decision counters: unavailable"}
	}
	lines := []string{"Kernel decision epoch: " + sanitizeEventText(metadata.CounterEpoch),
		"Per-domain kernel reason observations overlap; not unique packet loss."}
	for reason, count := range scope.DecisionCounters {
		lines = append(lines, fmt.Sprintf("Kernel reason %d: %s", reason, diagnosticWorkCount(count, metadata.CountersSaturated)))
	}
	return lines
}

func kernelLossLines(status *management.MediaAdmissionStatus) []string {
	metadata := status.GetKernelLossCounters()
	if !processorcount.ValidMetadata(metadata) {
		return []string{"Kernel evidence-loss counters: unavailable"}
	}
	return []string{"Kernel evidence-loss epoch: " + sanitizeEventText(metadata.CounterEpoch),
		"Kernel evidence-loss observations: " + diagnosticWorkCount(status.EvidenceKernelLost, metadata.CountersSaturated),
		"Reason-11 observations across domains; separate from reader/clock counters, not unique loss."}
}

//go:build processor || tap || all

package processor

import "github.com/endorses/lippycat/api/gen/management"

// diagnosticMetadata preserves unavailable literal/absent owners; reads never
// create a lifetime. Metadata qualifies counters, never gauges or authority.
func diagnosticMetadata(epoch string, saturated bool) *management.DiagnosticCounterMetadata {
	if epoch == "" {
		return nil
	}
	return &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: epoch, CountersSaturated: saturated}
}

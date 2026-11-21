//go:build (processor || tap || all) && li

package processor

import "crypto/rand"

// The Processor constructor owns this lifetime, independently of replaceable
// allocators, queues, LI managers and process-global encoding diagnostics.
func newRadiusDeliveryStats(enabled bool) radiusDeliveryStats {
	if !enabled {
		return radiusDeliveryStats{}
	}
	return radiusDeliveryStats{CounterEpoch: rand.Text()}
}

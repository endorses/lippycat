//go:build li

package delivery

import (
	"crypto/rand"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
)

func newDestinationStats(config DestinationConfig) DestinationStats {
	return DestinationStats{
		CounterEpoch: rand.Text(),
		X2Keepalive:  InterfaceKeepaliveStats{CounterEpoch: rand.Text(), Enabled: config.X2KeepaliveEnabled, TimeP1: config.X2KeepaliveTimeP1, TimeP2: config.X2KeepaliveTimeP2},
		X3Keepalive:  InterfaceKeepaliveStats{CounterEpoch: rand.Text(), Enabled: config.X3KeepaliveEnabled, TimeP1: config.X3KeepaliveTimeP1, TimeP2: config.X3KeepaliveTimeP2},
	}
}

// Caller holds the destination mutex. Diagnostic overflow never changes
// connection membership, backoff or the successful-write reset threshold.
func (state *destinationState) addConnectionCounterLocked(value *uint64, count uint64) {
	next, overflow := counterutil.Sum(*value, count)
	state.stats.CountersSaturated = state.stats.CountersSaturated || overflow
	*value = next
}

// Caller holds the containing destination mutex. Sequence/timestamp fields and
// the per-TLS outstanding ACK map are outside this diagnostic population.
func (stats *InterfaceKeepaliveStats) addCounter(value *uint64, count uint64) {
	next, overflow := counterutil.Sum(*value, count)
	stats.CountersSaturated = stats.CountersSaturated || overflow
	*value = next
}

// Caller holds state.mu. Reconnect debt caps conservatively and never wraps to
// apparent absence; saturation qualifies only the corresponding diagnostics.
// If debt caps, the published reconnect total reaches its lower bound before
// that many paired associations can consume the remaining debt.
func (state *destinationState) interfaceCountersLocked(iface PDUType) (*InterfaceKeepaliveStats, *uint64) {
	if iface == PDUTypeX2 {
		return &state.stats.X2Keepalive, &state.x2PendingReconnects
	}
	return &state.stats.X3Keepalive, &state.x3PendingReconnects
}

package hunter

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
)

// receiptCountersLocked constructs a detached observation of the current direct
// network registration. Callers hold the manager lock or own an unpublished
// registration. Source heartbeat counters and deferred processing are unrelated.
func receiptCountersLocked(owner *ConnectedHunter) *management.PacketReceiptCounters {
	if owner == nil || owner.ForwardingMode != management.ForwardingMode_FORWARDING_MODE_PACKETS || owner.packetReceiptEpoch == "" {
		return nil
	}
	return &management.PacketReceiptCounters{Version: processorcount.Version, CounterEpoch: owner.packetReceiptEpoch, AcceptedPacketProducts: owner.PacketsReceived, CountersSaturated: owner.packetReceiptSaturated}
}

// Package processorcount qualifies processor-owned diagnostic observations.
// These counts never authorize capture or acknowledge packet custody.
package processorcount

import (
	"github.com/endorses/lippycat/api/gen/management"
	"google.golang.org/protobuf/proto"
)

const Version uint32 = 1

// CloneWork detaches a management snapshot while retaining future fields.
func CloneWork(value *management.PacketWorkCounters) *management.PacketWorkCounters {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.PacketWorkCounters)
}

// CloneReceipt detaches a current-registration observation, not its authority.
func CloneReceipt(value *management.PacketReceiptCounters) *management.PacketReceiptCounters {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.PacketReceiptCounters)
}

// ValidWork qualifies versioned availability, not freshness or source health.
func ValidWork(value *management.PacketWorkCounters) bool {
	return value != nil && value.Version == Version && value.CounterEpoch != ""
}

// ValidReceipt qualifies the reported registration lifetime and measured zeros.
func ValidReceipt(value *management.PacketReceiptCounters) bool {
	return value != nil && value.Version == Version && value.CounterEpoch != ""
}

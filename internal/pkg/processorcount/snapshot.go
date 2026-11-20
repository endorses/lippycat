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

// CloneForwarding detaches forwarding diagnostics, preserving future fields.
func CloneForwarding(value *management.ForwardingCounters) *management.ForwardingCounters {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.ForwardingCounters)
}

// ValidForwarding qualifies observations, not unique losses or route health.
func ValidForwarding(value *management.ForwardingCounters) bool {
	return value != nil && value.Version == Version && value.CounterEpoch != ""
}

// CloneMetadata preserves diagnostic qualification and unknown future fields.
func CloneMetadata(value *management.DiagnosticCounterMetadata) *management.DiagnosticCounterMetadata {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.DiagnosticCounterMetadata)
}

// ValidMetadata qualifies cumulative diagnostics, never gauges or authority.
func ValidMetadata(value *management.DiagnosticCounterMetadata) bool {
	return value != nil && value.Version == Version && value.CounterEpoch != ""
}

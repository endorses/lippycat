package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"google.golang.org/protobuf/proto"
)

// CloneHunterRawPacketStatus detaches a source-reported custody snapshot.
// The terminal receiver counters belong exclusively to the processor's store.
func CloneHunterRawPacketStatus(value *management.RawPacketStatus) *management.RawPacketStatus {
	if value == nil {
		return nil
	}
	result := proto.CloneOf(value)
	result.Receiver = nil
	return result
}

// ReportedRawSpoolLosses returns supported sender measurements from one store.
// The returned view shares the raw snapshot. Unsupported versions remain on the wire.
func ReportedRawSpoolLosses(raw *management.RawPacketStatus) *management.RawPacketSpoolLossCounters {
	losses := raw.GetSpoolLosses()
	if losses.GetVersion() != 1 || losses.GetCounterEpoch() == "" {
		return nil
	}
	if raw.DurabilityUncertain || raw.SpoolStateReported != nil && !*raw.SpoolStateReported {
		return nil
	}
	return losses
}

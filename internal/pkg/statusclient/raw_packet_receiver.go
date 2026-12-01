package statusclient

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"google.golang.org/protobuf/proto"
)

// ProcessorRawPacketStatusJSON preserves legacy raw status fields and exposes
// measured zeros only when the receiver supplied a supported counter epoch.
type ProcessorRawPacketStatusJSON struct {
	*management.RawPacketStatus
	Receiver *RawPacketReceiverJSON `json:"receiver,omitempty"`
}

type RawPacketReceiverJSON struct {
	Version                    uint32  `json:"version"`
	CounterEpoch               string  `json:"counter_epoch"`
	CommittedPacketProducts    *uint64 `json:"committed_packet_products,omitempty"`
	CheckpointedPacketProducts uint64  `json:"checkpointed_packet_products"`
	DuplicatePacketProducts    uint64  `json:"duplicate_packet_products"`
	LatePacketObservations     uint64  `json:"late_packet_observations"`
	CommittedSaturated         *bool   `json:"committed_saturated,omitempty"`
	CheckpointedSaturated      bool    `json:"checkpointed_saturated"`
	DuplicatesSaturated        bool    `json:"duplicates_saturated"`
	LateSaturated              bool    `json:"late_saturated"`
}

func processorRawPacketStatusToJSON(raw *management.RawPacketStatus) *ProcessorRawPacketStatusJSON {
	if raw == nil {
		return nil
	}
	out := &ProcessorRawPacketStatusJSON{RawPacketStatus: proto.CloneOf(raw)}
	out.Receiver = rawPacketReceiverToJSON(out.RawPacketStatus.GetReceiver())
	out.RawPacketStatus.Receiver = nil
	out.RawPacketStatus.SpoolLosses = nil
	return out
}

func rawPacketReceiverToJSON(r *management.RawPacketReceiverCounters) *RawPacketReceiverJSON {
	if !types.ValidRawPacketReceiverCounters(r) {
		return nil
	}
	return &RawPacketReceiverJSON{
		Version:                    r.Version,
		CounterEpoch:               r.CounterEpoch,
		CommittedPacketProducts:    types.CloneOptionalUint64(r.CommittedPacketProducts),
		CheckpointedPacketProducts: r.CheckpointedPacketProducts,
		DuplicatePacketProducts:    r.DuplicatePacketProducts,
		LatePacketObservations:     r.LatePacketObservations,
		CommittedSaturated:         types.CloneOptionalBool(r.CommittedSaturated),
		CheckpointedSaturated:      r.CheckpointedSaturated,
		DuplicatesSaturated:        r.DuplicatesSaturated,
		LateSaturated:              r.LateSaturated,
	}
}

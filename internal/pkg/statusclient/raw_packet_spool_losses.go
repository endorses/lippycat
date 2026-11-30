package statusclient

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
)

type HunterRawPacketStatusJSON struct {
	*management.RawPacketStatus
	SpoolLosses *RawPacketSpoolLossesJSON `json:"spool_losses,omitempty"`
}

// The sender reports measured zero for each cause in a supported store epoch.
type RawPacketSpoolLossesJSON struct {
	Version                 uint32 `json:"version"`
	CounterEpoch            string `json:"counter_epoch"`
	UnmeasuredRecords       uint64 `json:"unmeasured_records"`
	OversizedPacketProducts uint64 `json:"oversized_packet_products"`
	ExhaustedPacketProducts uint64 `json:"exhausted_packet_products"`
	ExpiredPacketProducts   uint64 `json:"expired_packet_products"`
	PurgedPacketProducts    uint64 `json:"purged_packet_products"`
	OversizedSaturated      bool   `json:"oversized_saturated"`
	ExhaustedSaturated      bool   `json:"exhausted_saturated"`
	ExpiredSaturated        bool   `json:"expired_saturated"`
	PurgedSaturated         bool   `json:"purged_saturated"`
}

func hunterRawPacketStatusToJSON(raw *management.RawPacketStatus) *HunterRawPacketStatusJSON {
	if raw == nil {
		return nil
	}
	out := &HunterRawPacketStatusJSON{RawPacketStatus: types.CloneHunterRawPacketStatus(raw)}
	out.RawPacketStatus.SpoolLosses = nil
	if s := types.ReportedRawSpoolLosses(raw); s != nil {
		out.SpoolLosses = &RawPacketSpoolLossesJSON{
			Version: s.Version, CounterEpoch: s.CounterEpoch, UnmeasuredRecords: s.UnmeasuredRecords,
			OversizedPacketProducts: s.OversizedPacketProducts, OversizedSaturated: s.OversizedSaturated,
			ExhaustedPacketProducts: s.ExhaustedPacketProducts, ExhaustedSaturated: s.ExhaustedSaturated,
			ExpiredPacketProducts: s.ExpiredPacketProducts, ExpiredSaturated: s.ExpiredSaturated,
			PurgedPacketProducts: s.PurgedPacketProducts, PurgedSaturated: s.PurgedSaturated,
		}
	}
	return out
}

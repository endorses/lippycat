package packetqueuetelemetry

import (
	"fmt"
	"github.com/endorses/lippycat/api/gen/data"
)

// HoldingLines interprets only the bounded fixed roles. Role references overlap
// and cannot be added to pool bytes or interpreted as delivery/health evidence.
func HoldingLines(value *data.PacketQueueTelemetry) []string {
	if value == nil || value.Version != 2 || value.HoldingsAvailable == nil || !*value.HoldingsAvailable || len(value.Holdings) > HoldingKinds {
		return []string{"Packet staging/sender holdings: unavailable"}
	}
	if len(value.Holdings) == 0 {
		return []string{"Packet staging/sender holdings: no active owners"}
	}
	seen := [HoldingKinds]bool{}
	for _, h := range value.Holdings {
		if h == nil || h.Kind < 1 || h.Kind > HoldingKinds || seen[int(h.Kind)-1] {
			return []string{"Packet staging/sender holdings: unavailable"}
		}
		seen[int(h.Kind)-1] = true
	}
	out := []string{"Stage references overlap; shared forwarding reservations remain the unique byte observation."}
	for _, h := range value.Holdings {
		name := holdingName(h.Kind)
		if h.OwnerEpoch == "" || h.ActiveOwners == 0 || !h.Available || h.PacketCapacity != nil && h.PacketProducts > *h.PacketCapacity || h.BatchCapacity != nil && h.BatchSlots > *h.BatchCapacity {
			out = append(out, name+" holdings: unavailable")
			continue
		}
		out = append(out, fmt.Sprintf("%s registry epoch: %s; active owners %d", name, displayEpoch(h.OwnerEpoch), h.ActiveOwners), fmt.Sprintf("%s held packet-product references/capacity: %d/%s; batch holdings/capacity: %d/%s", name, h.PacketProducts, holdingCapacity(h.PacketCapacity), h.BatchSlots, holdingCapacity(h.BatchCapacity)))
	}
	return out
}
func holdingCapacity(v *uint64) string {
	if v == nil {
		return "unavailable"
	}
	return fmt.Sprint(*v)
}
func holdingName(k data.PacketHoldingKind) string {
	switch k {
	case 1:
		return "Producer staging"
	case 2:
		return "Dequeued sender"
	case 3:
		return "Reliable replay pending"
	case 4:
		return "Receipt verification"
	case 5:
		return "Native consumer"
	}
	return "Unknown stage"
}

package hunter

import (
	"context"
	"sort"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/batchreport"
)

// RecordPacketBatchReport replaces diagnostic state for an exact direct
// registration. It never updates heartbeat counters or network contact.
func (m *Manager) RecordPacketBatchReport(ctx context.Context, id string, contract *PacketStreamContract, report *management.PacketBatchReport, receivedAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	copy := batchreport.CloneReport(report)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	owner := m.hunters[id]
	if contract == nil || owner == nil || owner != contract.hunter || owner.ForwardingMode != management.ForwardingMode_FORWARDING_MODE_PACKETS {
		return ErrPacketStreamRegistration
	}
	if receivedAt.Before(owner.batchReportArrival) {
		return nil
	}
	owner.batchReportArrival = receivedAt
	owner.batchReport = nil
	if copy == nil {
		return nil
	}
	copy.OwnerEpoch = owner.batchReportEpoch
	copy.ReceivedAtNs = receivedAt.UnixNano()
	if copy.PeerId != id || copy.SourceId != id || copy.Ingress != management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT || !batchreport.ValidReport(copy) {
		return nil
	}
	owner.batchReport = copy
	return nil
}

// PacketBatchReports returns at most one detached report per current direct
// registration. Re-registration and removal retire the previous report owner.
func (m *Manager) PacketBatchReports() []*management.PacketBatchReport {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := make([]string, 0, len(m.hunters))
	for id := range m.hunters {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var result []*management.PacketBatchReport
	for _, id := range ids {
		if owner := m.hunters[id]; owner.batchReport != nil {
			result = append(result, batchreport.CloneReport(owner.batchReport))
		}
	}
	return result
}

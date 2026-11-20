package downstream

import (
	"context"
	"sort"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/batchreport"
)

type packetBatchReportCell struct {
	arrival time.Time
	report  *management.PacketBatchReport
}

// ConfigurePacketBatchReportOrigins snapshots immutable delegation before
// registration. Repeated calls retain the first configuration. Report cells
// can only be allocated for this finite configured set of relay/origin pairs.
func (m *Manager) ConfigurePacketBatchReportOrigins(config map[string][]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.batchReportOrigins != nil || len(m.downstreams) != 0 {
		return
	}
	m.batchReportOrigins = make(map[string]map[string]struct{}, len(config))
	for relay, origins := range config {
		allowed := make(map[string]struct{}, len(origins))
		for _, origin := range origins {
			allowed[origin] = struct{}{}
		}
		m.batchReportOrigins[relay] = allowed
	}
}

// RecordPacketBatchReport replaces one delegated-origin diagnostic cell under
// the exact immediate relay registration. It does not refresh origin hunters or
// immediate relay contact; the network receipt boundary owns contact separately.
func (m *Manager) RecordPacketBatchReport(ctx context.Context, id string, contract *PacketStreamContract, report *management.PacketBatchReport, receivedAt time.Time) error {
	copy := batchreport.CloneReport(report)
	return m.WithPacketStreamRegistration(ctx, id, contract, func() error {
		if copy == nil {
			return nil
		}
		if _, allowed := m.batchReportOrigins[id][copy.SourceId]; !allowed {
			return nil
		}
		owner := contract.processor
		if owner.batchReports == nil {
			owner.batchReports = make(map[string]packetBatchReportCell)
		}
		cell := owner.batchReports[copy.SourceId]
		if receivedAt.Before(cell.arrival) {
			return nil
		}
		cell.arrival, cell.report = receivedAt, nil
		copy.OwnerEpoch = owner.batchReportEpoch
		copy.ReceivedAtNs = receivedAt.UnixNano()
		if copy.PeerId == id && copy.Ingress == management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY && batchreport.ValidReport(copy) {
			cell.report = copy
		}
		owner.batchReports[copy.SourceId] = cell
		return nil
	})
}

// PacketBatchReports snapshots current relay cells without sharing stats or
// optional-value backing with consumers. No prior registration is retained.
func (m *Manager) PacketBatchReports() []*management.PacketBatchReport {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := make([]string, 0, len(m.downstreams))
	for id := range m.downstreams {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var result []*management.PacketBatchReport
	for _, id := range ids {
		owner := m.downstreams[id]
		owner.mu.Lock()
		origins := make([]string, 0, len(owner.batchReports))
		for origin := range owner.batchReports {
			origins = append(origins, origin)
		}
		sort.Strings(origins)
		for _, origin := range origins {
			if report := owner.batchReports[origin].report; report != nil {
				result = append(result, batchreport.CloneReport(report))
			}
		}
		owner.mu.Unlock()
	}
	return result
}

package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/batchreport"
)

// ClonePacketBatchReports preserves unavailable versus implemented-empty reports
// and detaches receiver snapshots, including future wire fields.
func ClonePacketBatchReports(value *management.PacketBatchReportSet) *management.PacketBatchReportSet {
	if value == nil {
		return nil
	}
	return batchreport.CloneSet(value)
}

// PacketBatchReportsHandler optionally receives receiver-owned historical reports.
// These reports do not describe current hunter contact or source health.
type PacketBatchReportsHandler interface {
	OnPacketBatchReports(reports *management.PacketBatchReportSet, processorAddr string)
}

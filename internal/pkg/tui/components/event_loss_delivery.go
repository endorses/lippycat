//go:build tui || all

package components

import (
	"fmt"
	"strings"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
)

func renderEventDeliveryCounters(value *management.EventDeliveryCounters) string {
	if value == nil || value.Version != 1 || value.CounterEpoch == "" {
		return "    Event delivery counters: unavailable\n"
	}
	var out strings.Builder
	fmt.Fprintf(&out, "    Event delivery counter epoch: %s\n", sanitizeEventText(value.CounterEpoch))
	for _, row := range []struct {
		label string
		count uint64
	}{
		{"Batch send attempts", value.BatchSendAttempts},
		{"Event-product send attempts", value.EventProductSendAttempts},
		{"Repeat batch send attempts (subset)", value.RepeatBatchSendAttempts},
		{"Repeat event-product send attempts (subset)", value.RepeatEventProductSendAttempts},
		{"Unclassified batch send attempts (subset)", value.UnclassifiedBatchSendAttempts},
		{"Unclassified event-product send attempts (subset)", value.UnclassifiedEventProductSendAttempts},
		{"Acknowledged batches", value.AcknowledgedBatches},
		{"Acknowledged event products", value.AcknowledgedEventProducts},
		{"ACK controls", value.AckControls},
		{"Duplicate ACK controls (subset)", value.DuplicateAckControls},
		{"Nonadvancing ACK controls (subset)", value.NonadvancingAckControls},
		{"Independent loss-report attempts", value.IndependentLossReportAttempts},
		{"Independent loss-report successes", value.IndependentLossReportSuccesses},
	} {
		fmt.Fprintf(&out, "    %s: %s\n", row.label, diagnosticWorkCount(row.count, value.CountersSaturated))
	}
	out.WriteString("    Delivery observations are not unique losses, rates or source health.\n")
	return out.String()
}

func renderEventRetention(value *management.EventLossSpoolStatus) string {
	if value == nil || !value.Available || !value.RetentionAvailable || value.RetentionVersion != 1 {
		return "    Event record retention: unavailable\n"
	}
	var out strings.Builder
	fmt.Fprintf(&out, "    Event record retention: pending records %d; logical record bytes %d; physical record bytes %d\n", value.PendingRecords, value.LogicalRecordBytes, value.PhysicalRecordBytes)
	age := "unavailable"
	switch value.OldestAgeState {
	case "empty":
		age = "empty"
	case "restored_unknown":
		age = "unavailable (restored age unknown)"
	case "known":
		if value.OldestAgeNs >= 0 {
			age = time.Duration(value.OldestAgeNs).String()
		}
	}
	fmt.Fprintf(&out, "    Oldest retained event record age: %s\n", age)
	return out.String()
}

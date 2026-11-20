package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
)

// ClonePacketWorkCounters detaches receiver work diagnostics, including future
// fields. Qualification belongs to presentation, not snapshot transport.
func ClonePacketWorkCounters(value *management.PacketWorkCounters) *management.PacketWorkCounters {
	return processorcount.CloneWork(value)
}

// ClonePacketReceiptCounters preserves exact registration ownership independently
// of source statistics, network contact, and source collector epochs.
func ClonePacketReceiptCounters(value *management.PacketReceiptCounters) *management.PacketReceiptCounters {
	return processorcount.CloneReceipt(value)
}

type PacketWorkCountersHandler interface {
	OnPacketWorkCounters(counters *management.PacketWorkCounters, processorAddr string)
}

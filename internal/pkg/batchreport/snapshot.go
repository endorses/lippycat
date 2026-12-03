// Package batchreport projects received source snapshots into diagnostic reports.
// Reports never authorize capture, acknowledge custody, or increment source stats.
package batchreport

import (
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"google.golang.org/protobuf/proto"
)

const Version uint32 = 1

// CloneStats copies only the known scalar contract, including optional presence.
// Opaque unknown fields may contain arbitrary future data and are not retained
// by this receiver-owned diagnostic surface.
func CloneStats(value *data.BatchStats) *data.BatchStats {
	if value == nil {
		return nil
	}
	return &data.BatchStats{
		PacketQueues:  packetqueuetelemetry.Clone(value.PacketQueues),
		TotalCaptured: value.TotalCaptured, FilteredMatched: value.FilteredMatched, Dropped: value.Dropped,
		BufferUsage:               value.BufferUsage,
		CaptureBufferRegularDrops: value.CaptureBufferRegularDrops, CaptureBufferSipDrops: value.CaptureBufferSipDrops,
		BatchChannelDrops: value.BatchChannelDrops, CaptureBufferSipDemotions: value.CaptureBufferSipDemotions,
		CaptureBufferRegularLen: value.CaptureBufferRegularLen, CaptureBufferRegularCapacity: value.CaptureBufferRegularCapacity,
		CaptureBufferSipLen: value.CaptureBufferSipLen, CaptureBufferSipCapacity: value.CaptureBufferSipCapacity,
		CaptureBufferOutputLen: value.CaptureBufferOutputLen, CaptureBufferOutputCapacity: value.CaptureBufferOutputCapacity,
		RetirementDiscards: copyOptional(value.RetirementDiscards), BatchQueueRefusedPacketProducts: copyOptional(value.BatchQueueRefusedPacketProducts),
		CounterEpoch: value.CounterEpoch, CountersSaturated: copyOptional(value.CountersSaturated),
		CaptureQueueRetiredPacketProducts:               copyOptional(value.CaptureQueueRetiredPacketProducts),
		SelectionRevalidationRejectedPacketProducts:     copyOptional(value.SelectionRevalidationRejectedPacketProducts),
		ObservedCaptureBoundaryRefusedAttempts:          copyOptional(value.ObservedCaptureBoundaryRefusedAttempts),
		PrequeueBoundaryRefusedPacketProducts:           copyOptional(value.PrequeueBoundaryRefusedPacketProducts),
		QueuedBoundaryRefusedPacketProducts:             copyOptional(value.QueuedBoundaryRefusedPacketProducts),
		NativeAnalysisLostOriginalRecords:               copyOptional(value.NativeAnalysisLostOriginalRecords),
		ForwardingMetadataEncodingErrorPacketProducts:   copyOptional(value.ForwardingMetadataEncodingErrorPacketProducts),
		NativeOriginalConversionFailedAttempts:          copyOptional(value.NativeOriginalConversionFailedAttempts),
		NativeSipMetadataRetentionRefusedPacketProducts: copyOptional(value.NativeSipMetadataRetentionRefusedPacketProducts),
		ApplicationFilterRejectedPacketProducts:         copyOptional(value.ApplicationFilterRejectedPacketProducts),
		CaptureQueueDestinationRefusedPacketProducts:    copyOptional(value.CaptureQueueDestinationRefusedPacketProducts),
		CaptureQueueShutdownRefusedPacketProducts:       copyOptional(value.CaptureQueueShutdownRefusedPacketProducts),
		BestEffortHandedOffPacketProducts:               copyOptional(value.BestEffortHandedOffPacketProducts),
		RawDestinationRefusedPacketProducts:             copyOptional(value.RawDestinationRefusedPacketProducts),
		SelectedPacketProducts:                          copyOptional(value.SelectedPacketProducts),
		ShutdownDiscardedPacketProducts:                 copyOptional(value.ShutdownDiscardedPacketProducts),
		ManagerRetirementDiscardedPacketProducts:        copyOptional(value.ManagerRetirementDiscardedPacketProducts),
		SendErrorPacketProducts:                         copyOptional(value.SendErrorPacketProducts),
		QueueGaugesAvailable:                            copyOptional(value.QueueGaugesAvailable), BufferUsageAvailable: copyOptional(value.BufferUsageAvailable),

		ForwardingRepresentationRefusedPacketProducts:   copyOptional(value.ForwardingRepresentationRefusedPacketProducts),
		BestEffortNoStreamPacketProducts:                copyOptional(value.BestEffortNoStreamPacketProducts),
		BestEffortEncodingErrorPacketProducts:           copyOptional(value.BestEffortEncodingErrorPacketProducts),
		BestEffortDiskWriteFailedPacketProducts:         copyOptional(value.BestEffortDiskWriteFailedPacketProducts),
		BestEffortDiskCapacityRefusedPacketProducts:     copyOptional(value.BestEffortDiskCapacityRefusedPacketProducts),
		DnsAnalysisLostOriginalRecords:                  copyOptional(value.DnsAnalysisLostOriginalRecords),
		PacketAnalysisLostOriginalRecords:               copyOptional(value.PacketAnalysisLostOriginalRecords),
		BestEffortDiskReplayDiscardedPacketProducts:     copyOptional(value.BestEffortDiskReplayDiscardedPacketProducts),
		ForwardingPayloadRefusedPacketProducts:          copyOptional(value.ForwardingPayloadRefusedPacketProducts),
		ForwardingMetadataRefusedPacketProducts:         copyOptional(value.ForwardingMetadataRefusedPacketProducts),
		BestEffortDiskReplayDiscardedUnknownRecords:     copyOptional(value.BestEffortDiskReplayDiscardedUnknownRecords),
		BestEffortDiskShutdownDiscardedUnknownRecords:   copyOptional(value.BestEffortDiskShutdownDiscardedUnknownRecords),
		BestEffortDiskRetirementDiscardedUnknownRecords: copyOptional(value.BestEffortDiskRetirementDiscardedUnknownRecords),
	}
}

// New records the original batch header and a detached source snapshot. The
// registration/source owner sets OwnerEpoch while holding its ownership lock.
// receivedAt is sampled at Recv completion or native handoff, never publication.
func New(batch *data.PacketBatch, ingress management.PacketBatchIngress, peerID string, receivedAt time.Time, replay management.PacketBatchReplay, duplicate *bool) *management.PacketBatchReport {
	if batch == nil {
		return nil
	}
	return &management.PacketBatchReport{
		Ingress: ingress, PeerId: peerID, SourceId: batch.HunterId,
		ProducerSessionId: batch.ProducerSessionId, CaptureEpoch: batch.CaptureEpoch,
		BatchSequence: batch.Sequence, BatchCreatedNs: batch.TimestampNs, ReceivedAtNs: receivedAt.UnixNano(),
		Replay: replay, Duplicate: copyOptional(duplicate), Stats: CloneStats(batch.Stats),
	}
}

// CloneReport is the known-field projection used at local storage boundaries.
func CloneReport(value *management.PacketBatchReport) *management.PacketBatchReport {
	if value == nil {
		return nil
	}
	return &management.PacketBatchReport{
		OwnerEpoch: value.OwnerEpoch, Ingress: value.Ingress, PeerId: value.PeerId, SourceId: value.SourceId,
		ProducerSessionId: value.ProducerSessionId, CaptureEpoch: value.CaptureEpoch,
		BatchSequence: value.BatchSequence, BatchCreatedNs: value.BatchCreatedNs, ReceivedAtNs: value.ReceivedAtNs,
		Replay: value.Replay, Duplicate: copyOptional(value.Duplicate), Stats: CloneStats(value.Stats),
	}
}

// CloneSet detaches a received management snapshot, preserving future fields for
// compatibility. New local reports must first use the known-field projection.
func CloneSet(value *management.PacketBatchReportSet) *management.PacketBatchReportSet {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.PacketBatchReportSet)
}

// ValidSet qualifies the versioned receiver container. Each cell is qualified
// separately so an unsupported cell cannot hide other available observations.
func ValidSet(value *management.PacketBatchReportSet) bool {
	return value != nil && value.Version == Version && value.ReceiverId != ""
}

// ValidReport qualifies the header, not sample freshness or source authority.
// Missing legacy source epochs, sender time and source stats remain permissible
// and must be presented with their own availability instead of guessed values.
func ValidReport(value *management.PacketBatchReport) bool {
	if value == nil || value.OwnerEpoch == "" || value.PeerId == "" || value.SourceId == "" {
		return false
	}
	switch value.Ingress {
	case management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT,
		management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY,
		management.PacketBatchIngress_PACKET_BATCH_INGRESS_LOCAL:
	default:
		return false
	}
	switch value.Replay {
	case management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN,
		management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL,
		management.PacketBatchReplay_PACKET_BATCH_REPLAY_DECLARED_CURRENT:
		return true
	default:
		return false
	}
}

func copyOptional[T any](value *T) *T {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

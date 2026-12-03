package statusclient

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/output"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/types"
	"google.golang.org/protobuf/proto"
)

// StatusJSON represents processor status in JSON-friendly format
type StatusJSON struct {
	SIPRetry           *management.SIPRetryTelemetry      `json:"sip_retry,omitempty"`
	PCAPWriter         *management.PcapWriterTelemetry    `json:"pcap_writer,omitempty"`
	ForwardingCounters *management.ForwardingCounters     `json:"forwarding_counters,omitempty"`
	PacketWorkCounters *management.PacketWorkCounters     `json:"packet_work_counters,omitempty"`
	PacketBatchReports *management.PacketBatchReportSet   `json:"packet_batch_reports,omitempty"`
	DNSNotices         *management.DNSNoticeStats         `json:"dns_notices,omitempty"`
	LearnedRules       *management.LearnedRuleStatus      `json:"learned_rules,omitempty"`
	MediaRules         *management.MediaRuleStatus        `json:"media_rules,omitempty"`
	PacketDuplicates   *management.PacketDuplicateStatus  `json:"packet_duplicates,omitempty"`
	RawPackets         *ProcessorRawPacketStatusJSON      `json:"raw_packets,omitempty"`
	UpstreamRoute      *management.RouteStatus            `json:"upstream_route,omitempty"`
	LICallCorrelation  *management.LICallCorrelationStats `json:"li_call_correlation,omitempty"`
	RTPEBPF            *management.MediaAdmissionStatus   `json:"rtp_ebpf,omitempty"`
	Storage            *management.ProcessorStorageStats  `json:"storage,omitempty"`
	ProcessorID        string                             `json:"processor_id"`
	Status             string                             `json:"status"`
	TotalHunters       uint32                             `json:"total_hunters"`
	HealthyHunters     uint32                             `json:"healthy_hunters"`
	WarningHunters     uint32                             `json:"warning_hunters"`
	ErrorHunters       uint32                             `json:"error_hunters"`
	TotalPackets       uint64                             `json:"total_packets_received"`
	PacketsForwarded   uint64                             `json:"total_packets_forwarded"`
	TotalFilters       uint32                             `json:"total_filters"`
	UpstreamProcessor  string                             `json:"upstream_processor,omitempty"`
	LIIRIPolicy        *management.LIIRIPolicyStats       `json:"li_iri_policy,omitempty"`
	LIEncoding         *management.LIEncodingStats        `json:"li_encoding,omitempty"`
	LIDefinitions      *management.LIDefinitionStats      `json:"li_definitions,omitempty"`
	LIStartupSync      *management.LIStartupSyncStats     `json:"li_startup_sync,omitempty"`
	LIReconciliation   *management.LIReconciliationStats  `json:"li_reconciliation,omitempty"`
	LIDelivery         *management.LIDeliveryStats        `json:"li_delivery,omitempty"`
}

// HunterJSON represents a connected hunter in JSON-friendly format
type HunterJSON struct {
	PacketReceiptCounters *management.PacketReceiptCounters `json:"packet_receipt_counters,omitempty"`
	SourceStatsReported   *bool                             `json:"source_stats_reported,omitempty"`
	HunterID              string                            `json:"hunter_id"`
	Hostname              string                            `json:"hostname"`
	RemoteAddr            string                            `json:"remote_addr"`
	Status                string                            `json:"status"`
	ConnectedDuration     uint64                            `json:"connected_duration_sec"`
	Interfaces            []string                          `json:"interfaces"`
	Stats                 *HunterStatsJSON                  `json:"stats"`
	Capabilities          *CapabilitiesJSON                 `json:"capabilities,omitempty"`
}

// HunterStatsJSON represents hunter statistics in JSON-friendly format
type HunterStatsJSON struct {
	TCPCounters                                 *management.DiagnosticCounterMetadata `json:"tcp_counters,omitempty"`
	PCAPWriter                                  *management.PcapWriterTelemetry       `json:"pcap_writer,omitempty"`
	PacketQueues                                *data.PacketQueueTelemetry            `json:"packet_queues,omitempty"`
	Fragments                                   *management.FragmentTelemetry         `json:"fragments,omitempty"`
	CounterEpoch                                string                                `json:"counter_epoch,omitempty"`
	CountersSaturated                           *bool                                 `json:"counters_saturated,omitempty"`
	LearnedRules                                *management.LearnedRuleStatus         `json:"learned_rules,omitempty"`
	MediaRules                                  *management.MediaRuleStatus           `json:"media_rules,omitempty"`
	RawPackets                                  *HunterRawPacketStatusJSON            `json:"raw_packets,omitempty"`
	EventLossStatus                             *management.EventLossStatus           `json:"event_loss_status,omitempty"`
	ProcessorSelection                          *management.ProcessorSelectionStatus  `json:"processor_selection,omitempty"`
	RTPEBPF                                     *management.MediaAdmissionStatus      `json:"rtp_ebpf,omitempty"`
	Detector                                    *management.DetectorTelemetry         `json:"detector,omitempty"`
	PacketsCaptured                             uint64                                `json:"packets_captured"`
	PacketsMatched                              uint64                                `json:"packets_matched"`
	PacketsForwarded                            uint64                                `json:"packets_forwarded"`
	PacketsDropped                              uint64                                `json:"packets_dropped"`
	CaptureLosses                               uint64                                `json:"capture_losses"`
	AnalysisLosses                              uint64                                `json:"analysis_losses"`
	NativeAnalysisLostOriginalRecords           *uint64                               `json:"native_analysis_lost_original_records,omitempty"`
	QueueLosses                                 uint64                                `json:"queue_losses"`
	UnsupportedKindLosses                       uint64                                `json:"unsupported_kind_losses"`
	TransportLosses                             uint64                                `json:"transport_losses"`
	CaptureBufferRegularDrops                   uint64                                `json:"capture_buffer_regular_drops"`
	CaptureBufferSIPDrops                       uint64                                `json:"capture_buffer_sip_drops"`
	CaptureBufferSIPDemotions                   uint64                                `json:"capture_buffer_sip_demotions"`
	SelectionRevalidationRejectedPacketProducts *uint64                               `json:"selection_revalidation_rejected_packet_products,omitempty"`
	SendErrorPacketProducts                     *uint64                               `json:"send_error_packet_products,omitempty"`
	ObservedCaptureBoundaryRefusedAttempts      *uint64                               `json:"observed_capture_boundary_refused_attempts,omitempty"`
	PrequeueBoundaryRefusedPacketProducts       *uint64                               `json:"prequeue_boundary_refused_packet_products,omitempty"`
	QueuedBoundaryRefusedPacketProducts         *uint64                               `json:"queued_boundary_refused_packet_products,omitempty"`
	BestEffortHandedOffPacketProducts           *uint64                               `json:"best_effort_handed_off_packet_products,omitempty"`
	RawDestinationRefusedPacketProducts         *uint64                               `json:"raw_destination_refused_packet_products,omitempty"`
	SelectedPacketProducts                      *uint64                               `json:"selected_packet_products,omitempty"`
	BatchQueueRefusedPacketProducts             *uint64                               `json:"batch_queue_refused_packet_products,omitempty"`
	CaptureQueueRetiredPacketProducts           *uint64                               `json:"capture_queue_retired_packet_products,omitempty"`
	ShutdownDiscardedPacketProducts             *uint64                               `json:"shutdown_discarded_packet_products,omitempty"`
	ManagerRetirementDiscardedPacketProducts    *uint64                               `json:"manager_retirement_discarded_packet_products,omitempty"`
	RetirementDiscards                          *uint64                               `json:"retirement_discards,omitempty"`
	BatchChannelDrops                           uint64                                `json:"batch_channel_drops"`
	CaptureBufferRegularLen                     uint64                                `json:"capture_buffer_regular_len"`
	CaptureBufferRegularCapacity                uint64                                `json:"capture_buffer_regular_capacity"`
	CaptureBufferSIPLen                         uint64                                `json:"capture_buffer_sip_len"`
	CaptureBufferSIPCapacity                    uint64                                `json:"capture_buffer_sip_capacity"`
	CaptureBufferOutputLen                      uint64                                `json:"capture_buffer_output_len"`
	CaptureBufferOutputCapacity                 uint64                                `json:"capture_buffer_output_capacity"`
	BufferBytes                                 uint64                                `json:"buffer_bytes"`
	ActiveFilters                               uint32                                `json:"active_filters"`
	CPUPercent                                  float64                               `json:"cpu_percent"`
	CPUCapacityCores                            float64                               `json:"cpu_capacity_cores,omitempty"`
	MetricsSampleTimeNS                         int64                                 `json:"metrics_sample_time_ns,omitempty"`
	MemoryRSSBytes                              uint64                                `json:"memory_rss_bytes"`
	MemoryRSSAvailable                          bool                                  `json:"memory_rss_available"`
	MemoryLimitBytes                            uint64                                `json:"memory_limit_bytes,omitempty"`
	MemoryLimitState                            management.MemoryLimitState           `json:"memory_limit_state"`
	RTPOwnershipUnresolved                      uint64                                `json:"rtp_ownership_unresolved"`
	RTPOwnershipAmbiguous                       uint64                                `json:"rtp_ownership_ambiguous"`
	IdentityInheritanceSuppressed               uint64                                `json:"identity_inheritance_suppressed"`
	TCPEstablishedIdleRetentions                uint64                                `json:"tcp_established_idle_retentions"`
	TCPPreRearmDiscardedChunks                  uint64                                `json:"tcp_pre_rearm_discarded_chunks"`
	TCPRearmRejectedChunks                      uint64                                `json:"tcp_rearm_rejected_chunks"`
	TCPRearmKeepaliveChunks                     uint64                                `json:"tcp_rearm_keepalive_chunks"`
	TCPOrphanControls                           uint64                                `json:"tcp_orphan_controls"`
	TCPAcceptRejectedControls                   uint64                                `json:"tcp_accept_rejected_controls"`
	TCPReplacementDroppedBytes                  uint64                                `json:"tcp_replacement_dropped_bytes"`

	ForwardingRepresentationRefusedPacketProducts   *uint64 `json:"forwarding_representation_refused_packet_products,omitempty"`
	BestEffortNoStreamPacketProducts                *uint64 `json:"best_effort_no_stream_packet_products,omitempty"`
	BestEffortEncodingErrorPacketProducts           *uint64 `json:"best_effort_encoding_error_packet_products,omitempty"`
	BestEffortDiskWriteFailedPacketProducts         *uint64 `json:"best_effort_disk_write_failed_packet_products,omitempty"`
	BestEffortDiskCapacityRefusedPacketProducts     *uint64 `json:"best_effort_disk_capacity_refused_packet_products,omitempty"`
	DnsAnalysisLostOriginalRecords                  *uint64 `json:"dns_analysis_lost_original_records,omitempty"`
	PacketAnalysisLostOriginalRecords               *uint64 `json:"packet_analysis_lost_original_records,omitempty"`
	BestEffortDiskReplayDiscardedPacketProducts     *uint64 `json:"best_effort_disk_replay_discarded_packet_products,omitempty"`
	ForwardingPayloadRefusedPacketProducts          *uint64 `json:"forwarding_payload_refused_packet_products,omitempty"`
	ForwardingMetadataRefusedPacketProducts         *uint64 `json:"forwarding_metadata_refused_packet_products,omitempty"`
	BestEffortDiskReplayDiscardedUnknownRecords     *uint64 `json:"best_effort_disk_replay_discarded_unknown_records,omitempty"`
	BestEffortDiskShutdownDiscardedUnknownRecords   *uint64 `json:"best_effort_disk_shutdown_discarded_unknown_records,omitempty"`
	BestEffortDiskRetirementDiscardedUnknownRecords *uint64 `json:"best_effort_disk_retirement_discarded_unknown_records,omitempty"`

	ForwardingMetadataEncodingErrorPacketProducts   *uint64 `json:"forwarding_metadata_encoding_error_packet_products,omitempty"`
	NativeOriginalConversionFailedAttempts          *uint64 `json:"native_original_conversion_failed_attempts,omitempty"`
	NativeSIPMetadataRetentionRefusedPacketProducts *uint64 `json:"native_sip_metadata_retention_refused_packet_products,omitempty"`
	ApplicationFilterRejectedPacketProducts         *uint64 `json:"application_filter_rejected_packet_products,omitempty"`
	CaptureQueueDestinationRefusedPacketProducts    *uint64 `json:"capture_queue_destination_refused_packet_products,omitempty"`
	CaptureQueueShutdownRefusedPacketProducts       *uint64 `json:"capture_queue_shutdown_refused_packet_products,omitempty"`
}

// CapabilitiesJSON represents hunter capabilities in JSON-friendly format
type CapabilitiesJSON struct {
	FilterTypes     []string `json:"filter_types,omitempty"`
	MaxBufferSize   uint64   `json:"max_buffer_size,omitempty"`
	GPUAcceleration bool     `json:"gpu_acceleration"`
	AFXDP           bool     `json:"af_xdp"`
}

// TopologyNodeJSON represents a processor node in the topology
type TopologyNodeJSON struct {
	SIPRetry             *management.SIPRetryTelemetry    `json:"sip_retry,omitempty"`
	PCAPWriter           *management.PcapWriterTelemetry  `json:"pcap_writer,omitempty"`
	ForwardingCounters   *management.ForwardingCounters   `json:"forwarding_counters,omitempty"`
	PacketWorkCounters   *management.PacketWorkCounters   `json:"packet_work_counters,omitempty"`
	RawPacketReceiver    *RawPacketReceiverJSON           `json:"raw_packet_receiver,omitempty"`
	PacketBatchReports   *management.PacketBatchReportSet `json:"packet_batch_reports,omitempty"`
	ProcessorID          string                           `json:"processor_id"`
	Address              string                           `json:"address"`
	Status               string                           `json:"status"`
	UpstreamProcessor    string                           `json:"upstream_processor,omitempty"`
	HierarchyDepth       uint32                           `json:"hierarchy_depth"`
	Reachable            bool                             `json:"reachable"`
	UnreachableReason    string                           `json:"unreachable_reason,omitempty"`
	Hunters              []*HunterJSON                    `json:"hunters,omitempty"`
	DownstreamProcessors []*TopologyNodeJSON              `json:"downstream_processors,omitempty"`
}

// StatusResponseToJSON converts a StatusResponse to JSON bytes.
// When pretty is true, output is indented; when false, output is compact.
func StatusResponseToJSON(resp *management.StatusResponse, pretty bool) ([]byte, error) {
	status := &StatusJSON{}

	if resp != nil && resp.ProcessorStats != nil {
		status.SIPRetry = types.CloneSIPRetryTelemetry(resp.ProcessorStats.SipRetry)
		status.PCAPWriter = types.ClonePCAPWriterTelemetry(resp.ProcessorStats.PcapWriter)
		status.PacketWorkCounters = types.ClonePacketWorkCounters(resp.ProcessorStats.PacketWorkCounters)
		status.PacketBatchReports = types.ClonePacketBatchReports(resp.ProcessorStats.PacketBatchReports)
		status.MediaRules = types.CloneMediaRuleStatus(resp.ProcessorStats.MediaRules)
		status.DNSNotices = cloneDNSNoticeStats(resp.ProcessorStats.DnsNotices)
		status.LearnedRules = types.CloneLearnedRuleStatus(resp.ProcessorStats.LearnedRules)
		status.PacketDuplicates = resp.ProcessorStats.PacketDuplicates
		status.RawPackets = processorRawPacketStatusToJSON(resp.ProcessorStats.RawPackets)
		status.UpstreamRoute = types.CloneRouteStatus(resp.ProcessorStats.UpstreamRoute)
		status.ForwardingCounters = types.CloneForwardingCounters(resp.ProcessorStats.GetUpstreamRoute().GetForwardingCounters())
		status.ProcessorID = resp.ProcessorStats.ProcessorId
		status.Status = processorStatusToString(resp.ProcessorStats.Status)
		status.TotalHunters = resp.ProcessorStats.TotalHunters
		status.HealthyHunters = resp.ProcessorStats.HealthyHunters
		status.WarningHunters = resp.ProcessorStats.WarningHunters
		status.ErrorHunters = resp.ProcessorStats.ErrorHunters
		status.TotalPackets = resp.ProcessorStats.TotalPacketsReceived
		status.PacketsForwarded = resp.ProcessorStats.TotalPacketsForwarded
		status.TotalFilters = resp.ProcessorStats.TotalFilters
		status.UpstreamProcessor = resp.ProcessorStats.UpstreamProcessor
		status.LICallCorrelation = resp.ProcessorStats.LiCallCorrelation
		status.LIEncoding = cloneLIEncodingStats(resp.ProcessorStats.LiEncoding)
		status.LIIRIPolicy = cloneLIIRIPolicyStats(resp.ProcessorStats.LiIriPolicy)
		status.LIDelivery = cloneLIDeliveryStats(resp.ProcessorStats.LiDelivery)
		status.LIDefinitions = cloneLIDefinitionStats(resp.ProcessorStats.LiDefinitions)
		status.LIStartupSync = cloneLIStartupSyncStats(resp.ProcessorStats.LiStartupSync)
		status.LIReconciliation = cloneLIReconciliationStats(resp.ProcessorStats.LiReconciliation)
		status.Storage = resp.ProcessorStats.Storage
		status.RTPEBPF = types.CloneMediaAdmissionStatus(resp.ProcessorStats.RtpEbpf)
	}

	return output.MarshalJSONPretty(status, pretty)
}

// Administrative snapshots retain independently scoped metadata and detached
// future/unknown fields, including nested reconciliation failure details.
func cloneLIDefinitionStats(value *management.LIDefinitionStats) *management.LIDefinitionStats {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.LIDefinitionStats)
}
func cloneLIStartupSyncStats(value *management.LIStartupSyncStats) *management.LIStartupSyncStats {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.LIStartupSyncStats)
}
func cloneLIReconciliationStats(value *management.LIReconciliationStats) *management.LIReconciliationStats {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.LIReconciliationStats)
}

// Whole-message copies preserve future owner metadata and unknown wire backing.
func cloneLIEncodingStats(value *management.LIEncodingStats) *management.LIEncodingStats {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.LIEncodingStats)
}
func cloneLIIRIPolicyStats(value *management.LIIRIPolicyStats) *management.LIIRIPolicyStats {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.LIIRIPolicyStats)
}

// cloneLIDeliveryStats preserves independent client and destination diagnostics,
// including future metadata and unknown fields, without sharing nested backing.
func cloneLIDeliveryStats(value *management.LIDeliveryStats) *management.LIDeliveryStats {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.LIDeliveryStats)
}

// cloneDNSNoticeStats preserves unavailable and future owner metadata without
// sharing nested snapshots with the producer. The four lifetimes stay separate.
func cloneDNSNoticeStats(value *management.DNSNoticeStats) *management.DNSNoticeStats {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.DNSNoticeStats)
}

// HuntersToJSON converts a slice of ConnectedHunter to JSON bytes.
// When pretty is true, output is indented; when false, output is compact.
func HuntersToJSON(hunters []*management.ConnectedHunter, pretty bool) ([]byte, error) {
	result := make([]*HunterJSON, len(hunters))
	for i, h := range hunters {
		result[i] = hunterToJSON(h)
	}
	return output.MarshalJSONPretty(result, pretty)
}

// HunterToJSON converts a single ConnectedHunter to JSON bytes.
// When pretty is true, output is indented; when false, output is compact.
func HunterToJSON(hunter *management.ConnectedHunter, pretty bool) ([]byte, error) {
	return output.MarshalJSONPretty(hunterToJSON(hunter), pretty)
}

// TopologyToJSON converts a TopologyResponse to JSON bytes.
// When pretty is true, output is indented; when false, output is compact.
func TopologyToJSON(resp *management.TopologyResponse, pretty bool) ([]byte, error) {
	if resp.Processor == nil {
		return output.MarshalJSONPretty(nil, pretty)
	}
	node := processorNodeToJSON(resp.Processor)
	return output.MarshalJSONPretty(node, pretty)
}

func hunterToJSON(h *management.ConnectedHunter) *HunterJSON {
	hunter := &HunterJSON{
		PacketReceiptCounters: types.ClonePacketReceiptCounters(h.PacketReceiptCounters),
		HunterID:              h.HunterId,
		Hostname:              h.Hostname,
		RemoteAddr:            h.RemoteAddr,
		Status:                hunterStatusToString(h.Status),
		ConnectedDuration:     h.ConnectedDurationSec,
		Interfaces:            h.Interfaces,
	}

	if h.SourceStatsReported != nil {
		reported := *h.SourceStatsReported
		hunter.SourceStatsReported = &reported
	}

	if h.Stats != nil {
		hunter.Stats = &HunterStatsJSON{
			TCPCounters:               processorcount.CloneMetadata(h.Stats.TcpCounters),
			PCAPWriter:                types.ClonePCAPWriterTelemetry(h.Stats.PcapWriter),
			MediaRules:                types.CloneMediaRuleStatus(h.Stats.MediaRules),
			LearnedRules:              types.CloneLearnedRuleStatus(h.Stats.LearnedRules),
			RawPackets:                hunterRawPacketStatusToJSON(h.Stats.RawPackets),
			PacketQueues:              types.ClonePacketQueueTelemetry(h.Stats.PacketQueues),
			Fragments:                 types.CloneFragmentTelemetry(h.Stats.Fragments),
			EventLossStatus:           types.CloneEventLossStatus(h.Stats.EventLossStatus),
			ProcessorSelection:        h.Stats.ProcessorSelection,
			RTPEBPF:                   types.CloneMediaAdmissionStatus(h.Stats.RtpEbpf),
			Detector:                  h.Stats.Detector,
			PacketsCaptured:           h.Stats.PacketsCaptured,
			PacketsMatched:            h.Stats.PacketsMatched,
			PacketsForwarded:          h.Stats.PacketsForwarded,
			PacketsDropped:            h.Stats.PacketsDropped,
			CounterEpoch:              h.Stats.CounterEpoch,
			CountersSaturated:         types.CloneOptionalBool(h.Stats.CountersSaturated),
			CaptureLosses:             h.Stats.CaptureLosses,
			AnalysisLosses:            h.Stats.AnalysisLosses,
			QueueLosses:               h.Stats.QueueLosses,
			UnsupportedKindLosses:     h.Stats.UnsupportedKindLosses,
			TransportLosses:           h.Stats.TransportLosses,
			CaptureBufferRegularDrops: h.Stats.CaptureBufferRegularDrops,
			CaptureBufferSIPDrops:     h.Stats.CaptureBufferSipDrops,
			CaptureBufferSIPDemotions: h.Stats.CaptureBufferSipDemotions,
			BatchChannelDrops:         h.Stats.BatchChannelDrops,
			SelectionRevalidationRejectedPacketProducts: types.CloneOptionalUint64(h.Stats.SelectionRevalidationRejectedPacketProducts),
			SendErrorPacketProducts:                     types.CloneOptionalUint64(h.Stats.SendErrorPacketProducts),
			ObservedCaptureBoundaryRefusedAttempts:      types.CloneOptionalUint64(h.Stats.ObservedCaptureBoundaryRefusedAttempts),
			PrequeueBoundaryRefusedPacketProducts:       types.CloneOptionalUint64(h.Stats.PrequeueBoundaryRefusedPacketProducts),
			NativeAnalysisLostOriginalRecords:           types.CloneOptionalUint64(h.Stats.NativeAnalysisLostOriginalRecords),
			QueuedBoundaryRefusedPacketProducts:         types.CloneOptionalUint64(h.Stats.QueuedBoundaryRefusedPacketProducts),
			BestEffortHandedOffPacketProducts:           types.CloneOptionalUint64(h.Stats.BestEffortHandedOffPacketProducts),
			RawDestinationRefusedPacketProducts:         types.CloneOptionalUint64(h.Stats.RawDestinationRefusedPacketProducts),
			SelectedPacketProducts:                      types.CloneOptionalUint64(h.Stats.SelectedPacketProducts),
			BatchQueueRefusedPacketProducts:             h.Stats.BatchQueueRefusedPacketProducts,
			CaptureQueueRetiredPacketProducts:           h.Stats.CaptureQueueRetiredPacketProducts,
			ShutdownDiscardedPacketProducts:             types.CloneOptionalUint64(h.Stats.ShutdownDiscardedPacketProducts),
			ManagerRetirementDiscardedPacketProducts:    types.CloneOptionalUint64(h.Stats.ManagerRetirementDiscardedPacketProducts),
			RetirementDiscards:                          h.Stats.RetirementDiscards,
			CaptureBufferRegularLen:                     h.Stats.CaptureBufferRegularLen,
			CaptureBufferRegularCapacity:                h.Stats.CaptureBufferRegularCapacity,
			CaptureBufferSIPLen:                         h.Stats.CaptureBufferSipLen,
			CaptureBufferSIPCapacity:                    h.Stats.CaptureBufferSipCapacity,
			CaptureBufferOutputLen:                      h.Stats.CaptureBufferOutputLen,
			CaptureBufferOutputCapacity:                 h.Stats.CaptureBufferOutputCapacity,
			BufferBytes:                                 h.Stats.BufferBytes,
			ActiveFilters:                               h.Stats.ActiveFilters,
			CPUPercent:                                  float64(h.Stats.CpuPercent),
			CPUCapacityCores:                            h.Stats.CpuCapacityCores,
			MetricsSampleTimeNS:                         h.Stats.MetricsSampleTimeNs,
			MemoryRSSBytes:                              h.Stats.MemoryRssBytes,
			MemoryRSSAvailable:                          h.Stats.MemoryRssAvailable,
			MemoryLimitBytes:                            h.Stats.MemoryLimitBytes,
			MemoryLimitState:                            h.Stats.MemoryLimitState,
			RTPOwnershipUnresolved:                      h.Stats.RtpOwnershipUnresolved,
			RTPOwnershipAmbiguous:                       h.Stats.RtpOwnershipAmbiguous,
			IdentityInheritanceSuppressed:               h.Stats.IdentityInheritanceSuppressed,
			TCPEstablishedIdleRetentions:                h.Stats.TcpEstablishedIdleRetentions,
			TCPPreRearmDiscardedChunks:                  h.Stats.TcpPreRearmDiscardedChunks,
			TCPRearmRejectedChunks:                      h.Stats.TcpRearmRejectedChunks,
			TCPRearmKeepaliveChunks:                     h.Stats.TcpRearmKeepaliveChunks,
			TCPOrphanControls:                           h.Stats.TcpOrphanControls,
			TCPAcceptRejectedControls:                   h.Stats.TcpAcceptRejectedControls,
			TCPReplacementDroppedBytes:                  h.Stats.TcpReplacementDroppedBytes,

			ForwardingRepresentationRefusedPacketProducts:   types.CloneOptionalUint64(h.Stats.ForwardingRepresentationRefusedPacketProducts),
			BestEffortNoStreamPacketProducts:                types.CloneOptionalUint64(h.Stats.BestEffortNoStreamPacketProducts),
			BestEffortEncodingErrorPacketProducts:           types.CloneOptionalUint64(h.Stats.BestEffortEncodingErrorPacketProducts),
			BestEffortDiskWriteFailedPacketProducts:         types.CloneOptionalUint64(h.Stats.BestEffortDiskWriteFailedPacketProducts),
			BestEffortDiskCapacityRefusedPacketProducts:     types.CloneOptionalUint64(h.Stats.BestEffortDiskCapacityRefusedPacketProducts),
			DnsAnalysisLostOriginalRecords:                  types.CloneOptionalUint64(h.Stats.DnsAnalysisLostOriginalRecords),
			PacketAnalysisLostOriginalRecords:               types.CloneOptionalUint64(h.Stats.PacketAnalysisLostOriginalRecords),
			BestEffortDiskReplayDiscardedPacketProducts:     types.CloneOptionalUint64(h.Stats.BestEffortDiskReplayDiscardedPacketProducts),
			ForwardingPayloadRefusedPacketProducts:          types.CloneOptionalUint64(h.Stats.ForwardingPayloadRefusedPacketProducts),
			ForwardingMetadataRefusedPacketProducts:         types.CloneOptionalUint64(h.Stats.ForwardingMetadataRefusedPacketProducts),
			BestEffortDiskReplayDiscardedUnknownRecords:     types.CloneOptionalUint64(h.Stats.BestEffortDiskReplayDiscardedUnknownRecords),
			BestEffortDiskShutdownDiscardedUnknownRecords:   types.CloneOptionalUint64(h.Stats.BestEffortDiskShutdownDiscardedUnknownRecords),
			BestEffortDiskRetirementDiscardedUnknownRecords: types.CloneOptionalUint64(h.Stats.BestEffortDiskRetirementDiscardedUnknownRecords),

			ForwardingMetadataEncodingErrorPacketProducts:   types.CloneOptionalUint64(h.Stats.ForwardingMetadataEncodingErrorPacketProducts),
			NativeOriginalConversionFailedAttempts:          types.CloneOptionalUint64(h.Stats.NativeOriginalConversionFailedAttempts),
			NativeSIPMetadataRetentionRefusedPacketProducts: types.CloneOptionalUint64(h.Stats.NativeSipMetadataRetentionRefusedPacketProducts),
			ApplicationFilterRejectedPacketProducts:         types.CloneOptionalUint64(h.Stats.ApplicationFilterRejectedPacketProducts),
			CaptureQueueDestinationRefusedPacketProducts:    types.CloneOptionalUint64(h.Stats.CaptureQueueDestinationRefusedPacketProducts),
			CaptureQueueShutdownRefusedPacketProducts:       types.CloneOptionalUint64(h.Stats.CaptureQueueShutdownRefusedPacketProducts),
		}
	}

	if h.Capabilities != nil {
		hunter.Capabilities = &CapabilitiesJSON{
			FilterTypes:     h.Capabilities.FilterTypes,
			MaxBufferSize:   h.Capabilities.MaxBufferSize,
			GPUAcceleration: h.Capabilities.GpuAcceleration,
			AFXDP:           h.Capabilities.AfXdp,
		}
	}

	return hunter
}

func processorNodeToJSON(node *management.ProcessorNode) *TopologyNodeJSON {
	result := &TopologyNodeJSON{
		SIPRetry:           types.CloneSIPRetryTelemetry(node.SipRetry),
		PCAPWriter:         types.ClonePCAPWriterTelemetry(node.PcapWriter),
		ForwardingCounters: types.CloneForwardingCounters(node.ForwardingCounters),
		PacketWorkCounters: types.ClonePacketWorkCounters(node.PacketWorkCounters),
		RawPacketReceiver:  rawPacketReceiverToJSON(node.RawPacketReceiver),
		PacketBatchReports: types.ClonePacketBatchReports(node.PacketBatchReports),
		ProcessorID:        node.ProcessorId,
		Address:            node.Address,
		Status:             processorStatusToString(node.Status),
		UpstreamProcessor:  node.UpstreamProcessor,
		HierarchyDepth:     node.HierarchyDepth,
		Reachable:          node.Reachable,
		UnreachableReason:  node.UnreachableReason,
	}

	if len(node.Hunters) > 0 {
		result.Hunters = make([]*HunterJSON, len(node.Hunters))
		for i, h := range node.Hunters {
			result.Hunters[i] = hunterToJSON(h)
		}
	}

	if len(node.DownstreamProcessors) > 0 {
		result.DownstreamProcessors = make([]*TopologyNodeJSON, len(node.DownstreamProcessors))
		for i, p := range node.DownstreamProcessors {
			result.DownstreamProcessors[i] = processorNodeToJSON(p)
		}
	}

	return result
}

func hunterStatusToString(status management.HunterStatus) string {
	switch status {
	case management.HunterStatus_STATUS_HEALTHY:
		return "healthy"
	case management.HunterStatus_STATUS_WARNING:
		return "warning"
	case management.HunterStatus_STATUS_ERROR:
		return "error"
	case management.HunterStatus_STATUS_STOPPING:
		return "stopping"
	default:
		return "unknown"
	}
}

func processorStatusToString(status management.ProcessorStatus) string {
	switch status {
	case management.ProcessorStatus_PROCESSOR_HEALTHY:
		return "healthy"
	case management.ProcessorStatus_PROCESSOR_WARNING:
		return "warning"
	case management.ProcessorStatus_PROCESSOR_ERROR:
		return "error"
	default:
		return "unknown"
	}
}

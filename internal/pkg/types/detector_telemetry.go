package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"google.golang.org/protobuf/proto"
)

// CloneDetectorTelemetry preserves unavailable data and detaches a received
// snapshot, including additive fields unknown to presentation code.
func CloneDetectorTelemetry(value *management.DetectorTelemetry) *management.DetectorTelemetry {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.DetectorTelemetry)
}

// CloneHunterTelemetrySnapshots owns the list and its diagnostic messages.
// Other fields retain their existing ownership contracts.
func CloneHunterTelemetrySnapshots(hunters []HunterInfo) []HunterInfo {
	result := append([]HunterInfo(nil), hunters...)
	for i := range result {
		result[i].MediaAdmission = CloneMediaAdmissionStatus(result[i].MediaAdmission)
		result[i].MediaRules = CloneMediaRuleStatus(result[i].MediaRules)
		result[i].LearnedRules = CloneLearnedRuleStatus(result[i].LearnedRules)
		result[i].TCPCounters = processorcount.CloneMetadata(result[i].TCPCounters)
		result[i].PacketReceiptCounters = ClonePacketReceiptCounters(result[i].PacketReceiptCounters)
		result[i].CountersSaturated = CloneOptionalBool(result[i].CountersSaturated)
		result[i].RawPackets = CloneHunterRawPacketStatus(result[i].RawPackets)
		result[i].EventLossStatus = CloneEventLossStatus(result[i].EventLossStatus)
		result[i].PCAPWriter = ClonePCAPWriterTelemetry(result[i].PCAPWriter)
		result[i].PacketQueues = ClonePacketQueueTelemetry(result[i].PacketQueues)
		result[i].Fragments = CloneFragmentTelemetry(result[i].Fragments)
		result[i].Detector = CloneDetectorTelemetry(result[i].Detector)
		result[i].ProcessorSelection = CloneProcessorSelection(result[i].ProcessorSelection)
	}
	return result
}

// CloneOptionalBool retains unknown versus explicitly measured false while
// detaching a diagnostic snapshot from its producer.
func CloneOptionalBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	return proto.Bool(*value)
}

package types

import (
	"github.com/endorses/lippycat/api/gen/management"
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

// CloneHunterTelemetrySnapshots owns the list and its detector/selection messages.
// Other fields retain their existing ownership contracts.
func CloneHunterTelemetrySnapshots(hunters []HunterInfo) []HunterInfo {
	result := append([]HunterInfo(nil), hunters...)
	for i := range result {
		result[i].Detector = CloneDetectorTelemetry(result[i].Detector)
		result[i].ProcessorSelection = CloneProcessorSelection(result[i].ProcessorSelection)
	}
	return result
}

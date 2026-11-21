package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"google.golang.org/protobuf/proto"
)

// These snapshots preserve additive diagnostic fields, including unknown fields.
// Counter qualification never changes the availability of gauges or rule authority.
func CloneMediaAdmissionStatus(value *management.MediaAdmissionStatus) *management.MediaAdmissionStatus {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.MediaAdmissionStatus)
}

func CloneMediaRuleStatus(value *management.MediaRuleStatus) *management.MediaRuleStatus {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.MediaRuleStatus)
}

func CloneLearnedRuleStatus(value *management.LearnedRuleStatus) *management.LearnedRuleStatus {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.LearnedRuleStatus)
}

// SetHunterAdmissionDiagnostics replaces the whole optional snapshots, so an
// absent report clears the preceding source's diagnostics.
func SetHunterAdmissionDiagnostics(hunter *HunterInfo, stats *management.HunterStats) {
	hunter.MediaAdmission = CloneMediaAdmissionStatus(stats.GetRtpEbpf())
	hunter.MediaRules = CloneMediaRuleStatus(stats.GetMediaRules())
	hunter.LearnedRules = CloneLearnedRuleStatus(stats.GetLearnedRules())
}

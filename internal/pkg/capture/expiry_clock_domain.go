package capture

import "github.com/endorses/lippycat/internal/pkg/clockdomain"

// ExpiryClockDomain identifies local finite-file provenance without inspecting
// packet layers or treating a supplied timestamp alone as proof of replay.
func ExpiryClockDomain(info PacketInfo) clockdomain.Domain {
	if info.SourcePath != "" || info.Provenance != nil || info.ObservationScope.InputFile() != "" {
		return clockdomain.Replay
	}
	return clockdomain.Live
}

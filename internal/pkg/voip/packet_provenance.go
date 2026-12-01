//go:build hunter || tap || all

package voip

import (
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
)

// The byte at the end of a TCP message can arrive before an earlier gap. The
// completing byte supplies the capture timestamp, but replay progress covers
// all physical contributors, including the late segment or fragment.
func tcpSIPObservationProgress(origin pipeline.SourceProvenance, originals *TCPContributors) (time.Time, bool) {
	progress := origin.ObservationTime
	if origin.ObservationTimeKnown && origin.InputFile != "" {
		for _, original := range originals.Records() {
			at := original.CaptureInfo().Timestamp
			if at.After(progress) {
				progress = at
			}
		}
	}
	return progress, origin.ObservationTimeKnown
}

// Preserve supplied file facts without inferring replay from protocol selection
// or from a display interface name. Embedded capture scope is a valid fallback.
func envelopeForObservedVoIPPacket(info capture.PacketInfo) *pipeline.PacketEnvelope {
	scope := info.ObservationScope
	if !scope.Available() {
		scope = capture.PacketObservationScope(info.Packet)
	}
	kind := pipeline.SourceLiveCapture
	if info.SourcePath != "" || scope.InputFile() != "" || info.Provenance != nil {
		kind = pipeline.SourcePCAPReplay
	}
	return captureadapter.FromPacketInfo(info, kind)
}

// A synthesized SIP packet retains the completing record's origin, but its
// bytes cannot claim the original segment's backing locator.
func derivedVoIPPacketProvenance(origin *offline.PacketProvenance, info capture.PacketInfo) *offline.PacketProvenance {
	if origin == nil {
		return nil
	}
	derived := *origin
	derived.Locator = offline.Locator{}
	derived.Derived = true
	derived.EffectiveLinkType = info.LinkType
	derived.EffectiveCapture = info.Packet.Metadata().CaptureInfo
	return &derived
}

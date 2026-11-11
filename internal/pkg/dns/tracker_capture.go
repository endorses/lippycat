//go:build cli || hunter || all

package dns

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// These adapters own local capture lifetimes. Keep supplied physical/file facts;
// Local identifies this capture owner only when no remote node was supplied.
// Missing interface/file/domain identity is refused by the tracker.
func legacyQueryCaptureScope(info capture.PacketInfo) (observationscope.Scope, error) {
	scope := info.ObservationScope
	stamped := capture.PacketObservationScope(info.Packet)
	if scope.Available() && stamped.Available() && scope != stamped {
		return observationscope.Scope{}, observationscope.ErrInvalidScope
	}
	if !scope.Available() {
		scope = stamped
	}
	facts := scope.Facts()
	if facts.NodeID == "" {
		facts.NodeID = "Local"
	}
	if facts.InterfaceName == "" {
		facts.InterfaceName = info.Interface
	}
	if facts.InputFile == "" {
		facts.InputFile = info.SourcePath
	}
	if info.SourcePath != "" {
		if !facts.FileArgumentIndexKnown {
			facts.FileArgumentIndex = info.SourceIndex
			facts.FileArgumentIndexKnown = true
		}
		if !facts.FileInterfaceIDKnown {
			facts.FileInterfaceID = info.SourceInterfaceID
			facts.FileInterfaceIDKnown = true
		}
	}
	return observationscope.New(facts)
}

// ObserveCaptureInfo advances supplied replay high-water before demand while
// preserving the original packet's physical timestamp for correlation and RTT.
func (qt *QueryTracker) ObserveCaptureInfo(info capture.PacketInfo, metadata *types.DNSMetadata) bool {
	if qt == nil {
		return false
	}
	if info.ObservationTimeKnown {
		qt.Advance(info.ObservationTime)
	}
	scope, err := legacyQueryCaptureScope(info)
	if err != nil {
		return false
	}
	return qt.ObserveCapturePacket(scope, info.Packet, metadata)
}

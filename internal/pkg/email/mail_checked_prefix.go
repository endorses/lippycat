//go:build hunter || tap || all

package email

import (
	"bytes"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
)

// mailCheckedEncapsulation preserves the source owner's complete checked path
// independently of immutable observation facts. Legacy unavailable paths stay
// unavailable; present claims cannot replace contradictory/incomplete evidence.
func mailCheckedEncapsulation(info capture.PacketInfo) (observationscope.Scope, error) {
	supplied := info.NativeEncapsulationScope
	if supplied.Available() {
		if err := captureadapter.ValidateNativeEncapsulationScope(supplied); err != nil {
			return observationscope.Scope{}, err
		}
	}
	var checked observationscope.Scope
	if original := info.OriginalRecord(); original != nil {
		view, err := packetview.Apply(original.Data(), original.LinkType(), original.Recipe())
		if err != nil {
			return checked, fmt.Errorf("check native mail original recipe: %w", err)
		}
		if info.Packet == nil || view.LinkType != info.LinkType || !bytes.Equal(view.Packet.Data(), info.Packet.Data()) {
			return checked, fmt.Errorf("native mail view differs from original recipe: %w", observationscope.ErrInvalidScope)
		}
		var known bool
		checked, known = capture.OriginalPacketEncapsulation(original)
		if !known {
			return checked, fmt.Errorf("native mail original path unavailable: %w", observationscope.ErrInvalidScope)
		}
		if capture.HasPacketEncapsulationStamp(info.Packet) {
			actual, known := mailPacketCheckedPath(info)
			if !known || actual != checked {
				return observationscope.Scope{}, fmt.Errorf("native mail original path differs from packet stamp: %w", observationscope.ErrInvalidScope)
			}
		}
	} else if info.Packet != nil && len(info.Packet.Data()) != 0 && (info.Provenance == nil || !info.Provenance.Derived || capture.HasPacketEncapsulationStamp(info.Packet)) {
		// Use bounded outer decoding and retain immutable source-owned stamps,
		// rather than forcing a caller's application decoder or guessing a
		// stripped prefix from representative reconstructed bytes.
		checked, _ = mailPacketCheckedPath(info)
	}
	if supplied.Available() && (!checked.Available() || supplied != checked) {
		return observationscope.Scope{}, fmt.Errorf("native mail checked path differs from capture: %w", observationscope.ErrInvalidScope)
	}
	if !checked.Available() && (info.ObservationScope.Available() || capture.PacketObservationScope(info.Packet).Available() || info.SourcePath != "" || info.Provenance != nil || capture.HasPacketEncapsulationStamp(info.Packet)) {
		return observationscope.Scope{}, fmt.Errorf("native mail physical path unavailable: %w", observationscope.ErrInvalidScope)
	}
	return checked, nil
}

func mailPacketCheckedPath(info capture.PacketInfo) (observationscope.Scope, bool) {
	view := packetview.DecodeOuter(info.Packet.Data(), info.LinkType)
	*view.Packet.Metadata() = *info.Packet.Metadata()
	if view.Status != packetview.Terminal {
		return observationscope.Scope{}, false
	}
	return capture.PacketEncapsulationScope(view.Packet)
}

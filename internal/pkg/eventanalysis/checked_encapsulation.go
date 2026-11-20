package eventanalysis

import (
	"bytes"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func validateCheckedEncapsulation(scope observationscope.Scope) error {
	if !scope.Available() {
		return nil // Legacy input has no checked path, unlike known empty.
	}
	layers, known := scope.Encapsulation()
	closed, err := observationscope.New(observationscope.Facts{EncapsulationKnown: known, Layers: layers})
	if err != nil || !known || closed != scope {
		return fmt.Errorf("checked packet encapsulation: %w", observationscope.ErrInvalidScope)
	}
	return nil
}

func sourceWithCheckedEncapsulation(source Source, supplied observationscope.Scope, packet gopacket.Packet, link layers.LinkType, original *capture.OriginalRecord, representative bool) (Source, error) {
	if err := validateCheckedEncapsulation(source.CheckedEncapsulationScope); err != nil {
		return source, err
	}
	if err := validateCheckedEncapsulation(supplied); err != nil {
		return source, err
	}
	var checked observationscope.Scope
	if original != nil {
		view, err := packetview.Apply(original.Data(), original.LinkType(), original.Recipe())
		if err != nil {
			return source, fmt.Errorf("check original packet recipe: %w", err)
		}
		if packet == nil || view.LinkType != link || !bytes.Equal(view.Packet.Data(), packet.Data()) {
			return source, fmt.Errorf("analysis packet differs from original recipe: %w", observationscope.ErrInvalidScope)
		}
		var known bool
		checked, known = capture.OriginalPacketEncapsulation(original)
		if !known {
			return source, fmt.Errorf("original packet encapsulation unavailable: %w", observationscope.ErrInvalidScope)
		}
	} else if !representative && packet != nil && len(packet.Data()) != 0 {
		// Inspect bounded outer layers without forcing a borrowed lazy decoder.
		// Retain the existing source-owned stripped-prefix stamp independently
		// of the decoder's visible layers.
		bounded := packetview.DecodeOuter(packet.Data(), link)
		*bounded.Packet.Metadata() = *packet.Metadata()
		if bounded.Status == packetview.Terminal {
			checked, _ = capture.PacketEncapsulationScope(bounded.Packet)
		}
	}
	if supplied.Available() {
		if !checked.Available() || supplied != checked {
			return source, fmt.Errorf("native packet encapsulation differs from checked bytes: %w", observationscope.ErrInvalidScope)
		}
	}
	if source.CheckedEncapsulationScope.Available() && checked.Available() && source.CheckedEncapsulationScope != checked {
		return source, fmt.Errorf("source packet encapsulation differs from checked path: %w", observationscope.ErrInvalidScope)
	}
	if source.CheckedEncapsulationScope.Available() && !checked.Available() && (representative || packet != nil && len(packet.Data()) != 0) {
		return source, fmt.Errorf("source packet encapsulation unavailable from actual bytes: %w", observationscope.ErrInvalidScope)
	}
	if !source.CheckedEncapsulationScope.Available() {
		source.CheckedEncapsulationScope = checked
	}
	return source, nil
}

//go:build processor || tap || all

package processor

import (
	"fmt"
	"slices"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

// preparedTCPOriginalEventInputs borrows one verified packet product's physical
// observations. Packet custody and duplicate selection still own the product as
// a group. Fragmented records use their existing logical analysis path.
func preparedTCPOriginalEventInputs(envelope *pipeline.PacketEnvelope, input capture.PacketInfo) ([]capture.PacketInfo, error) {
	if len(envelope.TCPOriginals) == 0 || len(envelope.TCPOriginalFragmentCompletions) != 0 {
		return nil, nil
	}
	if input.Provenance == nil || !input.Provenance.Derived || input.Original != nil ||
		len(envelope.TCPOriginals) != len(envelope.TCPOriginalOrdinals) ||
		len(envelope.TCPOriginals) > packetwire.MaxOfflineTCPOriginalRecords {
		return nil, fmt.Errorf("physical TCP SIP event records differ from their admitted group")
	}
	records := make([]packetview.TCPOriginalRecord, len(envelope.TCPOriginals))
	for i, original := range envelope.TCPOriginals {
		ordinal, ci := envelope.TCPOriginalOrdinals[i], original.CaptureInfo()
		if original == nil || original.LinkType() != input.Provenance.OriginalLinkType ||
			len(original.Recipe().Steps) != 0 || ci.Timestamp.IsZero() || ci.Timestamp.After(input.ObservationTime) ||
			ci.InterfaceIndex != input.Provenance.OriginalCapture.InterfaceIndex ||
			i > 0 && ordinal <= records[i-1].PhysicalOrdinal {
			return nil, fmt.Errorf("physical TCP SIP event record %d differs from its admitted original", i)
		}
		records[i] = packetview.TCPOriginalRecord{Data: original.Data(), Capture: ci, PhysicalOrdinal: ordinal}
	}
	_, path, err := capture.VerifyOfflineTCPSIPOriginals(records, envelope.Data, *input.Provenance)
	if err != nil {
		return nil, fmt.Errorf("verify physical TCP SIP event coverage: %w", err)
	}
	pathLayers, pathKnown := path.Encapsulation()
	scopeLayers, scopeKnown := input.ObservationScope.Encapsulation()
	if pathKnown != scopeKnown || !slices.Equal(pathLayers, scopeLayers) ||
		path.IPVersion() != input.ObservationScope.IPVersion() {
		return nil, fmt.Errorf("physical TCP SIP event records differ from the admitted encapsulation")
	}

	physical := make([]capture.PacketInfo, len(records))
	for i, record := range records {
		original := envelope.TCPOriginals[i]
		decoded := packetview.DecodeOuter(original.Data(), original.LinkType()).Packet
		decoded.Metadata().CaptureInfo = record.Capture
		provenance := *input.Provenance
		provenance.Derived = false
		provenance.PhysicalOrdinal = record.PhysicalOrdinal
		provenance.OriginalCapture, provenance.EffectiveCapture = record.Capture, record.Capture
		provenance.EffectiveLinkType = original.LinkType()
		physical[i] = input
		physical[i].Packet, physical[i].LinkType = decoded, original.LinkType()
		physical[i].Original, physical[i].Provenance = original, &provenance
		physical[i].NativeEncapsulationScope = path
	}
	return physical, nil
}

//go:build processor || tap || all

package processor

import (
	"fmt"
	"slices"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
)

type liveTCPOriginalEvents struct {
	packets    []*data.CapturedPacket
	fragmented capture.VerifiedTCPConnection
}

// prepareLiveTCPOriginalEvents borrows the physical observations after the
// original group has passed authenticated packet ingress. All records must
// still match its checked projection before event analysis sees any of them.
func prepareLiveTCPOriginalEvents(envelope *pipeline.PacketEnvelope) (liveTCPOriginalEvents, error) {
	var out liveTCPOriginalEvents
	proof, source := envelope.LiveTCPProvenance, envelope.Source
	scope := source.ObservationScope
	membership := envelope.TCPOriginalFragmentCompletions
	handle, handleKnown := scope.LiveHandleIndex()
	index, indexKnown := scope.InterfaceIndex()
	if source.Kind != pipeline.SourceGRPC || source.NodeID == "" || scope.NodeID() != source.NodeID ||
		source.ProducerSessionID != scope.ProducerSessionID() || proof == nil || proof.PolicyGeneration == 0 ||
		proof.CaptureEpoch == "" || scope.CaptureEpoch() != proof.CaptureEpoch ||
		!handleKnown || handle != proof.HandleIndex || indexKnown && source.InterfaceIndex != index ||
		source.InterfaceName == "" || scope.InterfaceName() != source.InterfaceName ||
		envelope.LinkType != layers.LinkTypeEthernet || len(envelope.TCPOriginals) == 0 ||
		len(envelope.TCPOriginals) > packetwire.MaxLiveTCPOriginalRecords ||
		len(envelope.TCPOriginals) != len(envelope.TCPOriginalOrdinals) ||
		len(membership) != 0 && len(membership) != len(envelope.TCPOriginals) {
		return out, fmt.Errorf("invalid transported TCP SIP original event group")
	}
	records := make([]packetview.TCPOriginalRecord, len(envelope.TCPOriginals))
	for i, original := range envelope.TCPOriginals {
		ci, ordinal := original.CaptureInfo(), envelope.TCPOriginalOrdinals[i]
		if original == nil || original.LinkType() != layers.LinkTypeEthernet || len(original.Recipe().Steps) != 0 ||
			ci.InterfaceIndex < 0 || uint64(ci.InterfaceIndex) != uint64(source.InterfaceIndex) ||
			i > 0 && ordinal <= records[i-1].PhysicalOrdinal {
			return out, fmt.Errorf("transported TCP SIP event record %d differs from its capture scope", i)
		}
		records[i] = packetview.TCPOriginalRecord{Data: original.Data(), Capture: ci, PhysicalOrdinal: ordinal}
		if len(membership) != 0 {
			records[i].FragmentCompletion = membership[i]
		}
	}
	scopeLayers, scopeKnown := scope.Encapsulation()
	if len(membership) != 0 {
		group, err := capture.VerifyLiveFragmentedTCPSIPConnection(records, envelope.Data, envelope.CaptureTime, proof.CompletionOrdinal)
		if err != nil {
			return out, fmt.Errorf("verify transported TCP SIP fragment event records: %w", err)
		}
		pathLayers, pathKnown := group.Scope().Encapsulation()
		if pathKnown != scopeKnown || !slices.Equal(pathLayers, scopeLayers) {
			return out, fmt.Errorf("transported TCP SIP fragment event records differ from the checked encapsulation")
		}
		out.fragmented = group
		return out, nil
	}

	message, path, err := capture.VerifyLiveTCPSIPOriginals(records, envelope.Data, envelope.CaptureTime, proof.CompletionOrdinal)
	if err != nil {
		return out, fmt.Errorf("verify transported TCP SIP event records: %w", err)
	}
	pathLayers, pathKnown := path.Encapsulation()
	if pathKnown != scopeKnown || !slices.Equal(pathLayers, scopeLayers) || path.IPVersion() != scope.IPVersion() {
		return out, fmt.Errorf("transported TCP SIP event records differ from the checked encapsulation")
	}

	packets := make([]*data.CapturedPacket, len(records))
	for i, record := range records {
		ci := record.Capture
		ns := ci.Timestamp.UnixNano()
		if ns == 0 || !time.Unix(0, ns).Equal(ci.Timestamp) {
			// The legacy event carrier represents an absent timestamp as
			// zero. Retain the logical observation for this group.
			return out, nil
		}
		packets[i] = &data.CapturedPacket{
			Data: record.Data, TimestampNs: ns, LinkType: uint32(layers.LinkTypeEthernet),
			InterfaceName: source.InterfaceName, InterfaceIndex: source.InterfaceIndex,
			CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length),
			Metadata: &data.PacketMetadata{SrcIp: message.SourceIP, DstIp: message.DestinationIP,
				SrcPort: uint32(message.SourcePort), DstPort: uint32(message.DestinationPort), Transport: "TCP"},
		}
	}
	out.packets = packets
	return out, nil
}

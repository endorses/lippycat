package grpcadapter

import (
	"bytes"
	"fmt"
	"math"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/learnedevidence"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"google.golang.org/protobuf/proto"
)

// NativeCapturedPacketCarrier borrows a verified native analysis view for
// synchronous annotation work. TimestampNs is absent, Original recipes are
// already applied, and RADIUS stays on its exact-time native sidecar. This is
// never a wire packet: external writers must use ToCapturedPacket. False skips
// semantic payload unmarshalling, exposing only the envelope's flat flow facts.
func NativeCapturedPacketCarrier(e *pipeline.PacketEnvelope, includeSemanticMetadata ...bool) (*data.CapturedPacket, error) {
	if e == nil {
		return nil, fmt.Errorf("native packet carrier: nil envelope")
	}
	if err := pipeline.ValidateCaptureEvidence(e); err != nil {
		return nil, fmt.Errorf("native capture evidence: %w", err)
	}
	if e.HasCaptureEvidence() {
		if _, err := checkedWireTimestamp(e.CaptureTime, false); err != nil {
			return nil, fmt.Errorf("native capture evidence timestamp: %w", err)
		}
	}
	if e.CaptureLength < 0 || e.OriginalLength < 0 || uint64(e.CaptureLength) > math.MaxUint32 || uint64(e.OriginalLength) > math.MaxUint32 || uint64(e.LinkType) > math.MaxUint32 || e.CaptureLength > e.OriginalLength || e.CaptureLength != len(e.Data) {
		return nil, fmt.Errorf("native capture lengths differ from packet bytes")
	}
	semantic := len(includeSemanticMetadata) == 0 || includeSemanticMetadata[0]
	allowed := true
	if e.Original != nil {
		view, err := packetview.Apply(e.Original.Data(), e.Original.LinkType(), e.Original.Recipe())
		if err != nil {
			return nil, err
		}
		if view.LinkType != e.LinkType || !bytes.Equal(view.Packet.Data(), e.Data) {
			return nil, fmt.Errorf("analysis view differs from original packet recipe")
		}
		allowed = view.Status == packetview.Terminal
		semantic = semantic && allowed
	}
	if e.RADIUS != nil {
		observation := e.RADIUS
		if !observation.Capture.Timestamp.Equal(e.CaptureTime) || observation.Capture.LinkType != e.LinkType || observation.Capture.CapturedLength != e.CaptureLength || observation.Capture.OriginalLength != e.OriginalLength || !bytes.Equal(observation.Packet, e.Data) {
			return nil, fmt.Errorf("RADIUS capture metadata differs from packet envelope")
		}
		if e.Source.PacketProvenance != nil && e.Source.PacketProvenance.Context.TimestampMissing && (observation.Association.Status == radius.AssociationRequest || observation.Association.Status == radius.AssociationUnique) {
			return nil, fmt.Errorf("native RADIUS association has unavailable capture timestamp")
		}
		if err := radius.ValidateNativeProvenance(observation); err != nil {
			return nil, fmt.Errorf("native RADIUS provenance: %w", err)
		}
	}
	p := &data.CapturedPacket{Data: e.Data, LinkType: uint32(e.LinkType), CaptureLength: uint32(e.CaptureLength), OriginalLength: uint32(e.OriginalLength), InterfaceName: e.Source.InterfaceName, InterfaceIndex: e.Source.InterfaceIndex, ObservationDomain: e.Source.ObservationDomain, ObservationDomainKnown: e.Source.ObservationDomainKnown, MatchedFilterIds: append([]string(nil), e.MatchedFilterIDs...), DirectMatchedFilterIds: append([]string(nil), e.DirectMatchedFilterIDs...), InheritedMatchedFilterIds: append([]string(nil), e.InheritedMatchedFilterIDs...), CaptureSelectionProof: append([]byte(nil), e.CaptureSelectionProof...)}
	if e.LearnedCaptureEvidence != nil {
		p.LearnedCaptureEvidence = proto.Clone(e.LearnedCaptureEvidence).(*learnedevidence.LearnedCaptureEvidence)
	}
	if semantic {
		p.TlsKeys = toTLSKeys(e.TLSKeys)
	}
	if e.Metadata != nil && allowed {
		m := e.Metadata
		if m.Encoding != pipeline.MetadataProtobuf {
			return nil, fmt.Errorf("native metadata: unsupported encoding %d", m.Encoding)
		}
		if semantic {
			p.Metadata = &data.PacketMetadata{}
			if err := proto.Unmarshal(m.Payload, p.Metadata); err != nil {
				return nil, fmt.Errorf("decode native packet metadata: %w", err)
			}
		} else {
			p.Metadata = &data.PacketMetadata{SrcIp: m.SourceIP, DstIp: m.DestinationIP, SrcPort: m.SourcePort, DstPort: m.DestinationPort, Transport: m.Transport}
		}
	}
	return p, nil
}

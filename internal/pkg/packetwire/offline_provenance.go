package packetwire

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/encoding/protowire"
)

const OfflineProvenanceVersion uint32 = 1
const OfflineProvenanceFieldNumber protowire.Number = 19

type OfflineRepresentation uint32

const (
	OfflineOriginal              OfflineRepresentation = 1
	OfflineDerivedRepresentative OfflineRepresentation = 2
)

// OfflineProvenance carries file-record facts only. Local backing locators,
// policy authority, full encapsulation scopes and contributor sets are not wire facts.
type OfflineProvenance struct {
	Packet               offline.PacketProvenance
	CaptureEpoch         string // Empty denotes unavailable; encoding never invents an epoch.
	ObservationTime      time.Time
	ObservationTimeKnown bool
	Representation       OfflineRepresentation
}

var ErrOfflineProvenanceUnsupported = errors.New("offline packet provenance has no negotiated external or durable profile")

func RejectOfflineProvenancePacket(packet *data.CapturedPacket) error {
	if packet == nil {
		return nil
	}
	if packet.OfflineTcpOriginals != nil {
		return ErrOfflineTCPOriginalsUnsupported
	}
	if packet.LiveTcpOriginals != nil {
		return ErrLiveTCPOriginalsUnsupported
	}
	if packet.OfflineProvenance != nil {
		return ErrOfflineProvenanceUnsupported
	}
	if packet.OfflineFragmentOriginals != nil {
		return ErrFragmentOriginalsUnsupported
	}
	if packet.LiveFragmentOriginals != nil {
		return ErrLiveFragmentOriginalsUnsupported
	}
	return rejectOfflineWire(packet.ProtoReflect().GetUnknown(), false)
}
func RejectOfflineProvenanceBatch(batch *data.PacketBatch) error {
	if batch == nil {
		return nil
	}
	for i, p := range batch.Packets {
		if err := RejectOfflineProvenancePacket(p); err != nil {
			return fmt.Errorf("packet %d: %w", i, err)
		}
	}
	return RejectOfflineProvenanceBatchWire(batch.ProtoReflect().GetUnknown())
}

// RejectOfflineProvenanceBatchWire scans only batch and packet field headers.
// Sidecar presence fails before parsing or allocating its opaque subtree.
func RejectOfflineProvenanceBatchWire(raw []byte) error { return rejectOfflineWire(raw, true) }
func rejectOfflineWire(raw []byte, batch bool) error {
	for len(raw) > 0 {
		number, kind, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return errors.New("invalid packet provenance wire tag")
		}
		raw = raw[n:]
		if !batch && number == OfflineProvenanceFieldNumber {
			return ErrOfflineProvenanceUnsupported
		}
		if !batch && number == OfflineFragmentOriginalsFieldNumber {
			return ErrFragmentOriginalsUnsupported
		}
		if !batch && number == LiveFragmentOriginalsFieldNumber {
			return ErrLiveFragmentOriginalsUnsupported
		}
		if !batch && number == OfflineTCPOriginalsFieldNumber {
			return ErrOfflineTCPOriginalsUnsupported
		}
		if !batch && number == LiveTCPOriginalsFieldNumber {
			return ErrLiveTCPOriginalsUnsupported
		}
		if batch && number == 4 && kind == protowire.BytesType {
			child, m := protowire.ConsumeBytes(raw)
			if m < 0 {
				return errors.New("invalid packet wire length")
			}
			if err := rejectOfflineWire(child, false); err != nil {
				return err
			}
			raw = raw[m:]
			continue
		}
		if kind == protowire.StartGroupType || kind == protowire.EndGroupType {
			return errors.New("unsupported packet wire group")
		}
		m := protowire.ConsumeFieldValue(number, kind, raw)
		if m < 0 {
			return errors.New("invalid packet provenance wire value")
		}
		raw = raw[m:]
	}
	return nil
}

func exactTimeToProto(at time.Time) *data.OfflineCaptureTime {
	return &data.OfflineCaptureTime{Seconds: at.Unix(), Nanoseconds: uint32(at.Nanosecond())}
}
func exactTimeFromProto(value *data.OfflineCaptureTime) (time.Time, bool, error) {
	if value == nil {
		return time.Time{}, false, nil
	}
	if len(value.ProtoReflect().GetUnknown()) != 0 || value.Nanoseconds >= 1e9 {
		return time.Time{}, false, errors.New("invalid exact capture timestamp")
	}
	at := time.Unix(value.Seconds, int64(value.Nanoseconds)).UTC()
	if at.Unix() != value.Seconds || uint32(at.Nanosecond()) != value.Nanoseconds {
		return time.Time{}, false, errors.New("capture timestamp cannot round trip")
	}
	return at, true, nil
}

// OfflineLegacyTimestamp is a compatibility placeholder, never a time decoder.
// Wide values require the exact sidecar and MUST NOT enter legacy transports.
func OfflineLegacyTimestamp(at time.Time) int64 {
	return exactLegacyTimestamp(at)
}

func exactLegacyTimestamp(at time.Time) int64 {
	ns := at.UnixNano()
	if time.Unix(0, ns).Equal(at) {
		return ns
	}
	return 0
}

func infoToProto(ci gopacket.CaptureInfo, known bool) (*data.OfflineCaptureInfo, error) {
	if ci.CaptureLength < 0 || ci.Length < ci.CaptureLength || ci.InterfaceIndex < 0 || uint64(ci.Length) > math.MaxUint32 || uint64(ci.InterfaceIndex) > math.MaxUint32 {
		return nil, errors.New("invalid offline capture information")
	}
	out := &data.OfflineCaptureInfo{CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length), InterfaceIndex: uint32(ci.InterfaceIndex)}
	if known {
		out.Timestamp = exactTimeToProto(ci.Timestamp)
	} else if !ci.Timestamp.IsZero() {
		return nil, errors.New("missing physical capture time must remain zero")
	}
	return out, nil
}
func infoFromProto(value *data.OfflineCaptureInfo) (gopacket.CaptureInfo, bool, error) {
	if value == nil || len(value.ProtoReflect().GetUnknown()) != 0 || value.CaptureLength > value.OriginalLength || uint64(value.OriginalLength) > uint64(^uint(0)>>1) || uint64(value.InterfaceIndex) > uint64(^uint(0)>>1) {
		return gopacket.CaptureInfo{}, false, errors.New("invalid offline capture information")
	}
	at, known, err := exactTimeFromProto(value.Timestamp)
	return gopacket.CaptureInfo{Timestamp: at, CaptureLength: int(value.CaptureLength), Length: int(value.OriginalLength), InterfaceIndex: int(value.InterfaceIndex)}, known, err
}

func OfflineProvenanceToProto(value OfflineProvenance) (*data.OfflinePacketProvenance, error) {
	p := value.Packet
	c := p.Context
	original, err := infoToProto(p.OriginalCapture, !c.TimestampMissing)
	if err != nil {
		return nil, err
	}
	effective, err := infoToProto(p.EffectiveCapture, true)
	if err != nil {
		return nil, err
	}
	out := &data.OfflinePacketProvenance{Version: OfflineProvenanceVersion, InputFile: p.SourcePath, ArgumentIndex: p.SourceIndex, PhysicalOrdinal: p.PhysicalOrdinal, LogicalSequence: p.LogicalSequence, CaptureEpoch: value.CaptureEpoch,
		Context:         &data.OfflineCaptureContext{Format: uint32(c.Format), ByteOrder: uint32(c.ByteOrder), SectionId: c.SectionID, InterfaceId: c.InterfaceID, LinkType: c.LinkType, Snaplen: c.Snaplen, TimestampResolutionBase: uint32(c.TimestampResolutionBase), TimestampResolutionExponent: uint32(c.TimestampResolutionExponent), TimestampOffset: c.TimestampOffset, TimestampMissing: c.TimestampMissing},
		OriginalCapture: original, OriginalLinkType: uint32(p.OriginalLinkType), EffectiveCapture: effective, EffectiveLinkType: uint32(p.EffectiveLinkType), Derived: p.Derived, Representation: uint32(value.Representation)}
	if value.ObservationTimeKnown {
		out.ObservationTime = exactTimeToProto(value.ObservationTime)
	}
	if _, err := OfflineProvenanceFromProto(out); err != nil {
		return nil, err
	}
	return out, nil
}

func OfflineProvenanceFromProto(value *data.OfflinePacketProvenance) (OfflineProvenance, error) {
	var out OfflineProvenance
	if value == nil || value.Version != OfflineProvenanceVersion || len(value.ProtoReflect().GetUnknown()) != 0 || value.InputFile == "" {
		return out, errors.New("invalid offline provenance version or fields")
	}
	c := value.Context
	if c == nil || len(c.ProtoReflect().GetUnknown()) != 0 || c.Format < 1 || c.Format > 2 || c.ByteOrder < 1 || c.ByteOrder > 2 || c.TimestampResolutionBase != 2 && c.TimestampResolutionBase != 10 || c.TimestampResolutionBase == 2 && c.TimestampResolutionExponent > 63 || c.TimestampResolutionBase == 10 && c.TimestampResolutionExponent > 19 {
		return out, errors.New("invalid offline capture context")
	}
	if c.Format == uint32(offline.CaptureFormatPCAP) && (c.SectionId != 0 || c.InterfaceId != 0 || c.Snaplen == 0 || c.TimestampMissing || c.TimestampOffset != 0 || c.TimestampResolutionBase != 10 || c.TimestampResolutionExponent != 6 && c.TimestampResolutionExponent != 9) {
		return out, errors.New("invalid classic PCAP capture context")
	}
	if c.LinkType != value.OriginalLinkType {
		return out, errors.New("offline context differs from original link type")
	}
	representation := OfflineRepresentation(value.Representation)
	if representation != OfflineOriginal && representation != OfflineDerivedRepresentative || representation == OfflineDerivedRepresentative && !value.Derived {
		return out, errors.New("invalid offline packet representation")
	}
	original, originalKnown, err := infoFromProto(value.OriginalCapture)
	if err != nil {
		return out, err
	}
	effective, effectiveKnown, err := infoFromProto(value.EffectiveCapture)
	if err != nil {
		return out, err
	}
	// A zero PCAPNG snaplen declares no interface cap. Readers and wire
	// admission still enforce their own packet and record bounds.
	if originalKnown == c.TimestampMissing || !effectiveKnown || uint32(original.InterfaceIndex) != c.InterfaceId || c.Snaplen != 0 && uint32(original.CaptureLength) > c.Snaplen {
		return out, errors.New("offline capture time or interface availability mismatch")
	}
	observation, known, err := exactTimeFromProto(value.ObservationTime)
	if err != nil {
		return out, err
	}
	if known && observation.Before(effective.Timestamp) {
		return out, errors.New("offline observation high-water precedes effective capture")
	}
	if !value.Derived && (value.OriginalLinkType != value.EffectiveLinkType || original.CaptureLength != effective.CaptureLength || original.Length != effective.Length || original.InterfaceIndex != effective.InterfaceIndex) {
		return out, errors.New("untransformed offline capture information differs")
	}
	if !value.Derived && originalKnown && !original.Timestamp.Equal(effective.Timestamp) {
		return out, errors.New("untransformed timed capture timestamp differs")
	}
	out = OfflineProvenance{CaptureEpoch: value.CaptureEpoch, ObservationTime: observation, ObservationTimeKnown: known, Representation: representation, Packet: offline.PacketProvenance{Context: offline.CaptureContext{Format: offline.CaptureFormat(c.Format), ByteOrder: offline.CaptureByteOrder(c.ByteOrder), SectionID: c.SectionId, InterfaceID: c.InterfaceId, LinkType: c.LinkType, Snaplen: c.Snaplen, TimestampResolutionBase: uint8(c.TimestampResolutionBase), TimestampResolutionExponent: uint8(c.TimestampResolutionExponent), TimestampOffset: c.TimestampOffset, TimestampMissing: c.TimestampMissing}, SourcePath: value.InputFile, SourceIndex: value.ArgumentIndex, PhysicalOrdinal: value.PhysicalOrdinal, LogicalSequence: value.LogicalSequence, OriginalCapture: original, OriginalLinkType: layers.LinkType(value.OriginalLinkType), EffectiveCapture: effective, EffectiveLinkType: layers.LinkType(value.EffectiveLinkType), Derived: value.Derived}}
	return out, nil
}

// validateOfflinePacketHeader checks exact facts without decoding protocol payloads.
func validateOfflinePacketHeader(packet *data.CapturedPacket) (OfflineProvenance, error) {
	if packet != nil && packet.OfflineTcpOriginals != nil {
		return OfflineProvenance{}, ErrOfflineTCPOriginalsUnsupported
	}
	if packet != nil && packet.OfflineFragmentOriginals != nil {
		return OfflineProvenance{}, ErrFragmentOriginalsUnsupported
	}
	return validateFilePacketHeader(packet)
}

func validateFilePacketHeader(packet *data.CapturedPacket) (OfflineProvenance, error) {
	var none OfflineProvenance
	if packet == nil {
		return none, errors.New("nil offline packet")
	}
	if packet.LiveFragmentOriginals != nil {
		return none, ErrLiveFragmentOriginalsUnsupported
	}
	if packet.LiveTcpOriginals != nil {
		return none, ErrLiveTCPOriginalsUnsupported
	}
	if err := rejectOfflineWire(packet.ProtoReflect().GetUnknown(), false); err != nil {
		return none, err
	}
	value, err := OfflineProvenanceFromProto(packet.OfflineProvenance)
	if err != nil {
		return none, err
	}
	ci, link := value.Packet.OriginalCapture, value.Packet.OriginalLinkType
	if value.Representation == OfflineDerivedRepresentative {
		if packet.PacketViewRecipe != nil {
			return none, errors.New("representative derived packet cannot claim an original recipe")
		}
		ci, link = value.Packet.EffectiveCapture, value.Packet.EffectiveLinkType
	}
	if uint64(ci.CaptureLength) != uint64(len(packet.Data)) || uint32(ci.CaptureLength) != packet.CaptureLength || uint32(ci.Length) != packet.OriginalLength || uint32(ci.InterfaceIndex) != packet.InterfaceIndex || uint32(link) != packet.LinkType {
		return none, errors.New("packet differs from offline capture representation")
	}
	if packet.TimestampNs != OfflineLegacyTimestamp(ci.Timestamp) {
		return none, errors.New("legacy packet timestamp contradicts exact offline timestamp")
	}
	return value, nil
}

func ValidateOfflinePacketProvenance(packet *data.CapturedPacket) (OfflineProvenance, error) {
	if packet != nil && packet.OfflineTcpOriginals != nil {
		return OfflineProvenance{}, ErrOfflineTCPOriginalsUnsupported
	}
	if packet != nil && packet.OfflineFragmentOriginals != nil {
		return OfflineProvenance{}, ErrFragmentOriginalsUnsupported
	}
	return validateFilePacketProvenance(packet)
}

func validateFilePacketProvenance(packet *data.CapturedPacket) (OfflineProvenance, error) {
	value, err := validateFilePacketHeader(packet)
	if err != nil {
		return OfflineProvenance{}, err
	}
	var none OfflineProvenance
	decoded, err := analysisPacket(packet)
	if err != nil {
		return none, err
	}
	effective := value.Packet.EffectiveCapture
	expectedLength := int(packet.OriginalLength)
	if packet.PacketViewRecipe != nil && len(packet.PacketViewRecipe.Steps) > 0 {
		expectedLength = len(decoded.Data())
	}
	if effective.Length != expectedLength {
		return none, errors.New("packet view differs from offline effective original length")
	}
	if decoded.Metadata().CaptureLength != effective.CaptureLength || len(decoded.Data()) != effective.CaptureLength {
		return none, errors.New("packet view differs from offline effective capture")
	}
	if packet.PacketViewRecipe == nil && uint32(value.Packet.EffectiveLinkType) != packet.LinkType {
		return none, errors.New("effective offline link type differs")
	}
	if packet.PacketViewRecipe != nil {
		recipe, err := RecipeFromProto(packet.PacketViewRecipe)
		if err != nil {
			return none, err
		}
		value.Packet.ViewRecipe = &recipe
		// Apply validates recipe semantics; effective link type is independently checked.
		view, err := viewForOffline(packet)
		if err != nil {
			return none, err
		}
		if uint32(view) != uint32(value.Packet.EffectiveLinkType) {
			return none, errors.New("packet recipe differs from offline effective link type")
		}
	}
	return value, nil
}

// AnalysisPacketWithOfflineProvenance is an explicit internal codec. External
// admission remains refused, including when this internal validation succeeds.
func AnalysisPacketWithOfflineProvenance(packet *data.CapturedPacket) (gopacket.Packet, OfflineProvenance, error) {
	value, err := ValidateOfflinePacketProvenance(packet)
	if err != nil {
		return nil, value, err
	}
	decoded, err := analysisPacket(packet)
	if err != nil {
		return nil, value, err
	}
	decoded.Metadata().CaptureInfo = value.Packet.EffectiveCapture
	return decoded, value, nil
}

func PacketOriginalTimestamp(packet *data.CapturedPacket) (time.Time, bool, error) {
	if packet == nil {
		return time.Time{}, false, errors.New("nil packet")
	}
	if packet.OfflineProvenance == nil {
		if err := RejectOfflineProvenancePacket(packet); err != nil {
			return time.Time{}, false, err
		}
		return legacyCaptureTime(packet)
	}
	value, err := validateOfflinePacketHeader(packet)
	if err != nil {
		return time.Time{}, false, err
	}
	return value.Packet.OriginalCapture.Timestamp, !value.Packet.Context.TimestampMissing, nil
}
func PacketEffectiveTimestamp(packet *data.CapturedPacket) (time.Time, bool, error) {
	if packet == nil {
		return time.Time{}, false, errors.New("nil packet")
	}
	if packet.OfflineProvenance == nil {
		if err := RejectOfflineProvenancePacket(packet); err != nil {
			return time.Time{}, false, err
		}
		return legacyCaptureTime(packet)
	}
	value, err := validateOfflinePacketHeader(packet)
	if err != nil {
		return time.Time{}, false, err
	}
	return value.Packet.EffectiveCapture.Timestamp, true, nil
}
func PacketObservationTimestamp(packet *data.CapturedPacket) (time.Time, bool, error) {
	if packet == nil {
		return time.Time{}, false, errors.New("nil packet")
	}
	if packet.OfflineProvenance == nil {
		return time.Time{}, false, RejectOfflineProvenancePacket(packet)
	}
	value, err := validateOfflinePacketHeader(packet)
	if err != nil {
		return time.Time{}, false, err
	}
	return value.ObservationTime, value.ObservationTimeKnown, nil
}
func legacyCaptureTime(packet *data.CapturedPacket) (time.Time, bool, error) {
	if packet.TimestampNs == 0 {
		return time.Time{}, false, nil
	}
	return time.Unix(0, packet.TimestampNs).UTC(), true, nil
}

func viewForOffline(packet *data.CapturedPacket) (layers.LinkType, error) {
	recipe, err := RecipeFromProto(packet.PacketViewRecipe)
	if err != nil {
		return 0, err
	}
	view, err := packetview.Apply(packet.Data, layers.LinkType(packet.LinkType), recipe)
	return view.LinkType, err
}

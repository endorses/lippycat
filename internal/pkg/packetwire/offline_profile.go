package packetwire

import (
	"errors"
	"fmt"
	"math"
	"unicode/utf8"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// ValidateOfflineProvenanceBatchWire performs only structural preflight for an
// explicitly selected internal storage profile. It borrows raw and does not
// decode packets or allocate sidecars. Callers must apply their existing record,
// field and decode bounds before unmarshalling, then call
// ValidateOfflineProvenanceBatch for semantic validation. This does not authorize
// external admission or replace the default provenance refusal.
func ValidateOfflineProvenanceBatchWire(raw []byte, version uint32) error {
	switch version {
	case 0:
		return RejectOfflineProvenanceBatchWire(raw)
	case OfflineProvenanceVersion:
		return (&durableProfileScan{file: true}).scan(raw, offlineBatchSchema)
	default:
		return fmt.Errorf("unsupported offline provenance profile %d", version)
	}
}

// ValidateDurableOfflineBatchWire preflights the prepared custody format before
// protobuf decoding. The existing storage owner must still bound record size.
func ValidateDurableOfflineBatchWire(raw []byte, provenanceVersion, fragmentVersion uint32) error {
	if fragmentVersion == 0 {
		return ValidateOfflineProvenanceBatchWire(raw, provenanceVersion)
	}
	if fragmentVersion != FragmentOriginalsVersion || provenanceVersion != OfflineProvenanceVersion {
		return ErrFragmentOriginalsUnsupported
	}
	return (&durableProfileScan{file: true, fileGroups: true}).scan(raw, offlineBatchSchema)
}

// ValidateDurableOfflineBatch permits older derived records under a prepared
// store, alongside verified physical group framing. Transport applies its own
// reconstruction and admission checks before it grants custody.
func ValidateDurableOfflineBatch(batch *data.PacketBatch, provenanceVersion, fragmentVersion uint32) error {
	if fragmentVersion == 0 {
		return ValidateOfflineProvenanceBatch(batch, provenanceVersion)
	}
	if fragmentVersion != FragmentOriginalsVersion || provenanceVersion != OfflineProvenanceVersion {
		return ErrFragmentOriginalsUnsupported
	}
	if err := validateOfflineProvenanceBatch(batch, provenanceVersion, true); err != nil {
		return err
	}
	if err := validateOfflineFragmentHeaders(batch, FragmentViewRecipeVersion, false); err != nil {
		return err
	}
	return validateFragmentRecordLengths(batch)
}

func ValidateDurableOfflineBatchHeaders(batch *data.PacketBatch, provenanceVersion, fragmentVersion uint32) error {
	if fragmentVersion != 0 && (fragmentVersion != FragmentOriginalsVersion || provenanceVersion != OfflineProvenanceVersion) {
		return ErrFragmentOriginalsUnsupported
	}
	if err := validateOfflineProvenanceBatchHeaders(batch, provenanceVersion, fragmentVersion != 0); err != nil {
		return err
	}
	if fragmentVersion == 0 {
		return nil
	}
	return validateOfflineFragmentHeaders(batch, FragmentViewRecipeVersion, false)
}

// ValidateOfflineProvenanceBatch validates decoded facts after the storage owner
// has checked raw framing and its existing admission/decode bounds. Unknown raw
// packet/sidecar fields cannot hide facts from the typed representation.
func ValidateOfflineProvenanceBatch(batch *data.PacketBatch, version uint32) error {
	return validateOfflineProvenanceBatch(batch, version, false)
}

func validateOfflineProvenanceBatch(batch *data.PacketBatch, version uint32, allowFragments bool) error {
	if err := validateOfflineProvenanceBatchHeaders(batch, version, allowFragments); err != nil {
		return err
	}
	if version != OfflineProvenanceVersion || batch == nil {
		return nil
	}
	for i, packet := range batch.Packets {
		if packet != nil && packet.OfflineProvenance != nil {
			if _, err := validateFilePacketProvenance(packet); err != nil {
				return fmt.Errorf("packet %d: %w", i, err)
			}
		}
	}
	return nil
}

// ValidateOfflineProvenanceBatchHeaders checks closed metadata and physical
// header agreement without decoding packet bytes or applying a view recipe.
// Storage owners can use this before cleanup and encoded-size admission, then
// perform full ValidateOfflineProvenanceBatch only within their existing limit.
// Recipe schema validation is bounded by the existing packet-view step limit;
// payload-dependent recipe validation remains in the full validator.
func ValidateOfflineProvenanceBatchHeaders(batch *data.PacketBatch, version uint32) error {
	return validateOfflineProvenanceBatchHeaders(batch, version, false)
}

func validateOfflineProvenanceBatchHeaders(batch *data.PacketBatch, version uint32, allowFragments bool) error {
	switch version {
	case 0:
		return RejectOfflineProvenanceBatch(batch)
	case OfflineProvenanceVersion:
	default:
		return fmt.Errorf("unsupported offline provenance profile %d", version)
	}
	if batch == nil {
		return nil
	}
	if err := rejectOfflineProfileShadow(batch.ProtoReflect().GetUnknown(), 4); err != nil {
		return err
	}
	for i, packet := range batch.Packets {
		if packet == nil {
			continue
		}
		if err := rejectOfflineProfileShadow(packet.ProtoReflect().GetUnknown(), OfflineProvenanceFieldNumber); err != nil {
			return fmt.Errorf("packet %d: %w", i, err)
		}
		if err := rejectOfflineProfileShadow(packet.ProtoReflect().GetUnknown(), OfflineFragmentOriginalsFieldNumber); err != nil {
			return fmt.Errorf("packet %d: %w", i, err)
		}
		if err := rejectOfflineProfileShadow(packet.ProtoReflect().GetUnknown(), LiveFragmentOriginalsFieldNumber); err != nil {
			return fmt.Errorf("packet %d: %w", i, err)
		}
		if packet.OfflineTcpOriginals != nil {
			return fmt.Errorf("packet %d: %w", i, ErrOfflineTCPOriginalsUnsupported)
		}
		if err := rejectOfflineProfileShadow(packet.ProtoReflect().GetUnknown(), OfflineTCPOriginalsFieldNumber); err != nil {
			return fmt.Errorf("packet %d: %w", i, err)
		}
		if packet.LiveTcpOriginals != nil {
			return fmt.Errorf("packet %d: %w", i, ErrLiveTCPOriginalsUnsupported)
		}
		if err := rejectOfflineProfileShadow(packet.ProtoReflect().GetUnknown(), LiveTCPOriginalsFieldNumber); err != nil {
			return fmt.Errorf("packet %d: %w", i, err)
		}
		if packet.LiveFragmentOriginals != nil {
			return fmt.Errorf("packet %d: %w", i, ErrLiveFragmentOriginalsUnsupported)
		}
		if !allowFragments && packet.OfflineFragmentOriginals != nil {
			return fmt.Errorf("packet %d: %w", i, ErrFragmentOriginalsUnsupported)
		}
		if packet.OfflineProvenance != nil {
			if _, err := validateFilePacketHeader(packet); err != nil {
				return fmt.Errorf("packet %d: %w", i, err)
			}
			if packet.PacketViewRecipe != nil {
				if _, err := RecipeFromProto(packet.PacketViewRecipe); err != nil {
					return fmt.Errorf("packet %d recipe: %w", i, err)
				}
			}
		}
	}
	return nil
}

type offlineProfileSchema uint8

const (
	offlineBatchSchema offlineProfileSchema = iota
	offlinePacketSchema
	offlineSidecarSchema
	offlineContextSchema
	offlineInfoSchema
	offlineTimeSchema
	offlineFragmentSchema
	liveFragmentSchema
	offlineTCPSchema
	liveTCPSchema
)

type offlineProfileKind uint8

const (
	offlineUint32 offlineProfileKind = iota
	offlineUint64
	offlineInt64
	offlineBool
	offlineString
	offlineMessage
)

// The closed message graph has fixed depth: sidecar -> capture info -> time.
// No recursive or caller-selected schema is traversed.
func offlineProfileField(schema offlineProfileSchema, number protowire.Number) (offlineProfileKind, offlineProfileSchema, bool) {
	switch schema {
	case offlineBatchSchema:
		return offlineMessage, offlinePacketSchema, number == 4
	case offlinePacketSchema:
		switch number {
		case OfflineFragmentOriginalsFieldNumber:
			return offlineMessage, offlineFragmentSchema, true
		case LiveFragmentOriginalsFieldNumber:
			return offlineMessage, liveFragmentSchema, true
		case OfflineTCPOriginalsFieldNumber:
			return offlineMessage, offlineTCPSchema, true
		case LiveTCPOriginalsFieldNumber:
			return offlineMessage, liveTCPSchema, true
		}
		return offlineMessage, offlineSidecarSchema, number == OfflineProvenanceFieldNumber
	case offlineSidecarSchema:
		switch number {
		case 1, 3, 9, 11, 14:
			return offlineUint32, 0, true
		case 4, 5:
			return offlineUint64, 0, true
		case 2, 6:
			return offlineString, 0, true
		case 7:
			return offlineMessage, offlineContextSchema, true
		case 8, 10:
			return offlineMessage, offlineInfoSchema, true
		case 12:
			return offlineMessage, offlineTimeSchema, true
		case 13:
			return offlineBool, 0, true
		}
	case offlineContextSchema:
		switch {
		case number >= 1 && number <= 8:
			return offlineUint32, 0, true
		case number == 9:
			return offlineInt64, 0, true
		case number == 10:
			return offlineBool, 0, true
		}
	case offlineInfoSchema:
		if number == 1 {
			return offlineMessage, offlineTimeSchema, true
		}
		if number >= 2 && number <= 4 {
			return offlineUint32, 0, true
		}
	case offlineTimeSchema:
		if number == 1 {
			return offlineInt64, 0, true
		}
		if number == 2 {
			return offlineUint32, 0, true
		}
	}
	return 0, 0, false
}

type durableTCPProfile struct {
	version, detected uint32
	allowOlder        bool
}

func (p *durableTCPProfile) detect(raw []byte, descriptor protoreflect.MessageDescriptor, recordsField protowire.Number, versionError error) error {
	version, err := durableTCPGroupWireVersion(raw, descriptor, recordsField, p.version, versionError)
	if err != nil {
		return err
	}
	if !p.allowOlder && version != p.version || p.detected != 0 && version != p.detected {
		return versionError
	}
	p.detected = version
	return nil
}

type durableProfileScan struct {
	file, fileGroups, liveGroups             bool
	offlineTCP, liveTCP                      durableTCPProfile
	seenFile, seenFileGroups, seenOfflineTCP bool
	seenLiveGroups, seenLiveTCP              bool
}

func (s *durableProfileScan) scan(raw []byte, schema offlineProfileSchema) error {
	switch schema {
	case offlineFragmentSchema:
		return signedwire.Validate(raw, (&data.OfflineFragmentOriginals{}).ProtoReflect().Descriptor())
	case liveFragmentSchema:
		return signedwire.Validate(raw, (&data.LiveFragmentOriginals{}).ProtoReflect().Descriptor())
	case offlineTCPSchema:
		return s.offlineTCP.detect(raw, (&data.OfflineTCPOriginals{}).ProtoReflect().Descriptor(), 2, ErrOfflineTCPOriginalsUnsupported)
	case liveTCPSchema:
		return s.liveTCP.detect(raw, (&data.LiveTCPOriginals{}).ProtoReflect().Descriptor(), 6, ErrLiveTCPOriginalsUnsupported)
	}
	closed := schema >= offlineSidecarSchema
	var seen uint32
	for len(raw) != 0 {
		number, wireKind, n := protowire.ConsumeTag(raw)
		if n < 0 || number < 1 || number > protowire.MaxValidNumber {
			return errors.New("invalid offline profile wire tag")
		}
		raw = raw[n:]
		if schema == offlinePacketSchema {
			if err := s.allowPacketSidecar(number); err != nil {
				return err
			}
		}
		if wireKind == protowire.StartGroupType || wireKind == protowire.EndGroupType {
			return errors.New("unsupported offline profile wire group")
		}
		kind, child, known := offlineProfileField(schema, number)
		if !known {
			if closed {
				return errors.New("unknown offline profile sidecar field")
			}
			n = protowire.ConsumeFieldValue(number, wireKind, raw)
			if n < 0 {
				return errors.New("invalid offline profile wire value")
			}
			raw = raw[n:]
			continue
		}
		if n != protowire.SizeVarint(uint64(number)<<3|uint64(wireKind)) {
			return errors.New("noncanonical offline profile wire tag")
		}
		// Batch packets are repeated. Every sidecar and every field within its
		// fixed message graph is singular, including explicitly encoded zeroes.
		if schema != offlineBatchSchema {
			bit := uint32(1) << uint32(number)
			if seen&bit != 0 {
				return errors.New("duplicate offline profile field")
			}
			seen |= bit
		}
		if kind == offlineMessage || kind == offlineString {
			if wireKind != protowire.BytesType {
				return errors.New("invalid offline profile bytes wire kind")
			}
			value, size := protowire.ConsumeBytes(raw)
			if size < 0 {
				return errors.New("invalid offline profile message length")
			}
			if size-len(value) != protowire.SizeVarint(uint64(len(value))) {
				return errors.New("noncanonical offline profile message length")
			}
			if kind == offlineString && !utf8.Valid(value) {
				return errors.New("invalid offline profile string")
			}
			if kind == offlineMessage {
				if err := s.scan(value, child); err != nil {
					return err
				}
			}
			raw = raw[size:]
			continue
		}
		if wireKind != protowire.VarintType {
			return errors.New("invalid offline profile scalar wire kind")
		}
		value, size := protowire.ConsumeVarint(raw)
		if size < 0 || size != protowire.SizeVarint(value) {
			return errors.New("invalid or noncanonical offline profile scalar")
		}
		if kind == offlineUint32 && value > math.MaxUint32 || kind == offlineBool && value > 1 {
			return errors.New("offline profile scalar overflow")
		}
		raw = raw[size:]
	}
	return nil
}

func (s *durableProfileScan) allowPacketSidecar(number protowire.Number) error {
	seenLive := s.seenLiveGroups || s.seenLiveTCP
	switch number {
	case OfflineTCPOriginalsFieldNumber:
		if s.offlineTCP.version == 0 || seenLive || s.seenFileGroups {
			return ErrOfflineTCPOriginalsUnsupported
		}
		s.seenFile, s.seenOfflineTCP = true, true
	case LiveTCPOriginalsFieldNumber:
		if s.liveTCP.version == 0 || s.seenFile || s.seenLiveGroups {
			return ErrLiveTCPOriginalsUnsupported
		}
		s.seenLiveTCP = true
	case OfflineProvenanceFieldNumber:
		if !s.file || seenLive {
			return ErrOfflineProvenanceUnsupported
		}
		s.seenFile = true
	case OfflineFragmentOriginalsFieldNumber:
		if !s.fileGroups || seenLive || s.seenOfflineTCP {
			return ErrFragmentOriginalsUnsupported
		}
		s.seenFile, s.seenFileGroups = true, true
	case LiveFragmentOriginalsFieldNumber:
		if !s.liveGroups || s.seenFile || s.seenLiveTCP {
			return ErrLiveFragmentOriginalsUnsupported
		}
		s.seenLiveGroups = true
	}
	return nil
}

func rejectOfflineProfileShadow(raw []byte, shadow protowire.Number) error {
	for len(raw) != 0 {
		number, kind, n := protowire.ConsumeTag(raw)
		if n < 0 || number < 1 || number > protowire.MaxValidNumber {
			return errors.New("invalid offline profile unknown wire tag")
		}
		if number == shadow {
			return errors.New("unknown wire field shadows offline profile facts")
		}
		if kind == protowire.StartGroupType || kind == protowire.EndGroupType {
			return errors.New("unsupported offline profile unknown wire group")
		}
		raw = raw[n:]
		n = protowire.ConsumeFieldValue(number, kind, raw)
		if n < 0 {
			return errors.New("invalid offline profile unknown wire value")
		}
		raw = raw[n:]
	}
	return nil
}

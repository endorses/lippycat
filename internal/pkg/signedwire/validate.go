// Package signedwire validates protected protobuf envelopes before decoding can
// merge duplicate fields or discard the original scalar representation.
package signedwire

import (
	"errors"
	"math"
	"unicode/utf8"

	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"
)

var errWire = errors.New("invalid or ambiguous signed protobuf envelope")

type budget struct {
	fields, filters int
	receipt         bool
}

func (b *budget) charge() error {
	b.fields++
	if !b.receipt && b.fields > MaxFields {
		return errWire
	}
	return nil
}

// Validate leaves ordinary messages alone, while walking paths to protected
// roots and checking each protected subtree before protobuf allocation/merging.
func Validate(raw []byte, desc protoreflect.MessageDescriptor) error {
	if desc == nil {
		return errWire
	}
	if !NeedsValidation(desc) {
		return nil
	}
	return scan(raw, desc, nil, 0)
}

func scan(raw []byte, d protoreflect.MessageDescriptor, b *budget, depth int) error {
	if b == nil && protectedRoot(d) {
		limit := MaxPolicyBytes
		if d.FullName() == "lippycat.management.MediaRule" {
			limit = 1 << 20
		}
		if d.FullName() == "lippycat.data.RawPacketReceipt" {
			limit = 10 << 20
		}
		switch d.FullName() {
		case "lippycat.data.OfflineFragmentOriginals", "lippycat.data.LiveFragmentOriginals", "lippycat.data.OfflineTCPOriginals", "lippycat.data.LiveTCPOriginals":
			limit = constants.MaxGRPCMessageSize
		}
		if len(raw) > limit {
			return errWire
		}
		b = &budget{receipt: d.FullName() == "lippycat.data.RawPacketReceipt"}
		depth = 0
	}
	strict := b != nil
	if depth > MaxDepth {
		return errWire
	}
	seen := map[protoreflect.FieldNumber]bool{}
	oneofs := map[protoreflect.FullName]bool{}
	maps := map[protoreflect.FieldNumber]map[string]bool{}
	collections := map[protoreflect.FieldNumber]int{}
	for len(raw) > 0 {
		number, typ, n := protowire.ConsumeTag(raw)
		if n < 0 || number < 1 || number > protowire.MaxValidNumber {
			return errWire
		}
		tag := raw[:n]
		raw = raw[n:]
		f := d.Fields().ByNumber(protoreflect.FieldNumber(number))
		relevant := strict || f != nil && (protectedOpaque(f) || f.Message() != nil && containsProtected(f.Message(), map[protoreflect.FullName]bool{}))
		if strict {
			if err := b.charge(); err != nil {
				return err
			}
		}
		if d.IsMapEntry() && f != nil && f.Number() == 1 {
			relevant = true
		}
		if f != nil && f.ContainingOneof() != nil && !relevant {
			members := f.ContainingOneof().Fields()
			for i := 0; i < members.Len(); i++ {
				member := members.Get(i)
				if protectedOpaque(member) || member.Message() != nil && containsProtected(member.Message(), map[protoreflect.FullName]bool{}) {
					relevant = true
					break
				}
			}
		}
		if strict && f != nil && f.IsList() {
			collections[f.Number()]++
			if limit := collectionLimit(d, f); limit > 0 && collections[f.Number()] > limit {
				return errWire
			}
		}
		if relevant {
			if !(f == nil && d.FullName() == "lippycat.data.RawPacketLossRange") && len(tag) != protowire.SizeVarint(uint64(number)<<3|uint64(typ)) {
				return errWire
			}
			if f != nil && !f.IsList() && !f.IsMap() {
				if seen[f.Number()] {
					return errWire
				}
				seen[f.Number()] = true
			}
			if f != nil && f.ContainingOneof() != nil {
				name := f.ContainingOneof().FullName()
				if oneofs[name] {
					return errWire
				}
				oneofs[name] = true
			}
		}
		if f == nil {
			// Receipt v1 authenticates retained unknown loss-range bytes verbatim.
			if strict && d.FullName() != "lippycat.data.RawPacketLossRange" {
				return errWire
			}
			n := 0
			if strict {
				var err error
				n, err = unknownValue(raw, number, typ, b, depth)
				if err != nil {
					return err
				}
			} else {
				n = protowire.ConsumeFieldValue(number, typ, raw)
			}
			if n < 0 {
				return errWire
			}
			raw = raw[n:]
			continue
		}
		if !relevant {
			n := protowire.ConsumeFieldValue(number, typ, raw)
			if n < 0 {
				return errWire
			}
			raw = raw[n:]
			continue
		}
		if typ == protowire.BytesType {
			value, k := protowire.ConsumeBytes(raw)
			if k < 0 {
				return errWire
			}
			if k-len(value) != protowire.SizeVarint(uint64(len(value))) {
				return errWire
			}
			if f.Message() != nil {
				if err := scan(value, f.Message(), b, depth+1); err != nil {
					return err
				}
				if f.IsMap() {
					key, err := mapKey(value, f.MapKey())
					if err != nil {
						return err
					}
					keys := maps[f.Number()]
					if keys == nil {
						keys = map[string]bool{}
						maps[f.Number()] = keys
					}
					if keys[key] {
						return errWire
					}
					keys[key] = true
				}
			} else if target := opaqueTarget(f); target != nil {
				if len(value) > 0 {
					if err := scan(value, target, nil, 0); err != nil {
						return err
					}
				}
			} else if f.Kind() == protoreflect.BytesKind {
				if limit := bytesLimit(d, f); limit > 0 && len(value) > limit {
					return errWire
				}
			} else if f.Kind() == protoreflect.StringKind {
				if limit := stringLimit(d, f); strict && limit > 0 && len(value) > limit {
					return errWire
				}
				if !utf8.Valid(value) {
					return errWire
				}
			} else if f.IsList() && packable(f.Kind()) {
				for len(value) > 0 {
					if err := b.charge(); err != nil {
						return err
					}
					used, err := scalar(value, wireType(f.Kind()), f.Kind())
					if err != nil {
						return err
					}
					value = value[used:]
				}
			} else {
				return errWire
			}
			if strict && (d.FullName() == "lippycat.management.PolicySnapshot" || d.FullName() == "lippycat.management.PolicyPublication") && f.Name() == "filters" {
				b.filters++
				if b.filters > MaxPolicyFilters {
					return errWire
				}
			}
			raw = raw[k:]
			continue
		}
		if f.Message() != nil || f.Kind() == protoreflect.StringKind || f.Kind() == protoreflect.BytesKind {
			return errWire
		}
		if typ != wireType(f.Kind()) {
			return errWire
		}
		used, err := scalar(raw, typ, f.Kind())
		if err != nil {
			return err
		}
		raw = raw[used:]
	}
	return nil
}

func packable(k protoreflect.Kind) bool {
	return k != protoreflect.StringKind && k != protoreflect.BytesKind && k != protoreflect.MessageKind && k != protoreflect.GroupKind
}
func wireType(k protoreflect.Kind) protowire.Type {
	switch k {
	case protoreflect.DoubleKind, protoreflect.Fixed64Kind, protoreflect.Sfixed64Kind:
		return protowire.Fixed64Type
	case protoreflect.FloatKind, protoreflect.Fixed32Kind, protoreflect.Sfixed32Kind:
		return protowire.Fixed32Type
	default:
		return protowire.VarintType
	}
}
func scalar(raw []byte, t protowire.Type, k protoreflect.Kind) (int, error) {
	switch t {
	case protowire.VarintType:
		v, n := protowire.ConsumeVarint(raw)
		if n < 0 || n != protowire.SizeVarint(v) {
			return 0, errWire
		}
		switch k {
		case protoreflect.BoolKind:
			if v > 1 {
				return 0, errWire
			}
		case protoreflect.Uint32Kind, protoreflect.Sint32Kind:
			if v > math.MaxUint32 {
				return 0, errWire
			}
		case protoreflect.Int32Kind, protoreflect.EnumKind:
			if uint64(int64(int32(v))) != v {
				return 0, errWire
			}
		}
		return n, nil
	case protowire.Fixed32Type:
		if len(raw) < 4 {
			return 0, errWire
		}
		return 4, nil
	case protowire.Fixed64Type:
		if len(raw) < 8 {
			return 0, errWire
		}
		return 8, nil
	}
	return 0, errWire
}

// Unknown receipt extensions retain their original encoding, including legacy
// nonminimal varints and groups, while still charging fields/depth and checking
// syntax. Unknown bytes are opaque, never guessed to contain nested messages.
func unknownValue(raw []byte, num protowire.Number, t protowire.Type, b *budget, depth int) (int, error) {
	if depth > MaxDepth {
		return 0, errWire
	}
	if t == protowire.EndGroupType {
		return 0, errWire
	}
	if t != protowire.StartGroupType {
		n := protowire.ConsumeFieldValue(num, t, raw)
		if n < 0 {
			return 0, errWire
		}
		return n, nil
	}
	original := len(raw)
	for len(raw) > 0 {
		child, typ, n := protowire.ConsumeTag(raw)
		if n < 0 || child < 1 || child > protowire.MaxValidNumber {
			return 0, errWire
		}
		raw = raw[n:]
		if err := b.charge(); err != nil {
			return 0, errWire
		}
		if typ == protowire.EndGroupType {
			if child != num {
				return 0, errWire
			}
			return original - len(raw), nil
		}
		used, err := unknownValue(raw, child, typ, b, depth+1)
		if err != nil {
			return 0, err
		}
		raw = raw[used:]
	}
	return 0, errWire
}

// A map entry was already checked as a strict message. Encoding the decoded
// scalar key into a stable token detects omitted/default and explicit defaults
// as the same key, without allocating a protobuf map.
func mapKey(raw []byte, key protoreflect.FieldDescriptor) (string, error) {
	var token string
	if key.Kind() == protoreflect.StringKind {
		token = "s"
	} else {
		switch wireType(key.Kind()) {
		case protowire.Fixed32Type:
			token = "f" + string(make([]byte, 4))
		case protowire.Fixed64Type:
			token = "g" + string(make([]byte, 8))
		default:
			token = "v" + string([]byte{0})
		}
	}
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return "", errWire
		}
		raw = raw[n:]
		if num == 1 {
			if typ == protowire.BytesType {
				v, k := protowire.ConsumeBytes(raw)
				if k < 0 {
					return "", errWire
				}
				token = "s" + string(v)
			} else if typ == protowire.VarintType {
				v, k := protowire.ConsumeVarint(raw)
				if k < 0 {
					return "", errWire
				}
				token = "v" + string(protowire.AppendVarint(nil, v))
			} else if typ == protowire.Fixed32Type && len(raw) >= 4 {
				token = "f" + string(raw[:4])
			} else if typ == protowire.Fixed64Type && len(raw) >= 8 {
				token = "g" + string(raw[:8])
			} else {
				return "", errWire
			}
		}
		used := protowire.ConsumeFieldValue(num, typ, raw)
		if used < 0 {
			return "", errWire
		}
		raw = raw[used:]
	}
	return token, nil
}

func collectionLimit(d protoreflect.MessageDescriptor, f protoreflect.FieldDescriptor) int {
	switch d.FullName() {
	case "lippycat.data.OfflineFragmentOriginals", "lippycat.data.LiveFragmentOriginals", "lippycat.data.OfflineTCPOriginals", "lippycat.data.LiveTCPOriginals":
		if f.Name() == "records" {
			return constants.MaxIPFragmentRecords
		}
	case "lippycat.data.PacketViewRecipe":
		// Only reassembled-group recipes enter this protected subtree.
		// The independent single-record codec supports deeper recipes.
		if f.Name() == "steps" {
			return 1
		}
	case "lippycat.data.RawPacketReceipt":
		if f.Name() == "losses" {
			return 65536
		}
	case "lippycat.management.PolicySnapshot":
		if f.Name() == "selection_grants" {
			return 10000
		}
	case "lippycat.management.CaptureSelectionGrant":
		if f.Name() == "scopes" {
			return 1024
		}
	case "lippycat.management.MediaRule":
		if f.Name() == "scopes" || f.Name() == "endpoints" {
			return 1024
		}
	case "lippycat.management.MediaRuleCall":
		if f.Name() == "filter_ids" || f.Name() == "selection_grants" {
			return 1024
		}
	}
	return 0
}
func stringLimit(d protoreflect.MessageDescriptor, f protoreflect.FieldDescriptor) int {
	switch d.FullName() {
	case "lippycat.data.LiveFragmentOriginals", "lippycat.data.LiveTCPOriginals":
		if f.Name() == "capture_epoch" {
			return observationscope.MaxIdentifierBytes
		}
	case "lippycat.management.PolicySnapshot", "lippycat.management.PolicyPublication":
		if f.Name() == "domain" || f.Name() == "authority_id" {
			return 128
		}
		if f.Name() == "source_ids" {
			return 1024
		}
	case "lippycat.data.RawPacketIdentity":
		if f.Name() == "ack_scope" {
			return 8
		}
		return 256
	case "lippycat.data.RawPacketReceipt":
		if f.Name() == "authority_id" {
			return 256
		}
	case "lippycat.management.MediaRule":
		if f.Name() == "id" {
			return 1024
		}
	case "lippycat.management.MediaRuleSession":
		if f.Name() == "processor_id" {
			return 1024
		}
	case "lippycat.management.MediaRuleCall":
		if f.Name() == "call_id" || f.Name() == "from_tag" || f.Name() == "to_tag" || f.Name() == "filter_ids" {
			return 1024
		}
	case "lippycat.management.MediaRuleScope":
		if f.Name() == "hunter_id" {
			return 1024
		}
	case "lippycat.management.CaptureSelectionRef":
		if f.Name() == "id" {
			return 1024
		}
	case "lippycat.management.Filter":
		if f.Name() == "id" {
			return 1024
		}
	case "lippycat.management.CaptureSelectionGrant":
		if f.Name() == "id" || f.Name() == "processor_id" {
			return 1024
		}
	case "lippycat.management.CaptureSelectionScope":
		if f.Name() == "hunter_id" {
			return 1024
		}
	}
	return 0
}

func bytesLimit(d protoreflect.MessageDescriptor, f protoreflect.FieldDescriptor) int {
	switch d.FullName() {
	case "lippycat.data.RawPacketReceipt":
		if f.Name() == "signature" {
			return 65536
		}
	case "lippycat.management.SignedPolicySnapshot":
		if f.Name() == "signature" {
			return 16384
		}
	case "lippycat.management.MediaRule":
		if f.Name() == "capture_signature" {
			return 16384
		}
	}
	return 0
}

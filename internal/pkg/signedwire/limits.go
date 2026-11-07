package signedwire

import (
	"errors"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// UpdateLimits are the owning subscription's resolved per-message limits. No
// defaults are supplied here. Cross-message snapshot accounting remains with
// the stateful receiver, which checks it before appending staged rules.
type UpdateLimits struct {
	MaxMessageBytes int
	MaxRules        int
}

// ValidateWithLimits checks configured media/learned update limits before any
// typed protobuf allocation. Rules/bindings and removals each have the existing
// independent MaxRules bound; they are not added as one population. Other root
// descriptors retain Validate's behavior and do not acquire these limits.
func ValidateWithLimits(raw []byte, desc protoreflect.MessageDescriptor, limits UpdateLimits) error {
	if desc == nil {
		return errWire
	}
	var collection protoreflect.Name
	switch desc.FullName() {
	case "lippycat.management.MediaRuleUpdate":
		collection = "rules"
	case "lippycat.learnedrules.LearnedRuleUpdate":
		collection = "bindings"
	default:
		return Validate(raw, desc)
	}
	if limits.MaxMessageBytes <= 0 || limits.MaxRules <= 0 {
		return errors.New("configured update limits must be positive")
	}
	if len(raw) > limits.MaxMessageBytes {
		return errors.New("configured update message byte limit exceeded")
	}
	additions, removals := desc.Fields().ByName(collection), desc.Fields().ByName("removed_ids")
	if additions == nil || removals == nil {
		return errWire
	}
	var countAdded, countRemoved int
	remainder := raw
	for len(remainder) > 0 {
		number, kind, n := protowire.ConsumeTag(remainder)
		if n < 0 || number < 1 || number > protowire.MaxValidNumber {
			return errWire
		}
		remainder = remainder[n:]
		// Count occurrences without building a slice of messages or strings. A
		// malformed occurrence still cannot evade the corresponding collection cap.
		switch protoreflect.FieldNumber(number) {
		case additions.Number():
			countAdded++
			if countAdded > limits.MaxRules {
				return errors.New("configured update rule count limit exceeded")
			}
		case removals.Number():
			countRemoved++
			if countRemoved > limits.MaxRules {
				return errors.New("configured update removal count limit exceeded")
			}
		}
		n = protowire.ConsumeFieldValue(number, kind, remainder)
		if n < 0 {
			return errWire
		}
		remainder = remainder[n:]
	}
	return Validate(raw, desc)
}

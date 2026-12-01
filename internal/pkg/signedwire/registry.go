package signedwire

import (
	"sync"

	"github.com/endorses/lippycat/api/gen/management"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	MaxPolicyBytes   = 4 << 20
	MaxPolicyFilters = 10000
	MaxDepth         = 32
	MaxFields        = 100000
)

func protectedRoot(d protoreflect.MessageDescriptor) bool {
	switch d.FullName() {
	case "lippycat.management.PolicySnapshot", "lippycat.management.SignedPolicySnapshot", "lippycat.management.PolicyPublication", "lippycat.management.MediaRule", "lippycat.data.RawPacketReceipt", "lippycat.data.OfflineFragmentOriginals", "lippycat.data.LiveFragmentOriginals", "lippycat.data.OfflineTCPOriginals", "lippycat.data.LiveTCPOriginals":
		return true
	}
	return false
}

// Reachability is computed with a path-local cycle guard: a descriptor visited
// through a cycle can still be explored independently through a later branch.
var reachability sync.Map // descriptor identity -> bool; dynamic descriptors may share names.

func containsProtected(d protoreflect.MessageDescriptor, path map[protoreflect.FullName]bool) bool {
	if result, ok := reachability.Load(d); ok {
		return result.(bool)
	}
	result := walkProtected(d, path)
	reachability.Store(d, result)
	return result
}
func walkProtected(d protoreflect.MessageDescriptor, path map[protoreflect.FullName]bool) bool {
	if protectedRoot(d) {
		return true
	}
	if path[d.FullName()] {
		return false
	}
	path[d.FullName()] = true
	defer delete(path, d.FullName())
	for i := 0; i < d.Fields().Len(); i++ {
		f := d.Fields().Get(i)
		if protectedOpaque(f) {
			return true
		}
		if f.Message() != nil && walkProtected(f.Message(), path) {
			return true
		}
	}
	return false
}

// Adapter-dependent proofs still require an unambiguous outer occurrence. Their
// content schema and bounds belong to the selected adapter's decode boundary.
func protectedOpaque(f protoreflect.FieldDescriptor) bool {
	return f.FullName() == "lippycat.learnedrules.LearnedBinding.proof" || opaqueTarget(f) != nil
}

func opaqueTarget(f protoreflect.FieldDescriptor) protoreflect.MessageDescriptor {
	var target protoreflect.FullName
	switch f.FullName() {
	case "lippycat.data.PacketBatch.signed_capture_policy":
		target = "lippycat.management.SignedPolicySnapshot"
	case "lippycat.data.CapturedPacket.capture_selection_proof", "lippycat.learnedevidence.LearnedCandidate.legacy_media_rule":
		target = "lippycat.management.MediaRule"
	default:
		return nil
	}
	switch target {
	case "lippycat.management.SignedPolicySnapshot":
		return (&management.SignedPolicySnapshot{}).ProtoReflect().Descriptor()
	case "lippycat.management.MediaRule":
		return (&management.MediaRule{}).ProtoReflect().Descriptor()
	}
	panic("unregistered protected descriptor")
}

// NeedsValidation reports whether decoding this schema can encounter a protected
// envelope. It does not inspect or allocate payload bytes.
func NeedsValidation(d protoreflect.MessageDescriptor) bool {
	return d != nil && containsProtected(d, map[protoreflect.FullName]bool{})
}

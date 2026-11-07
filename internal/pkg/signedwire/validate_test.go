package signedwire

import (
	"bytes"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/learnedevidence"
	"github.com/endorses/lippycat/api/gen/learnedrules"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

func encodedBytes(n protowire.Number, b []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, n, protowire.BytesType), b)
}
func encodedVarint(n protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, n, protowire.VarintType), v)
}
func validateMessage(t *testing.T, b []byte, m proto.Message) error {
	t.Helper()
	return Validate(b, m.ProtoReflect().Descriptor())
}

func TestKnownWireAmbiguityRejectedBeforeMerge(t *testing.T) {
	policy := new(management.PolicySnapshot)
	for name, wire := range map[string][]byte{
		"duplicate scalar":   append(encodedVarint(4, 1), encodedVarint(4, 1)...),
		"nonminimal tag":     {0xa0, 0x00, 1},
		"nonminimal varint":  {0x20, 0x81, 0x00},
		"nonminimal length":  {0x12, 0x81, 0x00, 'a'},
		"boolean alias":      encodedVarint(10, 2),
		"uint32 truncation":  encodedVarint(1, 1<<32),
		"unknown":            encodedVarint(100, 1),
		"wrong scalar type":  encodedBytes(4, nil),
		"wrong message type": encodedVarint(5, 0),
		"group":              {0x2b, 0x2c},
		"truncated":          {0x12, 0x7f},
		"zero tag":           {0},
	} {
		t.Run(name, func(t *testing.T) { require.Error(t, validateMessage(t, wire, policy)) })
	}
	require.NoError(t, validateMessage(t, append(encodedVarint(4, 1), encodedVarint(10, 1)...), policy))
	wrapper := new(management.SignedPolicySnapshot)
	require.Error(t, validateMessage(t, append(encodedBytes(1, nil), encodedBytes(1, nil)...), wrapper))
	control := new(data.ReliablePacketControl)
	require.Error(t, validateMessage(t, append(encodedBytes(4, nil), encodedBytes(4, nil)...), control), "outer singular merge cannot bypass protected checks")
	require.NoError(t, validateMessage(t, append(encodedVarint(2, 1), encodedVarint(2, 2)...), control), "unrelated outer scalar behavior is unchanged")
}

func TestOpaqueProtectedBytesAndOrdinaryTraffic(t *testing.T) {
	invalid := append(encodedBytes(1, nil), encodedBytes(1, nil)...)
	require.Error(t, validateMessage(t, encodedBytes(9, invalid), new(data.PacketBatch)))
	require.Error(t, validateMessage(t, encodedBytes(16, append(encodedVarint(3, 1), encodedVarint(3, 2)...)), new(data.CapturedPacket)))
	require.NoError(t, validateMessage(t, encodedBytes(1, []byte("not protobuf")), new(data.CapturedPacket)), "packet data stays opaque")
	require.NoError(t, validateMessage(t, []byte{0xff}, new(management.StatusRequest)), "stock decoder owns unrelated malformed messages")
	require.False(t, NeedsValidation(new(management.StatusRequest).ProtoReflect().Descriptor()))
	require.True(t, NeedsValidation(new(data.CapturedPacket).ProtoReflect().Descriptor()))
}

func TestReceiptNestedUnknownBytesPreservedIncludingLegacyGroups(t *testing.T) {
	unknown := []byte{0xf8, 0x87, 0x00, 0x81, 0x00, 0xa3, 0x06, 0x08, 0x80, 0x00, 0xa4, 0x06}
	loss := append(encodedVarint(1, 1), encodedVarint(2, 2)...)
	loss = append(loss, unknown...)
	raw := encodedBytes(6, loss)
	require.NoError(t, validateMessage(t, raw, new(data.RawPacketReceipt)))
	receipt := new(data.RawPacketReceipt)
	require.NoError(t, proto.Unmarshal(raw, receipt))
	// The existing stock decoder canonicalizes unknown TAGS, but preserves
	// their value bytes and groups; validation must leave that contract intact.
	retained := append([]byte{0xf8, 0x07}, unknown[3:]...)
	require.EqualValues(t, retained, receipt.Losses[0].ProtoReflect().GetUnknown())
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(receipt)
	require.NoError(t, err)
	require.Equal(t, encodedBytes(6, append(append(encodedVarint(1, 1), encodedVarint(2, 2)...), retained...)), encoded)
	require.Error(t, validateMessage(t, append(raw, encodedVarint(100, 1)...), new(data.RawPacketReceipt)))
	require.Error(t, validateMessage(t, encodedBytes(2, encodedVarint(100, 1)), new(data.RawPacketReceipt)))
	require.Error(t, validateMessage(t, encodedBytes(6, []byte{0xa3, 0x06, 0xac, 0x06}), new(data.RawPacketReceipt)), "mismatched unknown endgroup")
	require.NoError(t, validateMessage(t, bytes.Repeat(encodedBytes(6, encodedVarint(1, 1)), 65536), new(data.RawPacketReceipt)), "receipt valid collection exceeds policy tag budget")
	require.Error(t, validateMessage(t, bytes.Repeat(encodedBytes(6, nil), 65537), new(data.RawPacketReceipt)))
	require.Error(t, validateMessage(t, encodedBytes(9, make([]byte, 65537)), new(data.RawPacketReceipt)))
}

func structuralDescriptor(t *testing.T, key descriptorpb.FieldDescriptorProto_Type) protoreflect.MessageDescriptor {
	t.Helper()
	optional, repeated := descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL, descriptorpb.FieldDescriptorProto_LABEL_REPEATED
	msg, str, i32 := descriptorpb.FieldDescriptorProto_TYPE_MESSAGE, descriptorpb.FieldDescriptorProto_TYPE_STRING, descriptorpb.FieldDescriptorProto_TYPE_INT32
	field := func(name string, n int32, typ descriptorpb.FieldDescriptorProto_Type, label descriptorpb.FieldDescriptorProto_Label) *descriptorpb.FieldDescriptorProto {
		return &descriptorpb.FieldDescriptorProto{Name: proto.String(name), Number: proto.Int32(n), Type: &typ, Label: &label}
	}
	root := &descriptorpb.DescriptorProto{Name: proto.String("PolicySnapshot"), OneofDecl: []*descriptorpb.OneofDescriptorProto{{Name: proto.String("choice")}}}
	a, b := field("a", 20, str, optional), field("b", 21, i32, optional)
	a.OneofIndex = proto.Int32(0)
	b.OneofIndex = proto.Int32(0)
	entry := &descriptorpb.DescriptorProto{Name: proto.String("EntriesEntry"), Options: &descriptorpb.MessageOptions{MapEntry: proto.Bool(true)}, Field: []*descriptorpb.FieldDescriptorProto{field("key", 1, key, optional), field("value", 2, str, optional)}}
	m := field("entries", 22, msg, repeated)
	m.TypeName = proto.String(".lippycat.management.PolicySnapshot.EntriesEntry")
	recursive := field("child", 30, msg, optional)
	recursive.TypeName = proto.String(".lippycat.management.PolicySnapshot")
	packed := field("packed", 31, i32, repeated)
	packed.Options = &descriptorpb.FieldOptions{Packed: proto.Bool(true)}
	root.Field = []*descriptorpb.FieldDescriptorProto{a, b, m, recursive, packed}
	root.NestedType = []*descriptorpb.DescriptorProto{entry}
	f, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{Name: proto.String("structural.proto"), Package: proto.String("lippycat.management"), Syntax: proto.String("proto3"), MessageType: []*descriptorpb.DescriptorProto{root}}, nil)
	require.NoError(t, err)
	return f.Messages().Get(0)
}

func TestDescriptorOneofMapAndScalarRules(t *testing.T) {
	for _, key := range []descriptorpb.FieldDescriptorProto_Type{descriptorpb.FieldDescriptorProto_TYPE_INT32, descriptorpb.FieldDescriptorProto_TYPE_FIXED32, descriptorpb.FieldDescriptorProto_TYPE_FIXED64, descriptorpb.FieldDescriptorProto_TYPE_SFIXED32, descriptorpb.FieldDescriptorProto_TYPE_SFIXED64, descriptorpb.FieldDescriptorProto_TYPE_STRING} {
		d := structuralDescriptor(t, key)
		require.Error(t, Validate(append(encodedBytes(20, []byte("a")), encodedVarint(21, 1)...), d))
		var zero, one []byte
		switch key {
		case descriptorpb.FieldDescriptorProto_TYPE_STRING:
			zero = encodedBytes(1, nil)
			one = encodedBytes(1, []byte("a"))
		case descriptorpb.FieldDescriptorProto_TYPE_FIXED32, descriptorpb.FieldDescriptorProto_TYPE_SFIXED32:
			zero = protowire.AppendFixed32(protowire.AppendTag(nil, 1, protowire.Fixed32Type), 0)
			one = protowire.AppendFixed32(protowire.AppendTag(nil, 1, protowire.Fixed32Type), 1)
		case descriptorpb.FieldDescriptorProto_TYPE_FIXED64, descriptorpb.FieldDescriptorProto_TYPE_SFIXED64:
			zero = protowire.AppendFixed64(protowire.AppendTag(nil, 1, protowire.Fixed64Type), 0)
			one = protowire.AppendFixed64(protowire.AppendTag(nil, 1, protowire.Fixed64Type), 1)
		default:
			zero = encodedVarint(1, 0)
			one = encodedVarint(1, 1)
		}
		require.Error(t, Validate(append(encodedBytes(22, nil), encodedBytes(22, zero)...), d), "omitted/default map keys collide")
		require.NoError(t, Validate(append(encodedBytes(22, zero), encodedBytes(22, one)...), d))
		require.Error(t, Validate(encodedBytes(22, append(zero, zero...)), d), "duplicate map entry key field")
		require.Error(t, Validate(encodedVarint(21, uint64(1)<<32), d))
		require.NoError(t, Validate(encodedVarint(21, ^uint64(0)), d), "negative int32 canonical signextension")
		require.Error(t, Validate(encodedVarint(21, uint64(0xffffffff)), d), "negative int32 truncated representation")
		require.NoError(t, Validate(encodedBytes(31, []byte{1, 2, 3}), d))
	}
}

func TestPolicyEnvelopeBudgetsBeforeAllocation(t *testing.T) {
	d := new(management.PolicySnapshot).ProtoReflect().Descriptor()
	require.NoError(t, Validate(bytes.Repeat(encodedBytes(5, nil), MaxPolicyFilters), d))
	require.Error(t, Validate(bytes.Repeat(encodedBytes(5, nil), MaxPolicyFilters+1), d))
	require.NoError(t, Validate(bytes.Repeat(encodedBytes(11, nil), MaxFields), d))
	require.Error(t, Validate(bytes.Repeat(encodedBytes(11, nil), MaxFields+1), d))
	// A syntactically valid opaque authority field reaches the exact byte
	// boundary; malformed zero-filled input would not exercise the size limit.
	authority := bytes.Repeat([]byte("x"), MaxPolicyBytes-5)
	exact := encodedBytes(7, authority)
	require.Len(t, exact, MaxPolicyBytes)
	require.NoError(t, Validate(exact, d))
	tooLarge := encodedBytes(7, append(authority, 'x'))
	require.Len(t, tooLarge, MaxPolicyBytes+1)
	require.Error(t, Validate(tooLarge, d))
	require.Error(t, Validate(encodedBytes(2, make([]byte, 129)), d))
	require.Error(t, Validate(encodedBytes(12, bytes.Repeat(encodedBytes(4, nil), 1025)), d))
	recursive := structuralDescriptor(t, descriptorpb.FieldDescriptorProto_TYPE_STRING)
	var raw []byte
	for range MaxDepth {
		raw = encodedBytes(30, raw)
	}
	require.NoError(t, Validate(raw, recursive))
	require.Error(t, Validate(encodedBytes(30, raw), recursive))
	require.Error(t, Validate(encodedBytes(31, make([]byte, MaxFields)), recursive), "packed values also consume work budget")
}

func TestProtectedIdentifiersCollectionsAndSignatureBounds(t *testing.T) {
	oversized := make([]byte, 1025)
	for _, tc := range []struct {
		message proto.Message
		wire    []byte
	}{
		{new(management.MediaRule), encodedBytes(1, oversized)},
		{new(management.MediaRule), encodedBytes(2, encodedBytes(1, oversized))},
		{new(management.MediaRule), encodedBytes(4, encodedBytes(3, oversized))},
		{new(management.MediaRule), encodedBytes(4, encodedBytes(4, oversized))},
		{new(management.MediaRule), encodedBytes(4, encodedBytes(5, oversized))},
		{new(management.MediaRule), encodedBytes(4, encodedBytes(7, oversized))},
		{new(management.MediaRule), encodedBytes(4, encodedBytes(9, encodedBytes(1, oversized)))},
		{new(management.MediaRule), encodedBytes(5, encodedBytes(1, oversized))},
		{new(management.MediaRule), bytes.Repeat(encodedBytes(5, nil), 1025)},
		{new(management.MediaRule), bytes.Repeat(encodedBytes(6, nil), 1025)},
		{new(management.MediaRule), encodedBytes(4, bytes.Repeat(encodedBytes(9, nil), 1025))},
		{new(management.MediaRule), encodedBytes(9, make([]byte, 16385))},
		{new(management.SignedPolicySnapshot), encodedBytes(2, make([]byte, 16385))},
		{new(data.RawPacketReceipt), encodedBytes(2, encodedBytes(1, make([]byte, 257)))},
		{new(data.RawPacketReceipt), encodedBytes(8, make([]byte, 257))},
	} {
		require.Error(t, validateMessage(t, tc.wire, tc.message))
	}
}

func TestOpaqueOneofAndLIAuthorityHandling(t *testing.T) {
	candidate := new(learnedevidence.LearnedCandidate)
	require.Error(t, validateMessage(t, append(encodedVarint(10, 1), encodedBytes(11, nil)...), candidate))
	require.Error(t, validateMessage(t, append(encodedBytes(11, nil), encodedVarint(10, 1)...), candidate))
	require.NoError(t, validateMessage(t, encodedBytes(7, []byte(`{"version":1}`)), new(management.PolicySnapshot)), "LI authority is JSON, not protobuf")
}

func TestRegistryReachabilityIsCycleSafeAndProtectsOuterMapPaths(t *testing.T) {
	optional, repeated := descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL, descriptorpb.FieldDescriptorProto_LABEL_REPEATED
	msg, str := descriptorpb.FieldDescriptorProto_TYPE_MESSAGE, descriptorpb.FieldDescriptorProto_TYPE_STRING
	field := func(name string, n int32, target string, label descriptorpb.FieldDescriptorProto_Label) *descriptorpb.FieldDescriptorProto {
		return &descriptorpb.FieldDescriptorProto{Name: proto.String(name), Number: proto.Int32(n), Type: &msg, TypeName: proto.String(target), Label: &label}
	}
	entry := &descriptorpb.DescriptorProto{Name: proto.String("EntriesEntry"), Options: &descriptorpb.MessageOptions{MapEntry: proto.Bool(true)}, Field: []*descriptorpb.FieldDescriptorProto{{Name: proto.String("key"), Number: proto.Int32(1), Type: &str, Label: &optional}, field("value", 2, ".lippycat.management.PolicySnapshot", optional)}}
	a := &descriptorpb.DescriptorProto{Name: proto.String("A"), Field: []*descriptorpb.FieldDescriptorProto{field("next", 1, ".outer.B", optional), field("policy", 2, ".lippycat.management.PolicySnapshot", optional), field("entries", 3, ".outer.A.EntriesEntry", repeated)}, NestedType: []*descriptorpb.DescriptorProto{entry}}
	b := &descriptorpb.DescriptorProto{Name: proto.String("B"), Field: []*descriptorpb.FieldDescriptorProto{field("next", 1, ".outer.A", optional)}}
	file, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{Name: proto.String("outer.proto"), Package: proto.String("outer"), Syntax: proto.String("proto3"), Dependency: []string{"management.proto"}, MessageType: []*descriptorpb.DescriptorProto{a, b}}, protoregistry.GlobalFiles)
	require.NoError(t, err)
	da, db := file.Messages().Get(0), file.Messages().Get(1)
	require.True(t, NeedsValidation(da))
	require.True(t, NeedsValidation(db))
	require.Error(t, Validate(append(encodedBytes(2, nil), encodedBytes(2, nil)...), da))
	require.Error(t, Validate(append(encodedBytes(3, nil), encodedBytes(3, encodedBytes(1, nil))...), da), "outer map default key cannot overwrite protected value")
	var raw []byte
	for range MaxDepth + 1 {
		raw = encodedBytes(1, raw)
	}
	require.Error(t, Validate(raw, da), "outer protected navigation has bounded stack use")
}

func TestAdapterDependentProofProtectsOccurrenceWithoutGuessingContent(t *testing.T) {
	message := new(learnedrules.LearnedBinding)
	desc := message.ProtoReflect().Descriptor()
	require.True(t, NeedsValidation(desc))
	generic := []byte{0xff, 0x00, 0x80, 0x01}
	require.NoError(t, Validate(encodedBytes(14, generic), desc), "generic proof content remains adapter-defined")
	large := bytes.Repeat([]byte{0xff}, (1<<20)+1)
	require.NoError(t, Validate(encodedBytes(14, large), desc), "media-specific byte limit does not apply to another adapter")
	require.Error(t, Validate(append(encodedBytes(14, generic), encodedBytes(14, generic)...), desc))
	require.Error(t, Validate([]byte{0x72, 0x81, 0x00, 0xff}, desc), "proof length must be minimally encoded")
	require.Error(t, Validate([]byte{0xf2, 0x00, 0x01, 0xff}, desc), "proof tag must be minimally encoded")
	require.NoError(t, Validate(append(encodedBytes(4, []byte("other")), encodedBytes(14, generic)...), desc))
	// The update's repeated binding path must reach the opaque occurrence guard.
	update := new(learnedrules.LearnedRuleUpdate)
	binding := append(encodedBytes(14, generic), encodedBytes(14, nil)...)
	field := update.ProtoReflect().Descriptor().Fields().ByName("bindings")
	require.Error(t, validateMessage(t, encodedBytes(protowire.Number(field.Number()), binding), update))
}

func TestEachProtectedArtifactExactByteCeiling(t *testing.T) {
	// Structural framing reaches each complete artifact ceiling. Semantic and
	// cryptographic validity belong to the later authority verifier.
	signedSnapshot := new(management.SignedPolicySnapshot).ProtoReflect().Descriptor()
	authority := bytes.Repeat([]byte("x"), MaxPolicyBytes-10)
	policy := encodedBytes(1, encodedBytes(7, authority))
	require.Len(t, policy, MaxPolicyBytes)
	require.NoError(t, Validate(policy, signedSnapshot))
	require.Error(t, Validate(encodedBytes(1, encodedBytes(7, append(authority, 'x'))), signedSnapshot))

	rule := new(management.MediaRule).ProtoReflect().Descriptor()
	// Every filter ID fits the existing per-ID limit and the collection has fewer
	// than 1024 entries; the complete rule's byte ceiling is the deciding bound.
	call := bytes.Repeat(encodedBytes(7, bytes.Repeat([]byte("x"), 1024)), 1021)
	call = append(call, encodedBytes(7, []byte("xxx"))...)
	media := encodedBytes(4, call)
	require.Len(t, media, 1<<20)
	require.NoError(t, Validate(media, rule))
	largerCall := append(call[:len(call)-5:len(call)-5], encodedBytes(7, []byte("xxxx"))...)
	require.Error(t, Validate(encodedBytes(4, largerCall), rule))

	receipt := new(data.RawPacketReceipt).ProtoReflect().Descriptor()
	unknown := bytes.Repeat([]byte{0xff}, (10<<20)-11)
	rawReceipt := encodedBytes(6, encodedBytes(100, unknown))
	require.Len(t, rawReceipt, 10<<20)
	require.NoError(t, Validate(rawReceipt, receipt), "existing nested unknown loss-range bytes remain opaque")
	require.Error(t, Validate(encodedBytes(6, encodedBytes(100, append(unknown, 0xff))), receipt))
}

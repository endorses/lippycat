package filterpolicy

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"google.golang.org/protobuf/proto"
)

// DecodeSignedSnapshot validates original wire bytes before protobuf can merge
// duplicate fields or normalize scalar encodings. Cryptographic authority still
// belongs to Verifier.Verify. Callers retain original opaque evidence unchanged.
func DecodeSignedSnapshot(encoded []byte) (*management.SignedPolicySnapshot, error) {
	out := new(management.SignedPolicySnapshot)
	if err := signedwire.Validate(encoded, out.ProtoReflect().Descriptor()); err != nil {
		return nil, ErrInvalid
	}
	if err := proto.Unmarshal(encoded, out); err != nil {
		return nil, ErrInvalid
	}
	return out, nil
}

// DecodeMediaRule performs bounded structural decoding, not signature or
// capture-time authorization. It also supports existing unsigned legacy rules.
func DecodeMediaRule(encoded []byte) (*management.MediaRule, error) {
	out := new(management.MediaRule)
	if err := signedwire.Validate(encoded, out.ProtoReflect().Descriptor()); err != nil {
		return nil, ErrInvalid
	}
	if err := proto.Unmarshal(encoded, out); err != nil {
		return nil, ErrInvalid
	}
	return out, nil
}

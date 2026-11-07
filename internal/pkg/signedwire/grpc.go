package signedwire

import (
	"errors"

	"github.com/endorses/lippycat/internal/pkg/constants"
	"google.golang.org/grpc"
	"google.golang.org/grpc/encoding"
	_ "google.golang.org/grpc/encoding/proto" // Register the stock codec before wrapping it.
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/protoadapt"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Codec retains the standard proto content subtype and stock marshaling. Only
// receive-side protected envelopes are checked before typed allocation/merging;
// unrelated protobuf messages retain the stock decoder's behavior.
func Codec() encoding.CodecV2 { return protectedProtoCodec }

var protectedProtoCodec encoding.CodecV2 = &grpcCodec{stock: encoding.GetCodecV2("proto")}

type grpcCodec struct {
	stock        encoding.CodecV2
	updateLimits *UpdateLimits
}

// CodecWithLimits uses an immutable copy of the receiving owner's per-message
// update limits. These apply only to media/learned update response types; other
// RPCs retain Codec's behavior and no process-global limit is introduced.
func CodecWithLimits(limits UpdateLimits) encoding.CodecV2 {
	return &grpcCodec{stock: encoding.GetCodecV2("proto"), updateLimits: &limits}
}

func (*grpcCodec) Name() string                             { return "proto" }
func (c *grpcCodec) Marshal(v any) (mem.BufferSlice, error) { return c.stock.Marshal(v) }
func (c *grpcCodec) Unmarshal(data mem.BufferSlice, v any) error {
	// Check the complete received size before Materialize can allocate a copy.
	if data.Len() > constants.MaxGRPCMessageSize {
		return errors.New("signed envelope exceeds transport message limit")
	}
	var message proto.Message
	switch v := v.(type) {
	case protoadapt.MessageV1:
		message = protoadapt.MessageV2Of(v)
	case protoadapt.MessageV2:
		message = v
	}
	if message != nil {
		descriptor := message.ProtoReflect().Descriptor()
		configuredUpdate := c.updateLimits != nil && configuredUpdateDescriptor(descriptor)
		if configuredUpdate {
			if c.updateLimits.MaxMessageBytes <= 0 || c.updateLimits.MaxRules <= 0 || data.Len() > c.updateLimits.MaxMessageBytes {
				return errors.New("media update exceeds configured decoding limits")
			}
		}
		if configuredUpdate || NeedsValidation(descriptor) {
			var err error
			if configuredUpdate {
				err = ValidateWithLimits(data.Materialize(), descriptor, *c.updateLimits)
			} else {
				err = Validate(data.Materialize(), descriptor)
			}
			if err != nil {
				return err
			}
		}
	}
	return c.stock.Unmarshal(data, v)
}

// ClientOption and ServerOption explicitly install validation without replacing
// the process-global codec or changing compatibility with ordinary proto peers.
func ClientOption() grpc.DialOption   { return grpc.WithDefaultCallOptions(grpc.ForceCodecV2(Codec())) }
func ServerOption() grpc.ServerOption { return grpc.ForceServerCodecV2(Codec()) }

func configuredUpdateDescriptor(d protoreflect.MessageDescriptor) bool {
	return d.FullName() == "lippycat.management.MediaRuleUpdate" || d.FullName() == "lippycat.learnedrules.LearnedRuleUpdate"
}

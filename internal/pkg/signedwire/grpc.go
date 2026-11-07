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
)

// Codec retains the standard proto content subtype and stock marshaling. Only
// receive-side protected envelopes are checked before typed allocation/merging;
// unrelated protobuf messages retain the stock decoder's behavior.
func Codec() encoding.CodecV2 { return protectedProtoCodec }

var protectedProtoCodec encoding.CodecV2 = &grpcCodec{stock: encoding.GetCodecV2("proto")}

type grpcCodec struct{ stock encoding.CodecV2 }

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
	if message != nil && NeedsValidation(message.ProtoReflect().Descriptor()) {
		if err := Validate(data.Materialize(), message.ProtoReflect().Descriptor()); err != nil {
			return err
		}
	}
	return c.stock.Unmarshal(data, v)
}

// ClientOption and ServerOption explicitly install validation without replacing
// the process-global codec or changing compatibility with ordinary proto peers.
func ClientOption() grpc.DialOption   { return grpc.WithDefaultCallOptions(grpc.ForceCodecV2(Codec())) }
func ServerOption() grpc.ServerOption { return grpc.ForceServerCodecV2(Codec()) }

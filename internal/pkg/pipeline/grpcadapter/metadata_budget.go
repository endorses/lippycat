package grpcadapter

import (
	"errors"
	"fmt"
	"math/bits"
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"google.golang.org/protobuf/proto"
)

// MetadataReservationBytes bounds the encoded span plus detached native summary
// and Details string backing and descriptors. It is the same explicit logical
// descriptor model as SIP retention, not an allocator/heap/RSS measurement.
// The input must remain immutable through sizing and encoding.
func MetadataReservationBytes(metadata *data.PacketMetadata) (uint64, error) {
	if metadata == nil {
		return 0, nil
	}
	size := proto.Size(metadata)
	if size < 0 {
		return 0, payloadbudget.ErrTooLarge
	}
	total, err := sumMetadataBytes(uint64(size), uint64(unsafe.Sizeof(pipeline.Metadata{})), uint64(len(metadata.Protocol)), uint64(len(metadata.SrcIp)), uint64(len(metadata.DstIp)), uint64(len(metadata.Transport)), uint64(len(metadata.Info)))
	if err != nil {
		return 0, err
	}
	for key, value := range metadata.Details {
		total, err = sumMetadataBytes(total, uint64(2*unsafe.Sizeof("")), uint64(len(key)), uint64(len(value)))
		if err != nil {
			return 0, err
		}
	}
	return total, nil
}
func sumMetadataBytes(values ...uint64) (uint64, error) {
	var total uint64
	for _, value := range values {
		next, carry := bits.Add64(total, value, 0)
		if carry != 0 {
			return 0, payloadbudget.ErrTooLarge
		}
		total = next
	}
	return total, nil
}

// ErrMetadataCapacity identifies the separate metadata reservation. Combined
// forwarding reservations and malformed protobuf values keep their own causes.
var ErrMetadataCapacity = errors.New("forwarding metadata capacity refused")

// ErrMetadataEncoding identifies a failure to serialize typed packet metadata.
var ErrMetadataEncoding = errors.New("encode packet metadata")

// SetMetadataWithPool reserves before encoding/cloning and replaces only after
// success. A refusal retains the old metadata and all its leases unchanged.
// Nil pool preserves unbounded legacy construction while still detaching strings.
func SetMetadataWithPool(env *pipeline.PacketEnvelope, metadata *data.PacketMetadata, pool *payloadbudget.Pool) error {
	bytes, err := MetadataReservationBytes(metadata)
	if err == nil {
		err = env.ReplacePreparedMetadata(pool, bytes, func() (*pipeline.Metadata, error) { return prepareMetadata(metadata) })
	}
	if pool != nil && payloadbudget.IsCapacityError(err) {
		return fmt.Errorf("%w: %w", ErrMetadataCapacity, err)
	}
	return err
}

// ReservePacketWithMetadata admits original backing and metadata atomically
// before allocating the normalized representation.
func ReservePacketWithMetadata(env *pipeline.PacketEnvelope, metadata *data.PacketMetadata, pool *payloadbudget.Pool) error {
	return ReservePacketWithMetadataAndPolicy(env, metadata, pool, nil)
}

// ReservePacketWithMetadataAndPolicy also funds the detached batch policy when supplied.
func ReservePacketWithMetadataAndPolicy(env *pipeline.PacketEnvelope, metadata *data.PacketMetadata, pool *payloadbudget.Pool, policy *pipeline.BatchCapturePolicy) error {
	bytes, err := MetadataReservationBytes(metadata)
	if err != nil {
		return err
	}
	return env.ReserveForwardingPayloadAndMetadataWithPolicy(pool, bytes, func() (*pipeline.Metadata, error) { return prepareMetadata(metadata) }, policy)
}

func prepareMetadata(metadata *data.PacketMetadata) (*pipeline.Metadata, error) {
	if metadata == nil {
		return nil, nil
	}
	payload, err := marshalMetadata(metadata)
	if err != nil {
		return nil, err
	}
	return metadataSummary(metadata, payload), nil
}

func metadataSummary(metadata *data.PacketMetadata, payload []byte) *pipeline.Metadata {
	details := metadata.Details
	var cloned map[string]string
	if details != nil {
		cloned = make(map[string]string, len(details))
		for key, value := range details {
			cloned[strings.Clone(key)] = strings.Clone(value)
		}
	}
	return &pipeline.Metadata{Protocol: strings.Clone(metadata.Protocol), SourceIP: strings.Clone(metadata.SrcIp), DestinationIP: strings.Clone(metadata.DstIp), SourcePort: metadata.SrcPort, DestinationPort: metadata.DstPort, Transport: strings.Clone(metadata.Transport), Info: strings.Clone(metadata.Info), Details: cloned, Encoding: pipeline.MetadataProtobuf, Payload: payload}
}

// marshalMetadata allocates the exact sized encoded span only after the caller's
// optional reservation. Protobuf input mutation during encoding is unsupported.
func marshalMetadata(metadata *data.PacketMetadata) ([]byte, error) {
	size := proto.Size(metadata)
	if size < 0 {
		return nil, payloadbudget.ErrTooLarge
	}
	payload, err := (proto.MarshalOptions{}).MarshalAppend(make([]byte, 0, size), metadata)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMetadataEncoding, err)
	}
	return payload, nil
}

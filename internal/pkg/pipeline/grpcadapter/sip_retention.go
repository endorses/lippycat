package grpcadapter

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"google.golang.org/protobuf/proto"
	"unsafe"
)

// ReserveMetadata preflights the encoded allocation and native descriptors.
// The caller must independently keep the protobuf's string referents owned
// until the normalized metadata's final consumer finishes.
func ReserveMetadata(owner *sipretention.Owner, metadata *data.PacketMetadata) (*sipretention.Lease, error) {
	if owner == nil || metadata == nil {
		return nil, nil
	}
	descriptors := uint64(unsafe.Sizeof(pipeline.Metadata{}))
	for range metadata.Details {
		descriptors += uint64(2 * unsafe.Sizeof(""))
	}
	return owner.TryReserve(uint64(proto.Size(metadata)), descriptors)
}

package grpcadapter

import (
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/radius"
)

// FromDiskReplayBatch constructs a private legacy overflow batch under its disk
// credit. The initial prefix reservation covers decoding the packet backings.
// Normalized metadata can be larger than the prefix, even for an empty message.
func FromDiskReplayBatch(wire *data.PacketBatch, pool *payloadbudget.Pool, credit *payloadbudget.Credit, proofAt func(int) *pipeline.LocalSelectionProof) (*pipeline.PacketBatch, error) {
	if pool == nil && credit == nil {
		return FromPacketBatch(wire)
	}
	if err := packetwire.RejectOfflineProvenanceBatch(wire); err != nil {
		return nil, err
	}
	type pendingMetadata struct {
		packet   *pipeline.PacketEnvelope
		metadata *data.PacketMetadata
		bytes    uint64
	}
	var pending []pendingMetadata
	var total uint64
	deferMetadata := func(packet *pipeline.PacketEnvelope, metadata *data.PacketMetadata) error {
		bytes, err := MetadataReservationBytes(metadata)
		if err != nil {
			return err
		}
		total, err = sumMetadataBytes(total, bytes)
		if err != nil {
			return err
		}
		pending = append(pending, pendingMetadata{packet, metadata, bytes})
		return nil
	}
	batch, err := fromPacketBatch(wire, func(p *data.CapturedPacket, src pipeline.SourceProvenance) (*pipeline.PacketEnvelope, error) {
		return decodeCapturedPacket(p, src, time.Unix(0, p.GetTimestampNs()), deferMetadata, true)
	})
	if err != nil {
		return nil, err
	}
	// Only the packet-view gate can enqueue metadata here. Keep its packet
	// order so absent or non-terminal annotations need no native allocation.
	err = batch.ReserveDiskReplayPayload(pool, credit, total, proofAt, func(i int) (*pipeline.Metadata, uint64, error) {
		if len(pending) == 0 || batch.Packets[i] != pending[0].packet {
			return nil, 0, nil
		}
		item := pending[0]
		pending = pending[1:]
		metadata, err := prepareMetadata(item.metadata)
		return metadata, item.bytes, err
	}, func(i int) (*radius.Observation, error) { return RADIUSFromProto(wire.Packets[i]) })
	if err != nil {
		return nil, err
	}
	return batch, nil
}

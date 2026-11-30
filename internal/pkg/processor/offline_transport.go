//go:build processor || tap || all

package processor

import (
	"strings"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

func hasOfflinePacketFacts(batch *data.PacketBatch) bool {
	if batch != nil {
		for _, packet := range batch.Packets {
			if packet != nil && packet.OfflineProvenance != nil {
				return true
			}
		}
	}
	return false
}

// A prepared store may also contain live/legacy records. Its durable codec
// capability never changes their clock domain or invents file provenance.
func decodeTransportBatch(batch *data.PacketBatch, version uint32) (*source.PacketBatch, error) {
	if err := packetwire.ValidateOfflineProvenanceBatch(batch, version); err != nil {
		return nil, err
	}
	if hasOfflinePacketFacts(batch) {
		return source.FromProtoBatchWithOfflineProvenanceE(batch)
	}
	return source.FromProtoBatchE(batch)
}

const (
	remotePreparedOwnerPrefix     = "replay/remote-v1/"
	bestEffortPreparedOwnerPrefix = remotePreparedOwnerPrefix + "best-effort/"
)

func isRemotePreparedOwner(owner string) bool {
	return strings.HasPrefix(owner, remotePreparedOwnerPrefix)
}

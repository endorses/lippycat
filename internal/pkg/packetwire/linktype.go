// Package packetwire defines shared raw-packet transport boundaries.
package packetwire

import (
	"errors"
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
)

// ErrWideLinkTypeUnsupported means the raw peer contract does not establish
// support for link codes beyond the legacy one-byte representation.
var ErrWideLinkTypeUnsupported = errors.New("raw peer has no negotiated wide link-type support")

// ValidateLegacyLinkTypes prevents an older receiver from narrowing a full-width
// protobuf link code to an unrelated frame type. No current raw transport or
// packet subscription negotiates wider support. This guard is about egress,
// not local decoding or custody: a rejected durable batch must remain pending.
// Nil handling and other packet validation remain with their existing owners.
func ValidateLegacyLinkTypes(batch *data.PacketBatch) error {
	if batch == nil {
		return nil
	}
	for _, packet := range batch.Packets {
		if packet != nil && packet.LinkType > 255 {
			return fmt.Errorf("%w: link type %d", ErrWideLinkTypeUnsupported, packet.LinkType)
		}
	}
	return nil
}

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

var ErrInvalidLinkTypeBits = errors.New("invalid raw link-type width contract")

const (
	LegacyLinkTypeBits uint32 = 8
	FullLinkTypeBits   uint32 = 32
)

// NormalizeLinkTypeBits interprets omission as the legacy representation. Width
// promises numeric preservation, independently of which formats have decoders.
func NormalizeLinkTypeBits(bits uint32) (uint32, error) {
	switch bits {
	case 0, LegacyLinkTypeBits:
		return LegacyLinkTypeBits, nil
	case FullLinkTypeBits:
		return FullLinkTypeBits, nil
	default:
		return 0, fmt.Errorf("%w: %d", ErrInvalidLinkTypeBits, bits)
	}
}

// NegotiateLinkTypeBits intersects an offer with every applicable registration
// and destination limit. All values must be recognized; unknown is not a fallback.
func NegotiateLinkTypeBits(offered uint32, limits ...uint32) (uint32, error) {
	bits, err := NormalizeLinkTypeBits(offered)
	if err != nil {
		return 0, err
	}
	for _, limit := range limits {
		bound, err := NormalizeLinkTypeBits(limit)
		if err != nil {
			return 0, err
		}
		if bound < bits {
			bits = bound
		}
	}
	return bits, nil
}

// ValidateLinkTypeSelection checks a readiness reply before adopting its width.
func ValidateLinkTypeSelection(offered, selected uint32) (uint32, error) {
	limit, err := NormalizeLinkTypeBits(offered)
	if err != nil {
		return 0, err
	}
	bits, err := NormalizeLinkTypeBits(selected)
	if err != nil {
		return 0, err
	}
	if bits > limit {
		return 0, fmt.Errorf("%w: selection %d exceeds offer %d", ErrInvalidLinkTypeBits, bits, limit)
	}
	return bits, nil
}

// WireLinkTypeSelection preserves omission for legacy callers whose strict
// readers reject unknown fields. The selection must already be negotiated.
func WireLinkTypeSelection(offered, selected uint32) uint32 {
	if offered == 0 {
		return 0
	}
	return selected
}

// PeerLinkTypeBits reads a frozen transport generation's selection. Existing
// streams without this optional interface retain their legacy width.
func PeerLinkTypeBits(peer any) uint32 {
	if peer, ok := peer.(interface{ RawLinkTypeBits() uint32 }); ok {
		return peer.RawLinkTypeBits()
	}
	return LegacyLinkTypeBits
}

// ValidateLegacyLinkTypes prevents an older receiver from narrowing a full-width
// protobuf link code to an unrelated frame type. This guard is about egress,
// not local decoding or custody: a rejected durable batch must remain pending.
// Nil handling and other packet validation remain with their existing owners.
func ValidateLegacyLinkTypes(batch *data.PacketBatch) error {
	return ValidateBatchLinkTypes(batch, LegacyLinkTypeBits)
}

// ValidateBatchLinkTypes never rewrites payloads or custody. A full-width peer
// may preserve an unknown code as opaque data; a legacy peer cannot receive it.
func ValidateBatchLinkTypes(batch *data.PacketBatch, selected uint32) error {
	bits, err := NormalizeLinkTypeBits(selected)
	if err != nil {
		return err
	}
	if batch == nil {
		return nil
	}
	for _, packet := range batch.Packets {
		if packet != nil && packet.LinkType > 255 && bits == LegacyLinkTypeBits {
			return fmt.Errorf("%w: link type %d", ErrWideLinkTypeUnsupported, packet.LinkType)
		}
		if link := packet.GetLiveFragmentOriginals().GetOriginalLinkType(); link > 255 && bits == LegacyLinkTypeBits {
			return fmt.Errorf("%w: physical live fragment link type %d", ErrWideLinkTypeUnsupported, link)
		}
		if link := packet.GetLiveTcpOriginals().GetOriginalLinkType(); link > 255 && bits == LegacyLinkTypeBits {
			return fmt.Errorf("%w: original live TCP link type %d", ErrWideLinkTypeUnsupported, link)
		}
	}
	return nil
}

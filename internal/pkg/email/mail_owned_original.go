//go:build hunter || all

package email

import (
	"math"
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
)

// mailOwnedOriginal carries the immutable admission charge with the original as
// it moves between the queue, graph and detached leases. Packet embeds a fresh
// decoder over privately copied bytes; it never retains the source packet.
// Decoder allocations and ancillary/provenance referents are not covered by
// this descriptor and source-identity text reservation.
type mailOwnedOriginal struct {
	gopacket.Packet
	bytes         uint64
	identityBytes uint64
}

// mailOriginalIdentitySize is allocation free and precedes provider callbacks.
// Scope text is immutable and shared, but charged conservatively per carrier:
// both PacketInfo and the recognized packet stamp survive, even when equal.
// Identity uses session/aggregate bytes, outside the parser/proof content limit.
func mailOriginalIdentitySize(info capture.PacketInfo) (uint64, bool) {
	if len(info.Interface) > observationscope.MaxIdentifierBytes || len(info.SourcePath) > observationscope.MaxIdentifierBytes {
		return 0, false
	}
	scopeBytes := info.ObservationScope.RetainedTextBytes()
	stampedBytes := capture.PacketObservationScope(info.Packet).RetainedTextBytes()
	if scopeBytes < 0 || stampedBytes < 0 {
		return 0, false
	}
	n := uint64(unsafe.Sizeof(mailOwnedOriginal{}))
	for _, size := range []int{len(info.Interface), len(info.SourcePath), scopeBytes, stampedBytes} {
		if uint64(size) > math.MaxUint64-n {
			return 0, false
		}
		n += uint64(size)
	}
	return n, true
}

func mailOriginalBytes(packet gopacket.Packet) uint64 {
	if owned, ok := packet.(*mailOwnedOriginal); ok {
		return owned.bytes
	}
	return uint64(len(packet.Data()))
}

func mailOriginalIdentityBytes(packet gopacket.Packet) uint64 {
	if owned, ok := packet.(*mailOwnedOriginal); ok {
		return owned.identityBytes
	}
	return 0
}

// cloneMailOriginal runs only after both the original and queue reservations
// succeed. Keep the decoder selection and metadata behavior of capture intact.
func cloneMailOriginal(info capture.PacketInfo, bytes, identityBytes uint64) capture.PacketInfo {
	owned := make([]byte, len(info.Packet.Data()))
	copy(owned, info.Packet.Data())
	var decoder gopacket.Decoder = info.LinkType
	if info.LinkType == 0 {
		decoder = gopacket.LayerTypePayload
		if layers := info.Packet.Layers(); len(layers) > 0 {
			decoder = layers[0].LayerType()
		}
	}
	packet := gopacket.NewPacket(owned, decoder, gopacket.DecodeOptions{NoCopy: true})
	if metadata := info.Packet.Metadata(); metadata != nil {
		*packet.Metadata() = *metadata
		if metadata.AncillaryData != nil {
			packet.Metadata().AncillaryData = make([]any, len(metadata.AncillaryData))
			copy(packet.Metadata().AncillaryData, metadata.AncillaryData)
		}
	}
	info.Packet = &mailOwnedOriginal{Packet: packet, bytes: bytes, identityBytes: identityBytes}
	info.Interface = strings.Clone(info.Interface)
	info.SourcePath = strings.Clone(info.SourcePath)
	return info
}

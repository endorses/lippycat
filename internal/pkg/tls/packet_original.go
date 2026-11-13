//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"math"
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
)

// tlsOwnedOriginal carries the immutable admission charge with the original as
// it moves between the queue, graph and detached leases. Packet embeds a fresh
// decoder over privately copied bytes; it never retains the source packet.
// The metadata charge covers its descriptor, source/provenance identity text,
// provenance descriptor, exact ancillary arrays and attached RADIUS observations.
// Lazy decoder allocations remain outside this logical reservation. Unknown
// ancillary referents are rejected before selection or retention.
type tlsOwnedOriginal struct {
	gopacket.Packet
	bytes         uint64
	metadataBytes uint64
}

// tlsOriginalMetadataSize is allocation free and precedes provider callbacks.
// Scope text is immutable and shared, but charged conservatively per carrier,
// including every recognized ancillary stamp and its fixed descriptor. Metadata
// uses session/aggregate bytes, outside the parser/proof content limit.
func tlsOriginalMetadataSize(info capture.PacketInfo) (uint64, bool) {
	if len(info.Interface) > observationscope.MaxIdentifierBytes || len(info.SourcePath) > observationscope.MaxIdentifierBytes {
		return 0, false
	}
	scopeBytes := info.ObservationScope.RetainedTextBytes() + info.NativeEncapsulationScope.RetainedTextBytes()
	if scopeBytes < 0 {
		return 0, false
	}
	n := uint64(unsafe.Sizeof(tlsOwnedOriginal{}))
	add := func(size uint64) bool {
		if size > math.MaxUint64-n {
			return false
		}
		n += size
		return true
	}
	if !add(uint64(len(info.Interface))) || !add(uint64(len(info.SourcePath))) || !add(uint64(scopeBytes)) {
		return 0, false
	}
	ancillary := func(items []any) bool { size, ok := capture.RetainedAncillarySize(items); return ok && add(size) }

	if info.Packet != nil {
		if metadata := info.Packet.Metadata(); metadata != nil && !ancillary(metadata.AncillaryData) {
			return 0, false
		}
	}
	if p := info.Provenance; p != nil {
		if len(p.SourcePath) > observationscope.MaxIdentifierBytes {
			return 0, false
		}
		if !add(uint64(unsafe.Sizeof(offline.PacketProvenance{}))) || !add(uint64(len(p.SourcePath))) ||
			!ancillary(p.OriginalCapture.AncillaryData) || !ancillary(p.EffectiveCapture.AncillaryData) {
			return 0, false
		}
	}
	if info.Original != nil {
		size, valid := capture.RetainedOriginalRecordSize(info.Original)
		if !valid || !add(size) {
			return 0, false
		}
	}
	radiusBytes, ok := info.RADIUS.RetainedCloneSize()
	if !ok || !add(radiusBytes) {
		return 0, false
	}
	return n, true
}

func tlsOriginalBytes(packet gopacket.Packet) uint64 {
	if owned, ok := packet.(*tlsOwnedOriginal); ok {
		return owned.bytes
	}
	return uint64(len(packet.Data()))
}

func tlsOriginalMetadataBytes(packet gopacket.Packet) uint64 {
	if owned, ok := packet.(*tlsOwnedOriginal); ok {
		return owned.metadataBytes
	}
	return 0
}

// cloneTLSOriginal runs only after both the original and queue reservations
// succeed. Keep the decoder selection and metadata behavior of capture intact.
func cloneTLSOriginal(info capture.PacketInfo, bytes, metadataBytes uint64) (capture.PacketInfo, bool) {
	owned := make([]byte, len(info.Packet.Data()))
	copy(owned, info.Packet.Data())
	packet := packetview.DecodeOuter(owned, info.LinkType).Packet
	if metadata := info.Packet.Metadata(); metadata != nil {
		*packet.Metadata() = *metadata
		var ok bool
		packet.Metadata().AncillaryData, ok = capture.CloneRetainedAncillary(metadata.AncillaryData)
		if !ok {
			return capture.PacketInfo{}, false
		}
	}
	if info.Provenance != nil {
		provenance := *info.Provenance
		provenance.SourcePath = strings.Clone(provenance.SourcePath)
		var ok bool
		provenance.OriginalCapture.AncillaryData, ok = capture.CloneRetainedAncillary(provenance.OriginalCapture.AncillaryData)
		if !ok {
			return capture.PacketInfo{}, false
		}
		provenance.EffectiveCapture.AncillaryData, ok = capture.CloneRetainedAncillary(provenance.EffectiveCapture.AncillaryData)
		if !ok {
			return capture.PacketInfo{}, false
		}
		info.Provenance = &provenance
	}
	if info.Original != nil {
		original, err := capture.CloneOriginalRecord(info.Original)
		if err != nil {
			return capture.PacketInfo{}, false
		}
		info.Original = original
	}
	info.RADIUS = info.RADIUS.CloneRetained()
	info.Packet = &tlsOwnedOriginal{Packet: packet, bytes: bytes, metadataBytes: metadataBytes}
	info.Interface = strings.Clone(info.Interface)
	info.SourcePath = strings.Clone(info.SourcePath)
	// Construct a fresh exported envelope: capture's private queue-order marker
	// belongs to the live scheduling lane and must not survive raw retention.
	return capture.PacketInfo{Original: info.Original, ObservationTime: info.ObservationTime, ObservationTimeKnown: info.ObservationTimeKnown, NativeEncapsulationScope: info.NativeEncapsulationScope, ObservationScope: info.ObservationScope, RADIUS: info.RADIUS,
		Provenance: info.Provenance, LinkType: info.LinkType, Packet: info.Packet,
		Interface: info.Interface, SourcePath: info.SourcePath, SourceIndex: info.SourceIndex,
		SourceSequence: info.SourceSequence, SourceInterfaceID: info.SourceInterfaceID}, true
}

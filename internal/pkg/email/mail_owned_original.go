//go:build hunter || tap || all

package email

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

// mailOwnedOriginal carries the immutable admission charge with the original as
// it moves between the queue, graph and detached leases. Packet embeds a fresh
// decoder over privately copied bytes; it never retains the source packet.
// The metadata charge covers its descriptor, source/provenance identity text,
// provenance descriptor, exact ancillary arrays and attached RADIUS observations.
// Decoder allocations and unknown ancillary referents remain outside this
// reservation.
type mailOwnedOriginal struct {
	gopacket.Packet
	bytes         uint64
	metadataBytes uint64
}

// mailOriginalMetadataSize is allocation free and precedes provider callbacks.
// Scope text is immutable and shared, but charged conservatively per carrier,
// including every recognized ancillary stamp and its fixed descriptor. Metadata
// uses session/aggregate bytes, outside the parser/proof content limit.
func mailOriginalMetadataSize(info capture.PacketInfo) (uint64, bool) {
	if len(info.Interface) > observationscope.MaxIdentifierBytes || len(info.SourcePath) > observationscope.MaxIdentifierBytes {
		return 0, false
	}
	scopeBytes := info.ObservationScope.RetainedTextBytes()
	if scopeBytes < 0 {
		return 0, false
	}
	n := uint64(unsafe.Sizeof(mailOwnedOriginal{}))
	add := func(size uint64) bool {
		if size > math.MaxUint64-n {
			return false
		}
		n += size
		return true
	}
	if !add(uint64(len(info.Interface))) || !add(uint64(len(info.SourcePath))) || !add(uint64(scopeBytes)) || !add(uint64(info.NativeEncapsulationScope.RetainedTextBytes())) {
		return 0, false
	}
	ancillary := func(items []any) bool {
		const itemBytes = uint64(unsafe.Sizeof(any(nil)))
		if uint64(len(items)) > math.MaxUint64/itemBytes || !add(uint64(len(items))*itemBytes) {
			return false
		}
		stampBytes, ok := capture.AncillaryCaptureStampBytes(items)
		return ok && add(stampBytes)
	}
	if info.Packet != nil {
		if metadata := info.Packet.Metadata(); metadata != nil && !ancillary(metadata.AncillaryData) {
			return 0, false
		}
	}
	if info.Original != nil && capture.OriginalRecordForPacket(info.Packet) != info.Original {
		originalBytes, ok := capture.RetainedOriginalRecordSize(info.Original)
		if !ok || !add(originalBytes) {
			return 0, false
		}
	}
	if p := info.Provenance; p != nil {
		if p.ViewRecipe != nil {
			stepSize := uint64(unsafe.Sizeof(packetview.Step{}))
			if uint64(len(p.ViewRecipe.Steps)) > math.MaxUint64/stepSize || !add(uint64(unsafe.Sizeof(packetview.Recipe{}))) || !add(uint64(len(p.ViewRecipe.Steps))*stepSize) {
				return 0, false
			}
		}
		if !add(uint64(unsafe.Sizeof(offline.PacketProvenance{}))) || !add(uint64(len(p.SourcePath))) ||
			!ancillary(p.OriginalCapture.AncillaryData) || !ancillary(p.EffectiveCapture.AncillaryData) {
			return 0, false
		}
	}
	radiusBytes, ok := info.RADIUS.RetainedCloneSize()
	if !ok || !add(radiusBytes) {
		return 0, false
	}
	return n, true
}

// cloneMailAncillary detaches the exact array while preserving every value.
// Scope values are immutable; unknown referents keep their existing semantics.
func cloneMailAncillary(items []any) []any {
	if items == nil {
		return nil
	}
	cloned := make([]any, len(items))
	copy(cloned, items)
	return cloned
}

func mailOriginalBytes(packet gopacket.Packet) uint64 {
	if owned, ok := packet.(*mailOwnedOriginal); ok {
		return owned.bytes
	}
	return uint64(len(packet.Data()))
}

func mailOriginalMetadataBytes(packet gopacket.Packet) uint64 {
	if owned, ok := packet.(*mailOwnedOriginal); ok {
		return owned.metadataBytes
	}
	return 0
}

// cloneMailOriginal runs only after both the original and queue reservations
// succeed. Keep the decoder selection and metadata behavior of capture intact.
func cloneMailOriginal(info capture.PacketInfo, bytes, metadataBytes uint64) capture.PacketInfo {
	owned := make([]byte, len(info.Packet.Data()))
	copy(owned, info.Packet.Data())
	var decoder gopacket.Decoder = info.LinkType
	if info.LinkType == 0 {
		decoder = gopacket.LayerTypePayload
		if layers := info.Packet.Layers(); len(layers) > 0 {
			decoder = layers[0].LayerType()
		}
	}
	packet := packetview.Decode(owned, info.LinkType).Packet
	if info.LinkType == 0 {
		packet = gopacket.NewPacket(owned, decoder, gopacket.DecodeOptions{NoCopy: true})
	}
	if metadata := info.Packet.Metadata(); metadata != nil {
		*packet.Metadata() = *metadata
		packet.Metadata().AncillaryData = cloneMailAncillary(metadata.AncillaryData)
	}
	if info.Provenance != nil {
		provenance := *info.Provenance
		provenance.SourcePath = strings.Clone(provenance.SourcePath)
		if provenance.ViewRecipe != nil {
			recipe := provenance.ViewRecipe.Clone()
			provenance.ViewRecipe = &recipe
		}
		provenance.OriginalCapture.AncillaryData = cloneMailAncillary(provenance.OriginalCapture.AncillaryData)
		provenance.EffectiveCapture.AncillaryData = cloneMailAncillary(provenance.EffectiveCapture.AncillaryData)
		info.Provenance = &provenance
	}
	info.RADIUS = info.RADIUS.CloneRetained()
	info.Packet = &mailOwnedOriginal{Packet: packet, bytes: bytes, metadataBytes: metadataBytes}
	info.Interface = strings.Clone(info.Interface)
	info.SourcePath = strings.Clone(info.SourcePath)
	return info
}

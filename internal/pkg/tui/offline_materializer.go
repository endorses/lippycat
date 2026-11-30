//go:build tui || all

package tui

import (
	"context"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetview"

	"github.com/endorses/lippycat/internal/pkg/offline"
	tlspkg "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
)

// materializeOfflinePacket reconstructs only packet-local metadata. Application
// classification, Info and stateful results were frozen during ordered analysis;
// selection never consults a detector, tracker, key log or live configuration.
// The backend applies finalized exceptional metadata after this decode.
func materializeOfflinePacket(ctx context.Context, raw []byte, summary offline.Summary) (types.PacketDisplay, error) {
	if err := ctx.Err(); err != nil {
		return types.PacketDisplay{}, err
	}
	packet := summary.DisplayFields()
	packet.RawData = raw
	analysis, link := raw, packet.LinkType
	if packet.ViewRecipe != nil {
		view, err := packetview.Apply(raw, packet.LinkType, *packet.ViewRecipe)
		if err != nil {
			return types.PacketDisplay{}, err
		}
		if view.Status != packetview.Terminal {
			return packet, ctx.Err()
		}
		analysis, link = view.Packet.Data(), view.LinkType
	}
	if summary.HasField("dns") {
		packet.DNSData = parseDNSFromRawData(analysis, link)
	}
	if summary.HasField("http") {
		packet.HTTPData = parseHTTPFromRawData(analysis, link)
	}
	if summary.HasField("tls") {
		decoded := gopacket.NewPacket(analysis, link, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
		packet.TLSData = tlspkg.NewParser().Parse(decoded)
	}
	return packet, ctx.Err()
}

// offlineOriginalDetail binds export bytes to their physical backing while the
// packet's classification and stateful metadata remain the analysis result.
func offlineOriginalDetail(detail *offline.Detail, info capture.PacketInfo) offline.PacketProvenance {
	// Indexed storage owns these facts in its separate provenance registry. Do
	// not retain an unencoded duplicate in the compact writer's detail queue.
	detail.Packet.FileFacts = nil
	var provenance offline.PacketProvenance
	if info.Provenance != nil {
		provenance = *info.Provenance
	}
	if original := info.OriginalRecord(); original != nil {
		ci := original.CaptureInfo()
		detail.Packet.RawData = original.Data()
		detail.Packet.Timestamp, detail.Packet.Length = ci.Timestamp, ci.Length
		detail.Packet.LinkType = original.LinkType()
		recipe := original.Recipe()
		detail.Packet.ViewRecipe = &recipe
		detail.Packet.Original = nil
		detail.CapturedLength, detail.OriginalLength = uint32(ci.CaptureLength), uint32(ci.Length)
		provenance.Locator = provenance.OriginalLocator
		provenance.EffectiveCapture, provenance.EffectiveLinkType = ci, original.LinkType()
	}
	return provenance
}

package capture

import (
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
)

// FilePacketFacts copies source facts without carrying locators or local
// authority into a display. hasOriginal describes retained physical bytes.
func FilePacketFacts(p *offline.PacketProvenance, hasOriginal bool) *types.FilePacketFacts {
	if p == nil {
		return nil
	}
	c := p.Context
	representation := types.FilePacketOriginal
	if p.Derived && !hasOriginal {
		representation = types.FilePacketRepresentative
	}
	// AncillaryData is parser-owned and is not part of the immutable scalar
	// capture contract. Do not retain its potentially mutable objects.
	captureInfo := func(ci gopacket.CaptureInfo) gopacket.CaptureInfo {
		ci.AncillaryData = nil
		return ci
	}
	var recipe *packetview.Recipe
	if p.ViewRecipe != nil {
		copy := p.ViewRecipe.Clone()
		recipe = &copy
	}
	return &types.FilePacketFacts{
		ViewRecipe: recipe,
		Context: types.FileCaptureContext{
			Format: uint8(c.Format), ByteOrder: uint8(c.ByteOrder), SectionID: c.SectionID,
			InterfaceID: c.InterfaceID, LinkType: c.LinkType, Snaplen: c.Snaplen,
			TimestampResolutionBase: c.TimestampResolutionBase, TimestampResolutionExponent: c.TimestampResolutionExponent,
			TimestampOffset: c.TimestampOffset, TimestampMissing: c.TimestampMissing,
		},
		SourcePath: p.SourcePath, SourceIndex: p.SourceIndex, PhysicalOrdinal: p.PhysicalOrdinal, LogicalSequence: p.LogicalSequence,
		OriginalCapture: captureInfo(p.OriginalCapture), OriginalLinkType: p.OriginalLinkType,
		EffectiveCapture: captureInfo(p.EffectiveCapture), EffectiveLinkType: p.EffectiveLinkType,
		Derived: p.Derived, Representation: representation,
	}
}

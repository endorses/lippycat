package offline

import (
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// PacketProvenance separates the physical input frame from the normalized
// logical packet. For reassembly, OriginalCapture identifies the completing
// frame; effective metadata describes the exact bytes referenced by Locator.
// Values are immutable after publication.
type PacketProvenance struct {
	Context CaptureContext
	Locator Locator
	// OriginalLocator references the physical record when ViewRecipe is non-nil.
	// A nil recipe preserves the legacy completing-fragment metadata contract.
	OriginalLocator Locator
	// Contributors references the admitted physical records of an indexed reassembly.
	Contributors      Locator
	ViewRecipe        *packetview.Recipe
	Derived           bool
	SourceIndex       uint32
	SourcePath        string
	PhysicalOrdinal   uint64
	LogicalSequence   uint64
	OriginalCapture   gopacket.CaptureInfo
	OriginalLinkType  layers.LinkType
	EffectiveCapture  gopacket.CaptureInfo
	EffectiveLinkType layers.LinkType
}

package types

import (
	"time"

	"github.com/endorses/lippycat/internal/pkg/packetview"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// FilePacketRepresentation identifies whether retained bytes are a physical
// capture record or a derived representative. It supplies no capture authority.
type FilePacketRepresentation uint8

const (
	FilePacketOriginal FilePacketRepresentation = iota + 1
	FilePacketRepresentative
)

// FileCaptureContext describes the physical parser domain. Numeric format and
// byte-order values retain the source contract without depending on its codec.
type FileCaptureContext struct {
	Format, ByteOrder                uint8
	SectionID, InterfaceID, LinkType uint32
	Snaplen                          uint32
	TimestampResolutionBase          uint8
	TimestampResolutionExponent      uint8
	TimestampOffset                  int64
	TimestampMissing                 bool
}

// FilePacketFacts retains immutable physical file facts independently of display
// and analysis fields. Empty CaptureEpoch means unavailable. This value has no
// backing locator, source classification, authorization, or replay capability.
type FilePacketFacts struct {
	ViewRecipe      *packetview.Recipe `json:",omitempty"`
	Context         FileCaptureContext
	SourcePath      string
	SourceIndex     uint32
	PhysicalOrdinal uint64
	LogicalSequence uint64
	// Transport identity is retained separately from the physical file epoch.
	SourceNodeID          string
	ProducerSessionID     string
	TransportCaptureEpoch string
	CaptureEpoch          string
	OriginalCapture       gopacket.CaptureInfo
	OriginalLinkType      layers.LinkType
	EffectiveCapture      gopacket.CaptureInfo
	EffectiveLinkType     layers.LinkType
	ObservationTime       time.Time
	ObservationTimeKnown  bool
	Derived               bool
	Representation        FilePacketRepresentation
}

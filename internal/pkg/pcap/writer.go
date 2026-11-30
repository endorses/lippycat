package pcap

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// PcapWriter defines the interface for writing packets to PCAP files
// This interface is used by both TUI (for user-initiated saves) and
// processor (for automated capture to disk)
type PcapWriter interface {
	// WritePacket writes a single packet to the PCAP file
	WritePacket(pkt types.PacketDisplay) error

	// Close closes the writer and flushes data to disk
	Close() error

	// PacketCount returns the number of packets written
	PacketCount() int

	// FilePath returns the path to the PCAP file
	FilePath() string
}

// Config holds common configuration for PCAP writers
type Config struct {
	FilePath      string          // Path to output PCAP file
	LinkType      layers.LinkType // Link layer type (usually Ethernet)
	LinkTypeKnown bool            // Allows the explicitly known NULL link type (zero).
	Snaplen       uint32          // Maximum captured record bytes accepted by this file
	SyncInterval  time.Duration   // How often to sync to disk (streaming only, 0 = after each packet)
	BufferSize    int             // Write buffer size (streaming only)
}

// DefaultConfig returns default PCAP writer configuration
func DefaultConfig() Config {
	return Config{
		LinkType:     layers.LinkTypeEthernet,
		Snaplen:      constants.DefaultPCAPSnapLen,
		SyncInterval: 5 * time.Second,
		BufferSize:   1000,
	}
}

// ErrNoRawData identifies legacy display records that have no retained bytes.
var ErrNoRawData = errors.New("packet has no raw data")

// PacketDisplayLinkType returns the retained physical record link type.
func PacketDisplayLinkType(pkt types.PacketDisplay) layers.LinkType {
	if pkt.FileFacts != nil {
		return pkt.FileFacts.OriginalLinkType
	}
	if pkt.Original != nil {
		return pkt.Original.LinkType()
	}
	return pkt.LinkType
}

// ValidatePacketDisplay checks the complete record before a writer mutates output.
func ValidatePacketDisplay(pkt types.PacketDisplay, config Config) error {
	ci, raw, err := PacketDisplayToGopacket(pkt)
	if errors.Is(err, ErrNoRawData) {
		return nil // Legacy displays without retained bytes remain skippable.
	}
	if err != nil {
		return err
	}
	if (pkt.FileFacts != nil || pkt.Original != nil || pkt.LinkType != 0) && PacketDisplayLinkType(pkt) != config.LinkType {
		return fmt.Errorf("cannot export mixed link types to PCAP")
	}
	return ValidateCaptureInfo(ci, raw, config.Snaplen)
}

// PacketDisplayToGopacket converts a PacketDisplay to gopacket format
// Returns CaptureInfo and raw packet bytes suitable for PCAP writing
func PacketDisplayToGopacket(pkt types.PacketDisplay) (gopacket.CaptureInfo, []byte, error) {
	if facts := pkt.FileFacts; facts != nil {
		if facts.Representation != types.FilePacketOriginal {
			return gopacket.CaptureInfo{}, nil, fmt.Errorf("cannot export a derived representative as a physical PCAP record")
		}
		if facts.Context.TimestampMissing {
			return gopacket.CaptureInfo{}, nil, fmt.Errorf("cannot export a missing physical timestamp to PCAP")
		}
		ci, raw := facts.OriginalCapture, pkt.RawData
		if pkt.Original != nil {
			raw = pkt.Original.Data()
		}
		if err := ValidateCaptureInfo(ci, raw, math.MaxUint32); err != nil {
			return gopacket.CaptureInfo{}, nil, err
		}
		return ci, raw, nil
	}
	if pkt.RawData == nil || len(pkt.RawData) == 0 {
		return gopacket.CaptureInfo{}, nil, ErrNoRawData
	}

	ci := gopacket.CaptureInfo{
		Timestamp:     pkt.Timestamp,
		CaptureLength: len(pkt.RawData),
		Length:        pkt.Length,
	}

	// If Length is 0, use RawData length as fallback
	if ci.Length == 0 {
		ci.Length = len(pkt.RawData)
	}

	return ci, pkt.RawData, nil
}

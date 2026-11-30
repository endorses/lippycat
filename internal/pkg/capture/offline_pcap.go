package capture

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// offlinePacketLocation describes the last successfully parsed physical packet.
// Offsets count bytes consumed by the parser, never a buffered file's seek head.
type offlinePacketLocation struct {
	PayloadOffset   int64
	PhysicalOrdinal uint64
	CaptureInfo     gopacket.CaptureInfo
	Context         offline.CaptureContext
}

type offlinePCAPReader struct {
	maxPacketBytes, maxRecordBytes uint64
	reader                         io.Reader
	order                          binary.ByteOrder
	factor                         uint32
	snaplen                        uint32
	linkType                       layers.LinkType
	offset                         int64
	ordinal                        uint64
	location                       offlinePacketLocation
	context                        offline.CaptureContext
}

func newOfflinePCAPReader(reader io.Reader) (*offlinePCAPReader, error) {
	var header [24]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, fmt.Errorf("read PCAP header: %w", err)
	}
	r := &offlinePCAPReader{reader: reader, offset: 24, factor: 1000}
	switch string(header[:4]) {
	case "\xd4\xc3\xb2\xa1":
		r.order = binary.LittleEndian
	case "\xa1\xb2\xc3\xd4":
		r.order = binary.BigEndian
	case "\x4d\x3c\xb2\xa1":
		r.order, r.factor = binary.LittleEndian, 1
	case "\xa1\xb2\x3c\x4d":
		r.order, r.factor = binary.BigEndian, 1
	default:
		return nil, fmt.Errorf("unrecognized PCAP magic %x", header[:4])
	}
	if major := r.order.Uint16(header[4:6]); major != 2 {
		return nil, fmt.Errorf("unknown PCAP major version %d", major)
	}
	if minor := r.order.Uint16(header[6:8]); minor != 4 {
		return nil, fmt.Errorf("unknown PCAP minor version %d", minor)
	}
	snaplen := r.order.Uint32(header[16:20])
	if snaplen == 0 {
		return nil, fmt.Errorf("classic PCAP snap length must be nonzero")
	}
	linkType := r.order.Uint32(header[20:24]) & 0xffff
	r.linkType = layers.LinkType(linkType)
	r.context = offline.CaptureContext{Format: offline.CaptureFormatPCAP, ByteOrder: offline.CaptureLittleEndian, LinkType: linkType, Snaplen: snaplen, TimestampResolutionBase: 10, TimestampResolutionExponent: 6}
	if r.order == binary.BigEndian {
		r.context.ByteOrder = offline.CaptureBigEndian
	}
	if r.factor == 1 {
		r.context.TimestampResolutionExponent = 9
	}
	r.snaplen = min(snaplen, offlineMaxPacketBytes)
	return r, nil
}

func (r *offlinePCAPReader) LinkType() layers.LinkType { return r.linkType }
func (r *offlinePCAPReader) Snaplen() uint32           { return r.snaplen }
func (r *offlinePCAPReader) PacketLocation() offlinePacketLocation {
	return r.location
}

func (r *offlinePCAPReader) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return r.readPacketDataInto(nil)
}

// readPacketDataInto borrows scratch only when the complete record fits. The
// ordered preparation caller finishes consuming it before the next read.
func (r *offlinePCAPReader) readPacketDataInto(scratch []byte) ([]byte, gopacket.CaptureInfo, error) {
	var header [16]byte
	var ci gopacket.CaptureInfo
	if _, err := io.ReadFull(r.reader, header[:]); err != nil {
		return nil, ci, err
	}
	// Validate before scaling: multiplication in the wire's uint32 domain can
	// wrap, and time.Unix would silently normalize malformed fractions.
	fraction := r.order.Uint32(header[4:8])
	if uint64(fraction) >= uint64(time.Second)/uint64(r.factor) {
		return nil, ci, fmt.Errorf("invalid PCAP timestamp fraction")
	}
	ci.Timestamp = time.Unix(int64(r.order.Uint32(header[:4])), int64(fraction)*int64(r.factor)).UTC()
	caplen, original := r.order.Uint32(header[8:12]), r.order.Uint32(header[12:16])
	if uint64(caplen) > uint64(math.MaxInt) || uint64(original) > uint64(math.MaxInt) {
		return nil, ci, fmt.Errorf("PCAP packet lengths exceed addressable memory")
	}
	if r.maxPacketBytes != 0 && uint64(caplen) > r.maxPacketBytes {
		return nil, ci, fmt.Errorf("PCAP packet exceeds max_packet_bytes (%d)", r.maxPacketBytes)
	}
	if r.maxRecordBytes != 0 && uint64(caplen)+16 > r.maxRecordBytes {
		return nil, ci, fmt.Errorf("PCAP record exceeds max_record_bytes (%d)", r.maxRecordBytes)
	}
	ci.CaptureLength = int(caplen)
	ci.Length = int(original)
	if ci.CaptureLength > int(r.snaplen) {
		return nil, ci, fmt.Errorf("capture length exceeds snap length: %d > %d", ci.CaptureLength, r.snaplen)
	}
	if ci.CaptureLength > ci.Length {
		return nil, ci, fmt.Errorf("capture length exceeds original packet length: %d > %d", ci.CaptureLength, ci.Length)
	}
	if r.offset > math.MaxInt64-16-int64(ci.CaptureLength) || r.ordinal == math.MaxUint64 {
		return nil, ci, fmt.Errorf("PCAP packet location overflow")
	}
	var data []byte
	if scratch != nil && ci.CaptureLength <= len(scratch) {
		data = scratch[:ci.CaptureLength:ci.CaptureLength]
	} else {
		data = make([]byte, ci.CaptureLength)
	}
	if _, err := io.ReadFull(r.reader, data); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, ci, err
	}
	r.location = offlinePacketLocation{PayloadOffset: r.offset + 16, PhysicalOrdinal: r.ordinal, CaptureInfo: ci, Context: r.context}
	r.offset += 16 + int64(ci.CaptureLength)
	r.ordinal++
	return data, ci, nil
}

package capture

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
)

// checkedNGReader validates framing before pcapgo can allocate from a claimed
// packet length. Section-local interfaces retain their exact physical domain.
const maxOfflineNGInterfaces = 4096

type offlineNGInterface struct {
	snaplen         uint32
	resolution      byte
	timestampOffset int64
	linkType        uint32
	metadata, stats *offlineReaderReservation
}
type checkedNGReader struct {
	readerBudget                                    *offlineReaderBudget
	sectionMetadata, retiringSection, retiringStats *offlineReaderReservation
	retiringInterfaces                              []offlineNGInterface
	retiringInterfaceCount                          int
	reader                                          io.Reader
	ctx                                             context.Context
	order                                           binary.ByteOrder
	pending                                         []byte
	sections                                        uint64
	sectionEnd                                      int64
	sectionEndKnown                                 bool
	interfaces                                      int
	interfaceInfo                                   []offlineNGInterface
	interfaceBudget                                 *offlineInterfaceBudget
	reservedInterfaces                              int
	snaplen                                         uint32
	resolution                                      byte
	timestampOffset                                 int64
	packetTimestamp                                 time.Time
	offset                                          int64
	ordinal                                         uint64
	location                                        offlinePacketLocation
	linkType                                        uint32
}

// pcapgo v1.1.19 treats explicit second resolution as microseconds and rounds
// binary resolutions before scaling, changing packet order across sources.
// Use the framing reader's exact conversion of the original packet ticks.
type offlineNGPacketReader struct {
	reader          *pcapgo.NgReader
	framing         *checkedNGReader
	location        offlinePacketLocation
	prefetched      []byte
	prefetchedInfo  gopacket.CaptureInfo
	prefetchedReady bool
}

func (r *offlineNGPacketReader) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if r.prefetchedReady {
		r.prefetchedReady = false
		data, ci := r.prefetched, r.prefetchedInfo
		r.prefetched, r.prefetchedInfo = nil, gopacket.CaptureInfo{}
		return data, ci, nil
	}
	data, ci, err := r.reader.ReadPacketData()
	if err == nil {
		// Mixed-link pcapgo exposes its internal layers.LinkType carrier in
		// ancillary data. The checked physical Context already owns that fact.
		// Keep this library-only carrier out of downstream retained metadata,
		// whose closed type contract deliberately rejects arbitrary values.
		ci.AncillaryData = nil
		ci.Timestamp = r.framing.packetTimestamp
		r.location = r.framing.location
		r.location.CaptureInfo = ci
	}
	return data, ci, err
}

func (r *offlineNGPacketReader) PacketLocation() offlinePacketLocation { return r.location }

func (r *checkedNGReader) timestamp(ticks uint64) (time.Time, error) {
	if (r.resolution&0x80 == 0 && r.resolution > 19) || r.resolution&0x7f > 63 {
		return time.Time{}, fmt.Errorf("unsupported PCAPNG timestamp resolution")
	}
	denominator := uint64(1)
	if r.resolution&0x80 != 0 {
		denominator <<= r.resolution & 0x7f
	} else {
		for i := byte(0); i < r.resolution; i++ {
			denominator *= 10
		}
	}
	// The intermediate product can exceed uint64 at high resolutions.
	hi, lo := bits.Mul64(ticks%denominator, 1_000_000_000)
	nanos, _ := bits.Div64(hi, lo, denominator)
	// Add the signed offset without first narrowing the unsigned quotient.
	// A quotient above MaxInt64 can still yield a valid time after cancellation.
	quotient := ticks / denominator
	var seconds int64
	if r.timestampOffset >= 0 {
		if quotient > uint64(math.MaxInt64-r.timestampOffset) {
			return time.Time{}, fmt.Errorf("PCAPNG timestamp seconds out of range")
		}
		seconds = int64(quotient) + r.timestampOffset
	} else {
		magnitude := uint64(-(r.timestampOffset + 1)) + 1
		if quotient >= magnitude {
			positive := quotient - magnitude
			if positive > math.MaxInt64 {
				return time.Time{}, fmt.Errorf("PCAPNG timestamp seconds out of range")
			}
			seconds = int64(positive)
		} else {
			difference := magnitude - quotient
			if difference == uint64(1)<<63 {
				seconds = math.MinInt64
			} else {
				seconds = -int64(difference)
			}
		}
	}
	// time.Time stores seconds from year 1. Its internal epoch addition must
	// not overflow. Keep the seconds+nanos domain used by offline storage;
	// timestamps outside the narrower UnixNano range remain valid here.
	const unixToInternal = int64(62135596800)
	if seconds > math.MaxInt64-unixToInternal {
		return time.Time{}, fmt.Errorf("PCAPNG timestamp exceeds time.Time range")
	}
	return time.Unix(seconds, int64(nanos)).UTC(), nil
}

func (r *checkedNGReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if len(r.pending) == 0 {
		if err := r.retireReaderMetadata(); err != nil {
			return 0, err
		}
		var header [12]byte
		if _, err := io.ReadFull(r.reader, header[:8]); err != nil {
			if err == io.EOF && r.sectionEndKnown && r.offset < r.sectionEnd {
				return 0, fmt.Errorf("truncated PCAPNG finite section: %w", io.ErrUnexpectedEOF)
			}
			return 0, err
		}
		section := string(header[:4]) == "\x0a\x0d\x0d\x0a"
		n := 8
		if r.sectionEndKnown {
			if section && r.offset != r.sectionEnd {
				return 0, fmt.Errorf("PCAPNG section begins before declared section end")
			}
			if !section && r.offset >= r.sectionEnd {
				return 0, fmt.Errorf("PCAPNG block follows declared section end")
			}
		}
		if section {
			if _, err := io.ReadFull(r.reader, header[8:]); err != nil {
				if err == io.EOF {
					err = io.ErrUnexpectedEOF
				}
				return 0, fmt.Errorf("truncated PCAPNG section: %w", err)
			}
			n = 12
			switch string(header[8:]) {
			case "\x4d\x3c\x2b\x1a":
				r.order = binary.LittleEndian
			case "\x1a\x2b\x3c\x4d":
				r.order = binary.BigEndian
			default:
				return 0, fmt.Errorf("invalid PCAPNG byte order")
			}
			r.sections++
			if r.sections > uint64(math.MaxUint32)+1 {
				return 0, fmt.Errorf("PCAPNG section identity overflow")
			}
			if r.readerBudget != nil {
				r.retiringSection = r.sectionMetadata
				r.sectionMetadata = nil
				r.retiringInterfaces = r.interfaceInfo
				r.retiringInterfaceCount = r.reservedInterfaces
				r.reservedInterfaces = 0
			} else {
				r.releaseInterfaces()
			}
			r.interfaces = 0
			r.interfaceInfo = nil
		}
		if r.order == nil {
			return 0, fmt.Errorf("PCAPNG is missing section header")
		}
		size := r.order.Uint32(header[4:8])
		typ := r.order.Uint32(header[:4])
		minimum := uint32(12)
		switch typ {
		case 0x0a0d0d0a:
			minimum = 28
		case 1:
			minimum = 20
		case 2, 6:
			minimum = 32
		case 3:
			minimum = 16
		case 5:
			minimum = 24
		}
		recordLimit := uint64(offlineMaxPacketBytes)
		if r.readerBudget != nil {
			recordLimit = r.readerBudget.limits.MaxRecordBytes
		}
		if size < minimum || size%4 != 0 || uint64(size) > recordLimit {
			return 0, fmt.Errorf("invalid or oversized PCAPNG block length %d (limit %d)", size, recordLimit)
		}
		if r.offset > math.MaxInt64-int64(size) {
			return 0, fmt.Errorf("PCAPNG block location overflow")
		}
		if !section && r.sectionEndKnown && r.offset+int64(size) > r.sectionEnd {
			return 0, fmt.Errorf("PCAPNG block crosses declared section end")
		}
		block := make([]byte, int(size))
		copy(block, header[:n])
		if _, err := io.ReadFull(r.reader, block[n:]); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, fmt.Errorf("truncated PCAPNG block: %w", err)
		}
		if r.order.Uint32(block[len(block)-4:]) != size {
			return 0, fmt.Errorf("PCAPNG block length trailer mismatch")
		}
		options := len(block) - 4
		switch typ {
		case 0x0a0d0d0a:
			// Section Length excludes this SHB and is either unknown (-1) or
			// a nonnegative number of bytes aligned to the block boundary.
			length := int64(r.order.Uint64(block[16:24]))
			if length < -1 || length >= 0 && length%4 != 0 {
				return 0, fmt.Errorf("invalid PCAPNG section length")
			}
			r.sectionEnd, r.sectionEndKnown = 0, length >= 0
			if r.sectionEndKnown {
				end := r.offset + int64(size)
				if length > math.MaxInt64-end {
					return 0, fmt.Errorf("PCAPNG section end overflow")
				}
				r.sectionEnd = end + length
			}
			options = 24
		case 1:
			if err := r.reserveInterface(); err != nil {
				return 0, err
			}
			r.interfaces++
			interfaceLimit := uint64(maxOfflineNGInterfaces)
			if r.readerBudget != nil {
				interfaceLimit = uint64(r.readerBudget.limits.MaxInterfaces)
			}
			if uint64(r.interfaces) > interfaceLimit {
				return 0, fmt.Errorf("PCAPNG active interface limit exceeded (%d)", interfaceLimit)
			}
			r.snaplen = r.order.Uint32(block[12:16])
			r.linkType = uint32(r.order.Uint16(block[8:10]))
			r.resolution = 6 // Default applies only when if_tsresol is absent.
			r.timestampOffset = 0
			options = 16
		case 2, 6:
			interfaceID := r.order.Uint32(block[8:12])
			if typ == 2 {
				interfaceID = uint32(r.order.Uint16(block[8:10]))
			}
			if uint64(interfaceID) >= uint64(len(r.interfaceInfo)) {
				return 0, fmt.Errorf("PCAPNG packet references unknown interface %d", interfaceID)
			}
			r.selectInterface(interfaceID)
			caplen := r.order.Uint32(block[20:24])
			original := r.order.Uint32(block[24:28])
			if uint64(original) > uint64(math.MaxInt) {
				return 0, fmt.Errorf("PCAPNG packet length exceeds addressable memory")
			}
			if r.readerBudget != nil && uint64(caplen) > r.readerBudget.limits.MaxPacketBytes {
				return 0, fmt.Errorf("PCAPNG packet exceeds max_packet_bytes (%d)", r.readerBudget.limits.MaxPacketBytes)
			}
			if r.snaplen != 0 && caplen > r.snaplen {
				return 0, fmt.Errorf("PCAPNG captured length exceeds interface snap length")
			}
			if caplen > original || uint64(caplen) > uint64(size)-32 {
				return 0, fmt.Errorf("invalid PCAPNG captured length %d", caplen)
			}
			options = 28 + int((uint64(caplen)+3)&^3)
			if options > len(block)-4 {
				return 0, fmt.Errorf("PCAPNG packet padding exceeds block length")
			}
		case 3:
			if len(r.interfaceInfo) == 0 {
				return 0, fmt.Errorf("PCAPNG simple packet references missing interface")
			}
			r.selectInterface(0)
			caplen := r.order.Uint32(block[8:12])
			if uint64(caplen) > uint64(math.MaxInt) {
				return 0, fmt.Errorf("PCAPNG packet length exceeds addressable memory")
			}
			if r.snaplen != 0 && caplen > r.snaplen {
				caplen = r.snaplen
			}
			if r.readerBudget != nil && uint64(caplen) > r.readerBudget.limits.MaxPacketBytes {
				return 0, fmt.Errorf("PCAPNG packet exceeds max_packet_bytes (%d)", r.readerBudget.limits.MaxPacketBytes)
			}
			if uint64(caplen) > uint64(size)-16 {
				return 0, fmt.Errorf("invalid PCAPNG simple packet length %d", caplen)
			}
			if (uint64(caplen)+3)&^3 != uint64(size)-16 {
				return 0, fmt.Errorf("invalid PCAPNG simple packet padding or block length")
			}
		case 5:
			interfaceID := r.order.Uint32(block[8:12])
			if uint64(interfaceID) >= uint64(len(r.interfaceInfo)) {
				return 0, fmt.Errorf("PCAPNG statistics reference unknown interface %d", interfaceID)
			}
			if err := r.statisticsTimestamp(interfaceID, block[12:20]); err != nil {
				return 0, err
			}
			options = 20
		}
		for options < len(block)-4 {
			if options+4 > len(block)-4 {
				return 0, fmt.Errorf("truncated PCAPNG option header")
			}
			code := r.order.Uint16(block[options:])
			length := int(r.order.Uint16(block[options+2:]))
			options += 4
			if options+((length+3)&^3) > len(block)-4 {
				return 0, fmt.Errorf("PCAPNG option exceeds block length")
			}
			if code == 0 {
				if length != 0 {
					return 0, fmt.Errorf("invalid PCAPNG end option")
				}
				break
			}
			if typ == 1 {
				switch code {
				case 9:
					if length != 1 || (block[options]&0x80 == 0 && block[options] > 19) || block[options]&0x7f > 63 {
						return 0, fmt.Errorf("unsupported PCAPNG timestamp resolution")
					}
					r.resolution = block[options]
				case 11:
					if length < 1 {
						return 0, fmt.Errorf("invalid PCAPNG filter option length")
					}
				case 14:
					if length != 8 {
						return 0, fmt.Errorf("invalid PCAPNG timestamp offset length")
					}
					r.timestampOffset = int64(r.order.Uint64(block[options:]))
				}
			}
			if typ == 5 && code >= 2 && code <= 8 {
				if length != 8 {
					return 0, fmt.Errorf("invalid PCAPNG statistics option length")
				}
				if code == 2 || code == 3 {
					if err := r.statisticsTimestamp(r.order.Uint32(block[8:12]), block[options:options+8]); err != nil {
						return 0, err
					}
				}
			}
			options += (length + 3) &^ 3
		}
		if typ == 1 && r.readerBudget != nil && r.interfaceInfo == nil {
			r.interfaceInfo = make([]offlineNGInterface, 0, int(r.readerBudget.limits.MaxInterfaces))
		}
		if typ == 1 {
			r.interfaceInfo = append(r.interfaceInfo, offlineNGInterface{snaplen: r.snaplen, resolution: r.resolution, timestampOffset: r.timestampOffset, linkType: r.linkType})
		}
		if r.readerBudget != nil && (typ == 0x0a0d0d0a || typ == 1 || typ == 5) {
			claim, err := reserveOfflineReader(r.ctx, uint64(size)+uint64(unsafe.Sizeof(offlineReaderReservation{}))+offline.TransientReservationMetadataBytes())
			if err != nil {
				return 0, err
			}
			switch typ {
			case 0x0a0d0d0a:
				r.sectionMetadata = claim
			case 1:
				r.interfaceInfo[len(r.interfaceInfo)-1].metadata = claim
			case 5:
				id := r.order.Uint32(block[8:12])
				r.retiringStats = r.interfaceInfo[id].stats
				r.interfaceInfo[id].stats = claim
			}
		}
		if (typ == 2 || typ == 3 || typ == 6) && r.ordinal == math.MaxUint64 {
			return 0, fmt.Errorf("PCAPNG packet ordinal overflow")
		}
		switch typ {
		case 2, 6:
			ticks := uint64(r.order.Uint32(block[12:16]))<<32 | uint64(r.order.Uint32(block[16:20]))
			timestamp, err := r.timestamp(ticks)
			if err != nil {
				return 0, err
			}
			r.packetTimestamp = timestamp
			r.location.PayloadOffset = r.offset + 28
		case 3:
			r.packetTimestamp = time.Time{}
			r.location.PayloadOffset = r.offset + 12
		}
		if typ == 2 || typ == 3 || typ == 6 {
			r.location.PhysicalOrdinal = r.ordinal
			r.location.Context = offline.CaptureContext{SectionID: uint32(r.sections - 1), InterfaceID: r.packetInterfaceID(typ, block), Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureLittleEndian, LinkType: r.linkType, Snaplen: r.snaplen, TimestampResolutionBase: 10, TimestampResolutionExponent: r.resolution, TimestampOffset: r.timestampOffset, TimestampMissing: typ == 3}
			if r.order == binary.BigEndian {
				r.location.Context.ByteOrder = offline.CaptureBigEndian
			}
			if r.resolution&0x80 != 0 {
				r.location.Context.TimestampResolutionBase = 2
				r.location.Context.TimestampResolutionExponent = r.resolution & 0x7f
			}
			r.ordinal++
		}
		r.offset += int64(size)
		r.pending = block
	}
	// Return at most one block per Read: pcapgo's buffered reads must not
	// advance packetTimestamp past the packet currently being decoded.
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

func (r *checkedNGReader) selectInterface(id uint32) {
	info := r.interfaceInfo[id]
	r.snaplen, r.resolution, r.timestampOffset, r.linkType = info.snaplen, info.resolution, info.timestampOffset, info.linkType
}
func (r *checkedNGReader) packetInterfaceID(typ uint32, block []byte) uint32 {
	switch typ {
	case 2:
		return uint32(r.order.Uint16(block[8:10]))
	case 6:
		return r.order.Uint32(block[8:12])
	default:
		return 0
	}
}

// Statistics use the selected interface's timestamp encoding without changing
// the last packet's timestamp, physical locator or selected interface state.
func (r *checkedNGReader) statisticsTimestamp(interfaceID uint32, encoded []byte) error {
	info := r.interfaceInfo[interfaceID]
	clock := checkedNGReader{resolution: info.resolution, timestampOffset: info.timestampOffset}
	ticks := uint64(r.order.Uint32(encoded[:4]))<<32 | uint64(r.order.Uint32(encoded[4:]))
	if _, err := clock.timestamp(ticks); err != nil {
		return fmt.Errorf("invalid PCAPNG statistics timestamp: %w", err)
	}
	return nil
}

// The next block is requested only after pcapgo has consumed and replaced the
// preceding section/statistics metadata. Keep old/new reservations until then.
func (r *checkedNGReader) retireReaderMetadata() error {
	var result error
	result = errors.Join(result, r.retiringSection.Close(), r.retiringStats.Close())
	r.retiringSection, r.retiringStats = nil, nil
	for i := range r.retiringInterfaces {
		result = errors.Join(result, r.retiringInterfaces[i].metadata.Close(), r.retiringInterfaces[i].stats.Close())
	}
	r.retiringInterfaces = nil
	if r.interfaceBudget != nil && r.retiringInterfaceCount != 0 {
		r.interfaceBudget.mu.Lock()
		r.interfaceBudget.used -= r.retiringInterfaceCount
		r.retiringInterfaceCount = 0
		r.interfaceBudget.mu.Unlock()
	}
	return result
}
func (r *checkedNGReader) releaseReaderMetadata() error {
	result := r.retireReaderMetadata()
	result = errors.Join(result, r.sectionMetadata.Close())
	r.sectionMetadata = nil
	for i := range r.interfaceInfo {
		result = errors.Join(result, r.interfaceInfo[i].metadata.Close(), r.interfaceInfo[i].stats.Close())
		r.interfaceInfo[i].metadata, r.interfaceInfo[i].stats = nil, nil
	}
	return result
}

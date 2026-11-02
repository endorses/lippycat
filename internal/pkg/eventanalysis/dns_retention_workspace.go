package eventanalysis

import (
	"encoding/binary"
	"errors"
	"math"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	dnsparser "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// dnsPacketWorkspace mirrors gopacket's private eager packet descriptor. DNS
// decoding installs one layer, so its six inline layer slots never grow.
// Keep this layout in step with the pinned gopacket packet implementation.
type dnsPacketWorkspace struct {
	data          []byte
	initialLayers [6]gopacket.Layer
	layers        []gopacket.Layer
	last          gopacket.Layer
	metadata      gopacket.PacketMetadata
	options       gopacket.DecodeOptions
	link          gopacket.LinkLayer
	network       gopacket.NetworkLayer
	transport     gopacket.TransportLayer
	application   gopacket.ApplicationLayer
	failure       gopacket.ErrorLayer
}

// DNSMinimumDecodingReservation is the reservation for a complete zero-question,
// zero-record DNS header. It permits configuration validation without allocating
// or constructing a decoder. It does not imply that this message can correlate.
func DNSMinimumDecodingReservation() uint64 {
	return dnsDecodeFixedBytes() + 12*31 + 4*32
}

func dnsDecodeFixedBytes() uint64 {
	// The identity implementation uses a fixed 2 KiB visited bitmap, a SHA-256
	// block/state and a 64-byte label. The latter uses the public maximum SHA-256
	// marshalled state length (108), plus its 64-byte block and 32-byte result.
	return uint64(unsafe.Sizeof(dnsPacketWorkspace{})+unsafe.Sizeof(layers.DNS{})+
		unsafe.Sizeof(types.DNSMetadata{})+unsafe.Sizeof(data.DNSMetadata{})+
		unsafe.Sizeof(completedDNSMessage{})+unsafe.Sizeof(data.PacketMetadata{})+unsafe.Sizeof(events.DNSEvent{})+unsafe.Sizeof(dnsFormatWorkspace{})) + 2048 + 108 + 64 + 64 + 32 + 2*45
}

// DNSDecodingReservation validates a complete DNS wire message before returning
// a conservative logical workspace charge for completeDNSMessage. It allocates
// nothing on success. The input wire storage, capture/reassembly ownership,
// tracker state, selector-owned work and dispatcher/event custody are separate.
// This is a bound on known logical storage, not allocator overhead or RSS.
//
// Both decoded representations coexist: gopacket sections and expanded-name
// buffers; MetadataFromDecoded's first-question/answer projection, UTF-8
// replacement and formatting; dnsToProto answer descriptors; and
// the selecting question/answer/CNAME string vector. Borrowed IP/RDATA/TXT/OPT
// byte spans need no copies, but their vectors are charged. QuestionIdentity's
// fixed scratch is included above. Growable vectors include all old generations:
// Go's >=1.25 growth after the small doubling regime bounds their sum by five
// final capacities; the final requested capacity is <=2*length (before allocator rounding). The byte
// allowance below also covers small-vector slack, excluding allocator rounding.
func DNSDecodingReservation(payload []byte) (uint64, error) {
	if !dnsparser.ValidateWire(payload) {
		return 0, errDNSWorkspaceWire
	}
	b := dnsReservation{n: dnsDecodeFixedBytes()}
	q := int(binary.BigEndian.Uint16(payload[4:6]))
	a := int(binary.BigEndian.Uint16(payload[6:8]))
	ns := int(binary.BigEndian.Uint16(payload[8:10]))
	ar := int(binary.BigEndian.Uint16(payload[10:12]))
	b.growing(uint64(q), uint64(unsafe.Sizeof(layers.DNSQuestion{})))
	for _, count := range [...]int{a, ns, ar} {
		b.growing(uint64(count), uint64(unsafe.Sizeof(layers.DNSResourceRecord{})))
	}
	// Each validated name expands to at most 255 wire octets. Decoder buffer
	// includes leading dots; a record has an owner plus at most two SOA names.
	names := uint64(q + 3*(a+ns+ar))
	b.growing(names*255, 1)
	offset := 12
	for i := 0; i < q; i++ {
		end, _ := dnsparser.WireNameEnd(payload, offset, len(payload))
		offset = end + 4
	}
	for i := 0; i < a+ns+ar; i++ {
		end, _ := dnsparser.WireNameEnd(payload, offset, len(payload))
		kind := binary.BigEndian.Uint16(payload[end : end+2])
		length := int(binary.BigEndian.Uint16(payload[end+8 : end+10]))
		start := end + 10
		offset = start + length
		switch kind {
		case 13, 16:
			count := uint64(0)
			for p := start; p < offset; {
				count++
				p += 1 + int(payload[p])
			}
			// Each RR owns a distinct vector, hence charge its own small-vector slack.
			b.growing(count, uint64(unsafe.Sizeof([]byte(nil))))
		case 41:
			count := uint64(0)
			for p := start; p < offset; {
				count++
				p += 4 + int(binary.BigEndian.Uint16(payload[p+2:p+4]))
			}
			b.growing(count, uint64(unsafe.Sizeof(layers.DNSOPT{})))
		}
	}
	// Exact selecting vector preallocation. UTF-8 text workspace includes the
	// original string, replacement output and growable builder generations.
	domains := uint64(q + 2*a)
	b.add(domains * uint64(unsafe.Sizeof("")))
	b.add(domains * dnsNameTextWorkspace)
	b.add(uint64(a) * uint64(unsafe.Sizeof(types.DNSAnswer{})))
	b.growing(uint64(a), uint64(unsafe.Sizeof((*data.DNSAnswer)(nil))))
	b.add(uint64(a) * uint64(unsafe.Sizeof(data.DNSAnswer{})))
	b.growing(uint64(a), uint64(unsafe.Sizeof("")))               // MapDNS.Answers
	b.growing(uint64(a), uint64(unsafe.Sizeof(time.Duration(0)))) // MapDNS.TTLs
	// Repaired text needs at most 3 bytes per expanded DNS byte; the workspace
	// also charges original strings and builder generations. An answer has
	// one owner and at most one projected named target. MX's formatted result
	// and fmt scratch add two further target-sized copies plus numeric text.
	b.add(uint64(q) * dnsNameTextWorkspace)
	b.add(uint64(a) * (2*dnsNameTextWorkspace + 2*255*3 + 4*32 + 2*64))
	b.growing(uint64(a)*(255*3+32), 1) // MX formatter output buffers
	// TXT can copy its entire raw RDATA through the same sanitizer. RDATA
	// sections are disjoint, so the sum is bounded by the complete wire length.
	b.add(uint64(len(payload)) * 31)
	b.add(uint64(a) * 1310) // per-TXT sanitizer small-buffer/growth slack

	// First query type/class and opcode/rcode numeric fallbacks.
	b.add(4 * 32)
	if b.overflow {
		return 0, errDNSWorkspaceOverflow
	}
	return b.n, nil
}

type dnsReservation struct {
	n        uint64
	overflow bool
}

func (b *dnsReservation) add(n uint64) {
	if n > math.MaxUint64-b.n {
		b.overflow = true
		return
	}
	b.n += n
}
func (b *dnsReservation) growing(count, size uint64) {
	if count == 0 {
		return
	}
	if size == 0 || count > (math.MaxUint64-1280)/10/size {
		b.overflow = true
		return
	}
	b.add(10*count*size + 1280)
}

// Conservative field-composed allowance for fmt's synchronous printer descriptor:
// byte buffer, formatter buffer pointer/flags/width/precision/integer scratch,
// printer flags and wrapped-error vector. Formatting arguments are bounded
// primitive values; formatter pool capacity retained by other calls is not ours.
type dnsFormatWorkspace struct {
	buffer           []byte
	formatterBuffer  *[]byte
	formatterFlags   [16]bool
	width, precision int
	integerScratch   [68]byte
	printerFlags     [8]bool
	wrapped          []int
}

var errDNSWorkspaceWire = errors.New("invalid complete DNS wire message")
var errDNSWorkspaceOverflow = errors.New("DNS decoding reservation overflow")

// One name has <=255 expanded octets. The sanitizer initially requests n+3
// bytes and can emit <=3n. Its growth generations fit 10*(3n+3)+1280;
// add n for the original string conversion. These are logical requested bytes.
const dnsNameTextWorkspace uint64 = 31*255 + 1310

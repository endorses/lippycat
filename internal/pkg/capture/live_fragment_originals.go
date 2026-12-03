package capture

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func (options CaptureOptions) retainsLiveFragmentOriginals() bool {
	return (options.RetainFragmentOriginals || options.RetainLiveTCPFragmentOriginals || options.RetainLiveUDPConnFragments) && (options.ReassembleIPFragments || options.ReassembleIPFragmentsWhen != nil)
}

// Each live handle owns an arrival sequence. The policy owner supplies a
// monotonic generation, with zero denoting a publication or unavailable owner.
// Bracket individual backend reads, including separate attempts after timeout.
type livePhysicalReader struct {
	reader              capturePacketReader
	current             func() uint64
	link                layers.LinkType
	handleIndex         uint32
	budget              *fragmentOriginalBudget
	detach              bool // Injected readers can reuse a frame on their next read.
	generation, ordinal uint64
	parserGeneration    uint64
	retainTCP           bool
	tcpFragmentsOnly    bool
	udpFragmentsOnly    bool
	tcpTimestamp        time.Time
}

func (r *livePhysicalReader) NextPacket() (gopacket.Packet, error) {
	before := r.current()
	packet, err := r.reader.NextPacket()
	if err != nil || packet == nil {
		return packet, err
	}
	if r.ordinal == math.MaxUint64 {
		return nil, errors.New("live physical record ordinal exhausted")
	}
	r.ordinal++
	r.generation = 0
	r.tcpTimestamp = time.Time{}
	fragmented := isIPFragment(packet)
	if fragmented {
		if !r.retainsFragment(packet) {
			return packet, nil
		}
	} else {
		if !r.retainTCP {
			return packet, nil
		}
		r.tcpTimestamp = liveTCPOriginalTimestamp(packet)
		if r.tcpTimestamp.IsZero() {
			return packet, nil
		}
	}
	if before != 0 && before == r.current() {
		r.generation = before
	}
	if !fragmented {
		return packet, nil
	}
	r.parserGeneration = CapturePolicyGeneration(packet)
	if r.detach && r.generation != 0 {
		owned := packetview.DecodeOuter(bytes.Clone(packet.Data()), r.link).Packet
		*owned.Metadata() = *packet.Metadata()
		packet = owned
	}
	return packet, nil
}

func (r *livePhysicalReader) retainsFragment(packet gopacket.Packet) bool {
	if r == nil || r.budget == nil {
		return false
	}
	if !r.tcpFragmentsOnly && !r.udpFragmentsOnly {
		return true
	}
	retains := func(protocol layers.IPProtocol) bool {
		return r.tcpFragmentsOnly && protocol == layers.IPProtocolTCP || r.udpFragmentsOnly && protocol == layers.IPProtocolUDP
	}
	if ip, ok := packet.NetworkLayer().(*layers.IPv4); ok {
		return retains(ip.Protocol) && (ip.Flags&layers.IPv4MoreFragments != 0 || ip.FragOffset != 0)
	}
	fragment := outerIPv6FragmentLayer(packet)
	return fragment != nil && retains(fragment.NextHeader)
}

func (r *livePhysicalReader) observation(packet gopacket.Packet) *fragmentObservation {
	optionalUDP := r.udpFragmentsOnly
	if optionalUDP && r.tcpFragmentsOnly {
		if ip, ok := packet.NetworkLayer().(*layers.IPv4); ok {
			optionalUDP = ip.Protocol == layers.IPProtocolUDP
		} else {
			frag := outerIPv6FragmentLayer(packet)
			optionalUDP = frag != nil && frag.NextHeader == layers.IPProtocolUDP
		}
	}
	ci := packet.Metadata().CaptureInfo
	ci.AncillaryData = nil
	// An SLL2 header may supply the checked index instead of backend metadata.
	// Use the same identity the completed envelope will observe.
	index := CaptureInterfaceIndex(packet)
	if uint64(index) <= uint64(math.MaxInt) {
		ci.InterfaceIndex = int(index)
	}
	return &fragmentObservation{
		optionalLiveUDP: optionalUDP, parserGeneration: r.parserGeneration,
		budget:         r.budget,
		data:           packet.Data(),
		liveGeneration: r.generation,
		liveHandle:     r.handleIndex,
		record: offline.FragmentContributor{
			Capture: ci, LinkType: r.link, PhysicalOrdinal: r.ordinal - 1,
			Context: offline.CaptureContext{TimestampMissing: ci.Timestamp.IsZero()},
		},
	}
}

// Even two handles on the same named interface keep independent arrival order.
// The physical namespace already includes source, encapsulation and activation.
func (r *livePhysicalReader) namespace(base string) string {
	if r == nil {
		return base
	}
	key := binary.BigEndian.AppendUint32([]byte(base), r.handleIndex)
	key = binary.BigEndian.AppendUint64(key, r.generation)
	return string(binary.BigEndian.AppendUint64(key, r.parserGeneration))
}

// Pending fragment admission transfers the packed extent to this reader until
// the capture queue acquires its own lease or synchronous processing refuses it.
func (o *fragmentObservation) releaseLiveGroup() {
	if o == nil || o.liveHeld == 0 {
		return
	}
	o.budget.mu.Lock()
	o.budget.used -= o.liveHeld
	o.budget.mu.Unlock()
	o.liveHeld = 0
}

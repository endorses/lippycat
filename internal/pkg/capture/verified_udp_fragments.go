package capture

import (
	"bytes"
	"net/netip"
	"time"

	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// VerifiedUDPFragments describes physical IP records behind one receiver-checked
// UDP datagram. The capture source and its observation scope belong to the envelope.
type VerifiedUDPFragments struct {
	originals                      *packetview.FragmentOriginals
	src, dst                       netip.AddrPort
	packets, ipBytes, payloadBytes uint64
	first, last                    time.Time
	timesKnown                     bool
	finite                         bool
}

// Originals identifies the immutable contributor group behind these counters.
func (v *VerifiedUDPFragments) Originals() *packetview.FragmentOriginals {
	return v.originals
}

// FiniteOriginals identifies the immutable contributor group verified with
// this projection. Live observations return nil.
func (v *VerifiedUDPFragments) FiniteOriginals() *packetview.FragmentOriginals {
	if !v.finite {
		return nil
	}
	return v.originals
}

func (v *VerifiedUDPFragments) Matches(src, dst netip.AddrPort) bool {
	return v.src == src && v.dst == dst
}

// Counts returns zero packets when the physical payload span is unavailable.
func (v *VerifiedUDPFragments) Counts() (packets, ipBytes, payloadBytes uint64) {
	if v.packets == 0 {
		return 0, 0, 0
	}
	return v.packets, v.ipBytes, v.payloadBytes
}

// TimeRange reports bounds only when every contributor has a capture timestamp.
func (v *VerifiedUDPFragments) TimeRange() (first, last time.Time, known bool) {
	if v.packets == 0 || !v.timesKnown {
		return time.Time{}, time.Time{}, false
	}
	return v.first, v.last, true
}

// checkedLayerEnd locates the end of a decoded header in this exact view.
// Walking the framing preserves offsets with VLAN, IP options and extensions,
// including when padding follows the nested IP datagram.
func checkedLayerEnd(p gopacket.Packet, target gopacket.Layer) (int, bool) {
	pos := 0
	raw := p.Data()
	for _, layer := range p.Layers() {
		header := layer.LayerContents()
		if len(header) == 0 || len(header) > len(raw)-pos || !bytes.Equal(header, raw[pos:pos+len(header)]) {
			return 0, false
		}
		pos += len(header)
		if layer == target {
			return pos, true
		}
	}
	return 0, false
}

func verifiedUDPFragments(group *packetview.FragmentOriginals, outer gopacket.Packet, logical []byte, link layers.LinkType, recipe *packetview.Recipe) *VerifiedUDPFragments {
	inner := packetview.Decode(logical, link).Packet
	udp, ok := inner.TransportLayer().(*layers.UDP)
	network := inner.NetworkLayer()
	if !ok || network == nil || outer == nil || outer.NetworkLayer() == nil {
		return nil
	}
	src, ok := netip.AddrFromSlice(network.NetworkFlow().Src().Raw())
	if !ok {
		return nil
	}
	dst, ok := netip.AddrFromSlice(network.NetworkFlow().Dst().Raw())
	if !ok {
		return nil
	}
	facts := &VerifiedUDPFragments{
		originals: group,
		src:       netip.AddrPortFrom(src.Unmap(), uint16(udp.SrcPort)),
		dst:       netip.AddrPortFrom(dst.Unmap(), uint16(udp.DstPort)),
	}
	// An offloaded UDP length of zero may reach the ordinary analyzer. Retain
	// its logical accounting as partial when no physical payload span is proven.
	if udp.Length < 8 || len(udp.Contents) != 8 || len(udp.Payload) != int(udp.Length)-8 {
		return facts
	}
	app, ok := checkedLayerEnd(inner, udp)
	if !ok {
		return facts
	}
	if recipe != nil {
		offset, ok := checkedLayerEnd(outer, outer.Layer(layers.LayerTypeVXLAN))
		if !ok {
			return facts
		}
		app += offset
	}
	ipHeaderEnd, ok := checkedLayerEnd(outer, outer.NetworkLayer())
	if !ok {
		return facts
	}
	facts.timesKnown = true
	type extent struct{ start, end int }
	spans := make([]extent, group.Len())
	base := -1
	for i := range spans {
		raw, physicalLink, ci, _, known := group.Record(i)
		if !known {
			facts.timesKnown = false
		}
		if i == 0 || ci.Timestamp.Before(facts.first) {
			facts.first = ci.Timestamp
		}
		if i == 0 || ci.Timestamp.After(facts.last) {
			facts.last = ci.Timestamp
		}
		record := packetview.DecodeOuter(raw, physicalLink).Packet
		var start, length int
		switch ip := record.NetworkLayer().(type) {
		case *layers.IPv4:
			facts.ipBytes += uint64(ip.Length)
			start, length = int(ip.FragOffset)*8, int(ip.Length)-len(ip.Contents)
			base = ipHeaderEnd
		case *layers.IPv6:
			frag := outerIPv6FragmentLayer(record)
			if frag == nil {
				return facts
			}
			ipEnd, ipOK := checkedLayerEnd(record, ip)
			fragEnd, fragOK := checkedLayerEnd(record, frag)
			if !ipOK || !fragOK || fragEnd-ipEnd < 8 || fragEnd-ipEnd > int(ip.Length) {
				return facts
			}
			consumed := fragEnd - ipEnd
			facts.ipBytes += 40 + uint64(ip.Length)
			start, length = int(frag.FragmentOffset)*8, int(ip.Length)-consumed
			// The first fragment supplies the reassembled unfragmentable prefix.
			if start == 0 {
				base = ipHeaderEnd + consumed - 8
			}
		default:
			return facts
		}
		spans[i] = extent{start, start + length}
	}
	if base < 0 || app < base {
		return facts
	}
	start := app - base
	end := start + len(udp.Payload)
	for _, span := range spans {
		// A native verifier may admit a consistent IPv4 overlap. Both received
		// packets contribute to physical byte counts at the overlapping positions.
		facts.payloadBytes += uint64(max(0, min(end, span.end)-max(start, span.start)))
	}
	facts.packets = uint64(group.Len())
	return facts
}

package capture

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// VerifyFragmentOriginals checks an exact finite-source observation for which
// removing the outer IP fragmentation is the only transformation. The result
// must expose terminal UDP or TCP. The group is ordered by physical arrival,
// independent of its fragment offsets and capture timestamps. File identity
// and the enclosing transport/selection contract are checked by the caller.
func VerifyFragmentOriginals(group *packetview.FragmentOriginals, logical []byte, provenance *offline.PacketProvenance) error {
	if err := checkFragmentCompletionFacts(group, logical, provenance); err != nil {
		return err
	}

	// Limit each owner to one datagram. A second IP identity or tagged prefix
	// cannot borrow fragments from the first. Use the supported native bounds
	// independent of host Viper settings. Structural replay has no expiry clock:
	// the peer's capture high-water and intervening records are not group data.
	d4, err := NewIPv4DefragmenterWithConfig(IPv4DefragConfig{MaxDatagrams: 1, MaxFragments: IPv4MaximumFragmentListLen, MaxFragmentsPerDatagram: IPv4MaximumFragmentListLen})
	if err != nil {
		return err
	}
	defer d4.Close()
	d6, err := NewIPv6DefragmenterWithConfig(IPv6DefragConfig{MaxDatagrams: 1, MaxFragments: IPv6MaximumFragmentListLen, MaxFragmentsPerDatagram: IPv6MaximumFragmentListLen})
	if err != nil {
		return err
	}
	defer d6.Close()

	var family gopacket.LayerType
	var cookedIndex uint32
	var fragmentNext layers.IPProtocol
	for i := 0; i < group.Len(); i++ {
		data, link, ci, _, known := group.Record(i)
		if !validFragmentCaptureInfo(ci, known, provenance.Context) {
			return fmt.Errorf("physical fragment %d contradicts capture context", i)
		}
		if provenance.Context.TimestampMissing && known && ci.Timestamp.After(provenance.EffectiveCapture.Timestamp) {
			return errors.New("synthetic capture time precedes a physical contributor")
		}
		input := packetview.DecodeOuter(data, link).Packet
		input.Metadata().CaptureInfo = ci
		network := input.NetworkLayer()
		if network == nil {
			return errors.New("fragment has no outer IP layer")
		}
		if _, ok := outerIPPrefix(input, link); !ok {
			return errors.New("unsupported physical fragment link framing")
		}
		index := cookedInterfaceIndex(input)
		if i == 0 {
			family, cookedIndex = network.LayerType(), index
		} else if family != network.LayerType() || cookedIndex != index {
			return errors.New("physical fragments change network family or interface")
		}
		namespace, err := fragmentNamespace(input, network, "")
		if err != nil {
			return fmt.Errorf("physical fragment %d namespace: %w", i, err)
		}
		var rebuilt gopacket.Packet
		var retained int
		switch ip := network.(type) {
		case *layers.IPv4:
			if !isIPv4Fragment(ip) || ip.Contents[2] == 0 && ip.Contents[3] == 0 {
				return errors.New("expected a physical IPv4 fragment")
			}
			joined, err := d4.DefragIPv4ScopedWithTimestamp(ip, time.Time{}, namespace)
			if err != nil {
				return fmt.Errorf("physical IPv4 fragment %d: %w", i, err)
			}
			if joined != nil {
				rebuilt = rebuildReassembledPacket(input, joined, link)
			}
			retained = d4.Snapshot().InFlightFragments
		case *layers.IPv6:
			frag := outerIPv6FragmentLayer(input)
			if frag == nil || frag.NextHeader == layers.IPProtocolESP || frag.FragmentOffset == 0 && !frag.MoreFragments && group.Len() != 1 {
				return errors.New("expected a contributing outer IPv6 fragment")
			}
			if i == 0 {
				fragmentNext = frag.NextHeader
			} else if frag.NextHeader != fragmentNext {
				return errors.New("IPv6 fragment next headers disagree")
			}
			joined, err := d6.DefragIPv6ScopedWithTimestamp(ip, frag, time.Time{}, namespace)
			if err != nil {
				return fmt.Errorf("physical IPv6 fragment %d: %w", i, err)
			}
			if joined != nil {
				rebuilt = rebuildReassembledIPv6Packet(input, joined, link)
			}
			retained = d6.Snapshot().InFlightFragments
		default:
			return errors.New("unsupported fragment network layer")
		}
		if rebuilt == nil {
			if retained != i+1 {
				return errors.New("physical fragment did not contribute to this datagram")
			}
			continue
		}
		if i != group.Len()-1 || rebuilt == input || !bytes.Equal(rebuilt.Data(), logical) {
			return errors.New("fragment completion differs from logical record")
		}
		view := packetview.Decode(rebuilt.Data(), link)
		if view.Status != packetview.Terminal {
			return errors.New("unsupported reconstructed packet view")
		}
		switch view.Packet.TransportLayer().(type) {
		case *layers.TCP, *layers.UDP:
			return nil
		default:
			return errors.New("reassembled packet has no terminal UDP or TCP transport")
		}
	}
	return errors.New("incomplete physical fragment group")
}

func checkFragmentCompletionFacts(group *packetview.FragmentOriginals, logical []byte, source *offline.PacketProvenance) error {
	if group.Len() == 0 || group.Len() > max(IPv4MaximumFragmentListLen, IPv6MaximumFragmentListLen) || len(group.Data()) > maxFragmentOriginalBytes {
		return errors.New("invalid physical fragment group size")
	}
	if source == nil || !source.Derived || source.ViewRecipe != nil || source.OriginalLocator != (offline.Locator{}) || source.OriginalLinkType != source.EffectiveLinkType || uint32(source.OriginalLinkType) != source.Context.LinkType {
		return errors.New("physical fragment group requires an outer IP reassembly")
	}
	_, link, last, ordinal, known := group.Record(group.Len() - 1)
	if link != source.OriginalLinkType || ordinal != source.PhysicalOrdinal || known == source.Context.TimestampMissing || !sameFragmentCapture(last, source.OriginalCapture) || uint32(last.InterfaceIndex) != source.Context.InterfaceID {
		return errors.New("completing physical fragment differs from source record")
	}
	effective := source.EffectiveCapture
	if effective.CaptureLength != len(logical) || effective.Length != len(logical) || effective.InterfaceIndex != last.InterfaceIndex || known && !effective.Timestamp.Equal(last.Timestamp) {
		return errors.New("reassembled capture facts differ from logical record")
	}
	return nil
}

// The common file header validator checks the source context. Apply its
// snaplen, time availability and resolution to each individual group member.
func validFragmentCaptureInfo(ci gopacket.CaptureInfo, known bool, c offline.CaptureContext) bool {
	if c.Snaplen != 0 && uint32(ci.CaptureLength) > c.Snaplen {
		return false
	}
	switch c.Format {
	case offline.CaptureFormatPCAP:
		if !known || ci.Timestamp.Unix() < 0 || ci.Timestamp.Unix() > math.MaxUint32 {
			return false
		}
		return c.TimestampResolutionExponent == 9 || c.TimestampResolutionExponent == 6 && ci.Timestamp.Nanosecond()%1000 == 0
	case offline.CaptureFormatPCAPNG:
		if known {
			return representableFragmentTime(ci.Timestamp, c)
		}
		// A Simple Packet Block carries the wire length and always uses
		// interface zero. Its captured size follows from the interface snaplen.
		length := uint32(ci.Length)
		if c.Snaplen != 0 {
			length = min(length, c.Snaplen)
		}
		return ci.InterfaceIndex == 0 && ci.Timestamp.IsZero() && uint32(ci.CaptureLength) == length
	default:
		return false
	}
}

// PCAPNG stores unsigned ticks plus a signed interface offset. The framing
// reader floors fractional nanoseconds, so check the first tick capable of
// representing the declared instant and round-trip it through that reader.
func representableFragmentTime(at time.Time, c offline.CaptureContext) bool {
	resolution := c.TimestampResolutionExponent
	perSecond := uint64(1)
	switch {
	case c.TimestampResolutionBase == 10 && resolution <= 19:
		for i := uint8(0); i < resolution; i++ {
			perSecond *= 10
		}
	case c.TimestampResolutionBase == 2 && resolution <= 63:
		perSecond <<= resolution
		resolution |= 0x80
	default:
		return false
	}
	if at.Unix() < c.TimestampOffset {
		return false
	}
	relativeSeconds := uint64(at.Unix()) - uint64(c.TimestampOffset)
	hi, lo := bits.Mul64(uint64(at.Nanosecond()), perSecond)
	fraction, remainder := bits.Div64(hi, lo, 1_000_000_000)
	if remainder != 0 {
		fraction++
	}
	if relativeSeconds > (math.MaxUint64-fraction)/perSecond {
		return false
	}
	reader := checkedNGReader{resolution: resolution, timestampOffset: c.TimestampOffset}
	decoded, err := reader.timestamp(relativeSeconds*perSecond + fraction)
	return err == nil && decoded.Equal(at)
}

func sameFragmentCapture(a, b gopacket.CaptureInfo) bool {
	return a.Timestamp.Equal(b.Timestamp) && a.CaptureLength == b.CaptureLength && a.Length == b.Length && a.InterfaceIndex == b.InterfaceIndex
}

package capture

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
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
	return VerifyFragmentRecipe(group, logical, provenance, nil)
}

// VerifyFragmentRecipe checks the claimed transformation, including its
// absence, against the independently reconstructed physical datagram.
func VerifyFragmentRecipe(group *packetview.FragmentOriginals, logical []byte, provenance *offline.PacketProvenance, recipe *packetview.Recipe) error {
	_, err := VerifyFragmentRecipeScope(group, logical, provenance, recipe)
	return err
}

// VerifyFragmentRecipeScope returns the verified outer IP version and ordered
// encapsulation path for a VXLAN group. Plain groups return an empty scope.
// The capture source and its authority are established by the caller.
func VerifyFragmentRecipeScope(group *packetview.FragmentOriginals, logical []byte, provenance *offline.PacketProvenance, recipe *packetview.Recipe) (observationscope.Scope, error) {
	view, err := verifyFiniteFragmentView(group, logical, provenance, recipe)
	return view.scope, err
}

// VerifyFiniteFragmentObservation verifies the physical file contributors and
// derives their connection counters for the receiver's prepared replay owner.
func VerifyFiniteFragmentObservation(group *packetview.FragmentOriginals, logical []byte, provenance *offline.PacketProvenance, recipe *packetview.Recipe) (observationscope.Scope, *VerifiedUDPFragments, error) {
	if group.PhysicalPolicyGeneration() != 0 {
		return observationscope.Scope{}, nil, errors.New("finite UDP accounting requires file fragment originals")
	}
	view, err := verifyFiniteFragmentView(group, logical, provenance, recipe)
	if err != nil {
		return observationscope.Scope{}, nil, err
	}
	return view.scope, view.udpFragments(group, logical, provenance), nil
}

// DeriveNativeFiniteUDPFragments checks a native file datagram and its physical
// path directly. The native source does not send a transformation declaration.
func DeriveNativeFiniteUDPFragments(group *packetview.FragmentOriginals, logical []byte, provenance *offline.PacketProvenance) (observationscope.Scope, *VerifiedUDPFragments, error) {
	if group.PhysicalPolicyGeneration() != 0 {
		return observationscope.Scope{}, nil, errors.New("native file UDP requires finite fragment originals")
	}
	view, err := deriveFiniteFragmentView(group, logical, provenance)
	if err != nil {
		return observationscope.Scope{}, nil, err
	}
	if view.recipe == nil {
		view.scope, err = verifiedFragmentScope(view.packet, provenance.OriginalLinkType, nil)
		if err != nil {
			return observationscope.Scope{}, nil, err
		}
	}
	return view.scope, view.udpFragments(group, logical, provenance), nil
}

func (view finiteFragmentView) udpFragments(group *packetview.FragmentOriginals, logical []byte, provenance *offline.PacketProvenance) *VerifiedUDPFragments {
	udp := verifiedUDPFragments(group, view.packet, logical, provenance.EffectiveLinkType, view.recipe)
	if udp != nil {
		udp.finite = true
	}
	return udp
}

type finiteFragmentView struct {
	packet gopacket.Packet
	recipe *packetview.Recipe
	scope  observationscope.Scope
}

func verifyFiniteFragmentView(group *packetview.FragmentOriginals, logical []byte, provenance *offline.PacketProvenance, recipe *packetview.Recipe) (finiteFragmentView, error) {
	if recipe != nil {
		if err := recipe.Validate(); err != nil {
			return finiteFragmentView{}, fmt.Errorf("invalid post-reassembly recipe: %w", err)
		}
	}
	view, err := deriveFiniteFragmentView(group, logical, provenance)
	if err != nil {
		return finiteFragmentView{}, err
	}
	if (recipe == nil) != (view.recipe == nil) || view.recipe != nil && !slices.Equal(recipe.Steps, view.recipe.Steps) {
		return finiteFragmentView{}, errors.New("post-reassembly recipe differs from physical datagram")
	}
	return view, nil
}

// DeriveFragmentRecipe verifies finite file contributors and returns the
// checked transformation from the reassembled datagram to the logical view.
// A plain terminal UDP or TCP result has no recipe. One base VXLAN header may
// expose an inner Ethernet frame carrying terminal UDP or TCP.
func DeriveFragmentRecipe(group *packetview.FragmentOriginals, logical []byte, provenance *offline.PacketProvenance) (*packetview.Recipe, error) {
	view, err := deriveFiniteFragmentView(group, logical, provenance)
	return view.recipe, err
}

func deriveFiniteFragmentView(group *packetview.FragmentOriginals, logical []byte, provenance *offline.PacketProvenance) (finiteFragmentView, error) {
	if err := checkFragmentCompletionFacts(group, logical, provenance); err != nil {
		return finiteFragmentView{}, err
	}
	rebuilt, err := reconstructPhysicalFragments(group, func(ci gopacket.CaptureInfo, known bool) error {
		if !validFragmentCaptureInfo(ci, known, provenance.Context) {
			return errors.New("contradicts capture context")
		}
		if provenance.Context.TimestampMissing && known && ci.Timestamp.After(provenance.EffectiveCapture.Timestamp) {
			return errors.New("synthetic capture time precedes a physical contributor")
		}
		return nil
	})
	if err != nil {
		return finiteFragmentView{}, err
	}
	recipe, err := verifiedFragmentView(rebuilt, logical, provenance.OriginalLinkType, provenance.EffectiveLinkType)
	if err != nil {
		return finiteFragmentView{}, err
	}
	view := finiteFragmentView{packet: rebuilt, recipe: recipe}
	if recipe != nil {
		view.scope, err = verifiedFragmentScope(rebuilt, provenance.OriginalLinkType, recipe)
	}
	return view, err
}

// DeriveLiveFragmentRecipe verifies one live physical group without making
// assumptions about its capture file or the availability of its hardware time.
func DeriveLiveFragmentRecipe(group *packetview.FragmentOriginals, logical []byte, effectiveLink layers.LinkType) (*packetview.Recipe, error) {
	_, recipe, err := verifyLiveFragmentView(group, logical, effectiveLink)
	return recipe, err
}

// VerifyLiveFragmentRecipeScope independently verifies the logical datagram
// and derives its outer IP version and encapsulation from physical bytes.
func VerifyLiveFragmentRecipeScope(group *packetview.FragmentOriginals, logical []byte, effectiveLink layers.LinkType, recipe *packetview.Recipe) (observationscope.Scope, error) {
	scope, _, err := verifyLiveFragmentObservation(group, logical, effectiveLink, recipe, false)
	return scope, err
}

// VerifyLiveFragmentObservation also derives connection counters when the
// checked terminal view exposes a UDP datagram with a proven payload extent.
func VerifyLiveFragmentObservation(group *packetview.FragmentOriginals, logical []byte, effectiveLink layers.LinkType, recipe *packetview.Recipe) (observationscope.Scope, *VerifiedUDPFragments, error) {
	return verifyLiveFragmentObservation(group, logical, effectiveLink, recipe, true)
}

// DeriveLiveUDPFragmentObservation verifies the physical path of a native
// datagram whose capture owner has no separate wire recipe declaration.
func DeriveLiveUDPFragmentObservation(group *packetview.FragmentOriginals, logical []byte, effectiveLink layers.LinkType) (observationscope.Scope, *VerifiedUDPFragments, error) {
	rebuilt, recipe, err := verifyLiveFragmentView(group, logical, effectiveLink)
	if err != nil {
		return observationscope.Scope{}, nil, err
	}
	_, originalLink, _, _, _ := group.Record(0)
	scope, err := verifiedFragmentScope(rebuilt, originalLink, recipe)
	if err != nil {
		return observationscope.Scope{}, nil, err
	}
	return scope, verifiedUDPFragments(group, rebuilt, logical, effectiveLink, recipe), nil
}

func verifyLiveFragmentObservation(group *packetview.FragmentOriginals, logical []byte, effectiveLink layers.LinkType, recipe *packetview.Recipe, account bool) (observationscope.Scope, *VerifiedUDPFragments, error) {
	var scope observationscope.Scope
	if recipe != nil {
		if err := recipe.Validate(); err != nil {
			return scope, nil, fmt.Errorf("invalid post-reassembly recipe: %w", err)
		}
	}
	rebuilt, actual, err := verifyLiveFragmentView(group, logical, effectiveLink)
	if err != nil {
		return scope, nil, err
	}
	if (recipe == nil) != (actual == nil) || actual != nil && !slices.Equal(recipe.Steps, actual.Steps) {
		return scope, nil, errors.New("post-reassembly recipe differs from physical datagram")
	}
	_, originalLink, _, _, _ := group.Record(0)
	scope, err = verifiedFragmentScope(rebuilt, originalLink, actual)
	if err != nil || !account {
		return scope, nil, err
	}
	return scope, verifiedUDPFragments(group, rebuilt, logical, effectiveLink, actual), nil
}

func verifyLiveFragmentView(group *packetview.FragmentOriginals, logical []byte, effectiveLink layers.LinkType) (gopacket.Packet, *packetview.Recipe, error) {
	if err := checkFragmentGroupSize(group); err != nil {
		return nil, nil, err
	}
	if _, known := group.LiveCaptureHandle(); !known || group.PhysicalPolicyGeneration() == 0 {
		return nil, nil, errors.New("physical fragment group has no live capture owner")
	}
	rebuilt, err := reconstructPhysicalFragments(group, func(ci gopacket.CaptureInfo, known bool) error {
		if !known && !ci.Timestamp.IsZero() {
			return errors.New("unavailable physical capture time must remain zero")
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	_, originalLink, _, _, _ := group.Record(0)
	recipe, err := verifiedFragmentView(rebuilt, logical, originalLink, effectiveLink)
	return rebuilt, recipe, err
}

func verifiedFragmentScope(rebuilt gopacket.Packet, originalLink layers.LinkType, recipe *packetview.Recipe) (observationscope.Scope, error) {
	var scope observationscope.Scope
	var ok bool
	if recipe == nil {
		scope, ok = PacketEncapsulationScope(rebuilt)
	} else {
		scope, ok = OriginalDataEncapsulation(rebuilt.Data(), originalLink, *recipe)
	}
	if !ok {
		return observationscope.Scope{}, errors.New("unrepresentable reassembled encapsulation")
	}
	if rebuilt.NetworkLayer().LayerType() == layers.LayerTypeIPv4 {
		return scope.WithOriginalIPv4(), nil
	}
	return scope.WithOriginalIPv6(), nil
}

func verifiedFragmentView(rebuilt gopacket.Packet, logical []byte, link, effectiveLink layers.LinkType) (*packetview.Recipe, error) {
	var recipe *packetview.Recipe
	var view packetview.View
	if rebuilt.Layer(layers.LayerTypeVXLAN) != nil {
		if !completeFragmentTransport(rebuilt) {
			return nil, errors.New("inconsistent reassembled VXLAN transport length")
		}
		recipe = &packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN}}}
		var err error
		view, err = packetview.Apply(rebuilt.Data(), link, *recipe)
		if err != nil {
			return nil, fmt.Errorf("reassembled VXLAN: %w", err)
		}
	} else {
		view = packetview.Decode(rebuilt.Data(), link)
	}
	if view.Status != packetview.Terminal || view.LinkType != effectiveLink || !bytes.Equal(view.Packet.Data(), logical) {
		return nil, errors.New("reassembled view differs from terminal logical record")
	}
	if recipe != nil && !completeFragmentTransport(view.Packet) {
		return nil, errors.New("inconsistent inner IP or transport framing")
	}
	switch view.Packet.TransportLayer().(type) {
	case *layers.TCP, *layers.UDP:
		return recipe, nil
	default:
		return nil, errors.New("reassembled view has no terminal UDP or TCP transport")
	}
}

// Decode tolerates zero IPv4/UDP lengths for offload and clips a UDP payload
// to its declared length. A transformed group must prove the encapsulated
// transport extent from its wire headers. Ethernet padding lies outside IP.
func completeFragmentTransport(packet gopacket.Packet) bool {
	if packet.Metadata().Truncated || packet.ErrorLayer() != nil || isIPFragment(packet) {
		return false
	}
	switch ip := packet.NetworkLayer().(type) {
	case *layers.IPv4:
		if len(ip.Contents) < 20 || ip.Version != 4 || ip.Contents[2] == 0 && ip.Contents[3] == 0 {
			return false
		}
	case *layers.IPv6:
		if ip.Version != 6 || ip.Length == 0 {
			return false
		}
	default:
		return false
	}
	udp, ok := packet.TransportLayer().(*layers.UDP)
	if !ok {
		_, tcp := packet.TransportLayer().(*layers.TCP)
		return tcp
	}
	var previous gopacket.Layer
	for _, layer := range packet.Layers() {
		if layer == udp {
			return previous != nil && udp.Length >= 8 && int(udp.Length) == len(previous.LayerPayload())
		}
		previous = layer
	}
	return false
}

type physicalFragmentRecords interface {
	Len() int
	Record(int) ([]byte, layers.LinkType, gopacket.CaptureInfo, uint64, bool)
}

func reconstructPhysicalFragments(group physicalFragmentRecords, validate func(gopacket.CaptureInfo, bool) error) (gopacket.Packet, error) {
	// Limit each owner to one datagram. A second IP identity or tagged prefix
	// cannot borrow fragments from the first. Use the supported native bounds
	// independent of host Viper settings. Structural replay has no expiry clock:
	// the peer's capture high-water and intervening records are not group data.
	d4, err := NewIPv4DefragmenterWithConfig(IPv4DefragConfig{MaxDatagrams: 1, MaxFragments: IPv4MaximumFragmentListLen, MaxFragmentsPerDatagram: IPv4MaximumFragmentListLen})
	if err != nil {
		return nil, err
	}
	defer d4.Close()
	d6, err := NewIPv6DefragmenterWithConfig(IPv6DefragConfig{MaxDatagrams: 1, MaxFragments: IPv6MaximumFragmentListLen, MaxFragmentsPerDatagram: IPv6MaximumFragmentListLen})
	if err != nil {
		return nil, err
	}
	defer d6.Close()

	var family gopacket.LayerType
	var cookedIndex uint32
	var fragmentNext layers.IPProtocol
	for i := 0; i < group.Len(); i++ {
		data, link, ci, _, known := group.Record(i)
		if validate != nil {
			if err := validate(ci, known); err != nil {
				return nil, fmt.Errorf("physical fragment %d: %w", i, err)
			}
		}
		input := packetview.DecodeOuter(data, link).Packet
		input.Metadata().CaptureInfo = ci
		network := input.NetworkLayer()
		if network == nil {
			return nil, errors.New("fragment has no outer IP layer")
		}
		if _, ok := outerIPPrefix(input, link); !ok {
			return nil, errors.New("unsupported physical fragment link framing")
		}
		index := cookedInterfaceIndex(input)
		if i == 0 {
			family, cookedIndex = network.LayerType(), index
		} else if family != network.LayerType() || cookedIndex != index {
			return nil, errors.New("physical fragments change network family or interface")
		}
		namespace, err := fragmentNamespace(input, network, "")
		if err != nil {
			return nil, fmt.Errorf("physical fragment %d namespace: %w", i, err)
		}
		var rebuilt gopacket.Packet
		var retained int
		switch ip := network.(type) {
		case *layers.IPv4:
			if !isIPv4Fragment(ip) || ip.Contents[2] == 0 && ip.Contents[3] == 0 {
				return nil, errors.New("expected a physical IPv4 fragment")
			}
			joined, err := d4.DefragIPv4ScopedWithTimestamp(ip, time.Time{}, namespace)
			if err != nil {
				return nil, fmt.Errorf("physical IPv4 fragment %d: %w", i, err)
			}
			if joined != nil {
				rebuilt = rebuildReassembledPacket(input, joined, link)
			}
			retained = d4.Snapshot().InFlightFragments
		case *layers.IPv6:
			frag := outerIPv6FragmentLayer(input)
			if frag == nil || frag.NextHeader == layers.IPProtocolESP || frag.FragmentOffset == 0 && !frag.MoreFragments && group.Len() != 1 {
				return nil, errors.New("expected a contributing outer IPv6 fragment")
			}
			if i == 0 {
				fragmentNext = frag.NextHeader
			} else if frag.NextHeader != fragmentNext {
				return nil, errors.New("IPv6 fragment next headers disagree")
			}
			joined, err := d6.DefragIPv6ScopedWithTimestamp(ip, frag, time.Time{}, namespace)
			if err != nil {
				return nil, fmt.Errorf("physical IPv6 fragment %d: %w", i, err)
			}
			if joined != nil {
				rebuilt = rebuildReassembledIPv6Packet(input, joined, link)
			}
			retained = d6.Snapshot().InFlightFragments
		default:
			return nil, errors.New("unsupported fragment network layer")
		}
		if rebuilt == nil {
			if retained != i+1 {
				return nil, errors.New("physical fragment did not contribute to this datagram")
			}
			continue
		}
		if i != group.Len()-1 || rebuilt == input {
			return nil, errors.New("fragment group does not end at a single reassembly")
		}
		return rebuilt, nil
	}
	return nil, errors.New("incomplete physical fragment group")
}

func checkFragmentCompletionFacts(group *packetview.FragmentOriginals, logical []byte, source *offline.PacketProvenance) error {
	if err := checkFragmentGroupSize(group); err != nil {
		return err
	}
	if source == nil || !source.Derived || source.ViewRecipe != nil || source.OriginalLocator != (offline.Locator{}) || uint32(source.OriginalLinkType) != source.Context.LinkType {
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

func checkFragmentGroupSize(group *packetview.FragmentOriginals) error {
	if group.Len() == 0 || group.Len() > max(IPv4MaximumFragmentListLen, IPv6MaximumFragmentListLen) || len(group.Data()) > maxFragmentOriginalBytes {
		return errors.New("invalid physical fragment group size")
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

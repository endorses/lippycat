package capture

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

// Offline readers accept bounded records and fail explicitly when fragment state
// cannot fit. These are independent from the eventual dataset/cache budget.
const offlineMaxPacketBytes = 16 << 20
const offlineMaxFragmentBytes = 16 << 20
const offlineMaxFragmentFlows = 4096

type offlineESPContextBudgetKey struct{}

// An indexed scan retains source locators. A finite source with physical output
// retains immutable reader frames. Both follow the same fragment admission.
type fragmentObservation struct {
	record           offline.FragmentContributor
	completed        []offline.FragmentContributor
	budget           *fragmentOriginalBudget
	charge           int
	data             []byte
	group            *packetview.FragmentOriginals
	optionalLiveUDP  bool
	parserGeneration uint64
	liveGeneration   uint64
	liveHandle       uint32
	liveHeld         int
}

func (o *fragmentObservation) admit(records *[]offline.FragmentContributor, originals *pendingFragmentOriginals, fragments int, complete bool) error {
	if o == nil {
		return nil
	}
	if o.physical() {
		if complete {
			if len(originals.records) != fragments {
				return errors.New("incomplete physical fragment record group")
			}
			var err error
			if o.liveGeneration != 0 {
				o.group, err = packetview.NewLiveFragmentOriginalsOnHandle(originals.records, o.liveGeneration, o.liveHandle)
				if err == nil {
					o.liveHeld = len(o.group.Data())
					originals.charge -= o.liveHeld
				}
			} else {
				o.group, err = packetview.NewFragmentOriginals(originals.records)
			}
			if o.optionalLiveUDP && err != nil {
				// Logical reassembly remains usable when record metadata cannot
				// represent a complete group.
				return nil
			}
			return err
		}
		return nil
	}
	*records = append(*records, o.record)
	if complete && len(*records) == fragments {
		o.completed = *records
	}
	return nil
}

func (o *fragmentObservation) result(rebuilt bool) ([]offline.FragmentContributor, *packetview.FragmentOriginals, error) {
	if o == nil {
		return nil, nil, nil
	}
	if !rebuilt {
		if o.physical() {
			return nil, nil, errors.New("cannot establish reassembled view for physical fragment records")
		}
		return nil, nil, nil
	}
	return o.completed, o.group, nil
}

func (c *offlineCursor) locateFragment(location offlinePacketLocation, info gopacket.CaptureInfo, data []byte) (*fragmentObservation, error) {
	if c.originalBudget == nil && c.backings == nil {
		return nil, nil
	}
	info.AncillaryData = nil
	o := &fragmentObservation{record: offline.FragmentContributor{
		Capture: info, LinkType: c.linkType,
		PhysicalOrdinal: location.PhysicalOrdinal, Context: location.Context,
	}}
	if c.originalBudget != nil {
		o.budget, o.data = c.originalBudget, data
		return o, nil
	}
	locator, err := c.backings.Locator(c.backingID, location.PayloadOffset, data)
	if err != nil {
		return nil, fmt.Errorf("locate physical fragment in %q: %w", c.path, err)
	}
	o.record.Locator = locator
	return o, nil
}

type offlinePacketReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
}
type offlineCursor struct {
	originalBudget      *fragmentOriginalBudget
	fragmentDiagnostics *offlineFragmentPass
	readerReservation   *offlineReaderReservation
	inputGuard          *offlineInputGuard
	sourceScope         observationscope.Scope
	preserveFragments   bool // Finite source runner mirrors live capture's fragment policy.
	onOriginalRecord    func()
	highWater           *offlineObservationClock // Shared pass clock, independent of the original record timestamp.

	scanBuffer       []byte // Borrowed only by synchronous locator preparation.
	backings         *offline.BackingRegistry
	backingID        uint32
	backingInput     *offline.BackingInput
	ngFraming        *checkedNGReader
	readerEOF        bool
	reader           offlinePacketReader
	closer           io.Closer
	decompressor     io.Closer
	linkType         layers.LinkType
	bpf              *bpfutil.OfflinePredicate
	predicate        *bpfutil.Predicate
	bpfByLink        map[layers.LinkType]*bpfutil.OfflinePredicate
	sectionKnown     bool
	sectionID        uint32
	path             string
	sourceIndex      uint32
	sequence         uint64
	previous         time.Time
	hasPrevious      bool
	allowRegression  bool // External sorting and finite source-order replay accept backward timestamps.
	ip4              *IPv4Defragmenter
	ip6              *IPv6Defragmenter
	cleanup          time.Time
	closed           bool
	spiCache         *ttlCache[espAssociationKey, layers.IPProtocol]
	fragCache        *ttlCache[espFragmentKey, ipv6FragInfo]
	espClock         offlineObservationClock
	espBudget        *espContextBudget
	fragmentEstimate int
	espConfig        OfflineESPConfig
}

func newOfflineCursor(ctx context.Context, dev pcaptypes.PcapInterface, filter string, sourceIndex uint32) (_ *offlineCursor, err error) {
	return newOfflinePredicateCursor(ctx, dev, sourceIndex, scalarOfflinePredicate(filter))
}

func scalarOfflinePredicate(filter string) *bpfutil.Predicate {
	if strings.TrimSpace(filter) == "" {
		return nil
	}
	return &bpfutil.Predicate{All: []string{filter}}
}

func offlinePredicate(filter string, options CaptureOptions) (*bpfutil.Predicate, error) {
	if options.OfflinePredicate != nil {
		if filter != "" {
			return nil, errors.New("offline capture cannot supply both scalar and structured filters")
		}
		if len(options.OfflinePredicate.All) == 0 && len(options.OfflinePredicate.Any) == 0 {
			return nil, nil
		}
		return options.OfflinePredicate, nil
	}
	return scalarOfflinePredicate(filter), nil
}

func newOfflinePredicateCursor(ctx context.Context, dev pcaptypes.PcapInterface, sourceIndex uint32, predicate *bpfutil.Predicate) (_ *offlineCursor, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var readerClaim *offlineReaderReservation
	if b := offlineReaderBudgetFromContext(ctx); b != nil {
		baseline, e := b.limits.workspaceBytes()
		if e != nil {
			return nil, e
		}
		readerClaim, e = reserveOfflineReader(ctx, baseline)
		if e != nil {
			return nil, e
		}
	}
	claimTransferred := false
	defer func() {
		if !claimTransferred {
			err = errors.Join(err, readerClaim.Close())
		}
	}()
	espConfig := offlineESPConfigFromContext(ctx)
	if err := espConfig.Validate(); err != nil {
		return nil, newStartupError("", "configure offline ESP normalization", err, "invalid ESP configuration")
	}
	ipv4Defrag, err := offlineIPv4Owner(ctx)
	if err != nil {
		return nil, fmt.Errorf("IPv4 defragmentation configuration: %w", err)
	}
	v6, err := offlineIPv6Owner(ctx)
	if err != nil {
		return nil, err
	}
	c := &offlineCursor{readerReservation: readerClaim, espConfig: espConfig, path: dev.Name(), sourceIndex: sourceIndex, ip4: ipv4Defrag, ip6: v6}
	c.espBudget, _ = ctx.Value(offlineESPContextBudgetKey{}).(*espContextBudget)
	if c.espBudget == nil {
		c.espBudget = newESPContextBudget()
	}
	claimTransferred = true
	c.fragmentDiagnostics, _ = ctx.Value(offlineFragmentPassKey{}).(*offlineFragmentPass)
	defer func() {
		if err != nil {
			if report, ok := ctx.Value(offlineRuntimeErrorKey{}).(func(error)); ok {
				report(err)
			}
			err = fmt.Errorf("offline source %q: %w", c.path, errors.Join(err, closeOfflineCursor(c)))
		}
	}()
	c.resetESPCaches()
	var input io.Reader
	compressed := false
	if cfg, ok := ctx.Value(offlineBackingsKey{}).(offlineBackingsConfig); ok && cfg.registry != nil {
		backing, e := cfg.registry.OpenScan(ctx, c.path, int(sourceIndex), cfg.policy, false)
		if e != nil {
			return nil, e
		}
		c.backings, c.backingID, input = cfg.registry, backing.ID, backing.Reader
		c.closer = offlineReaderCloser(ctx, backing)
		c.backingInput = backing
		compressed = backing.Compressed
	} else {
		initial, e := os.Stat(c.path)
		if e != nil {
			return nil, fmt.Errorf("stat offline source %q: %w", c.path, e)
		}
		if !initial.Mode().IsRegular() {
			return nil, fmt.Errorf("offline source %q must be a regular capture file", c.path)
		}
		f, e := os.Open(c.path)
		if e != nil {
			return nil, fmt.Errorf("open offline source %q: %w", c.path, e)
		}
		c.closer = offlineReaderCloser(ctx, f)
		info, e := f.Stat()
		if e != nil {
			return nil, e
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("offline source %q must be a regular capture file", c.path)
		}
		c.inputGuard, e = newOfflineInputGuard(c.path, initial, f)
		if e != nil {
			return nil, e
		}
		if before, ok := ctx.Value(offlineInputBaselineKey{}).(os.FileInfo); ok {
			if reason := offlineInputDifference(before, c.inputGuard.original); reason != "" {
				return nil, offlineInputChanged(c.path, "validate prepared input", reason, nil)
			}
		}
		input = f
	}
	br := bufio.NewReader(input)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("read capture header: %w", err)
	}
	// The registry has already inflated exactly one outer gzip layer. Direct
	// readers unwrap once before choosing the bounded capture parser. A second
	// gzip layer remains an unsupported capture magic rather than being decoded.
	if !compressed && magic[0] == 0x1f && magic[1] == 0x8b {
		z, e := gzip.NewReader(br)
		if e != nil {
			return nil, fmt.Errorf("read compressed capture header: %w", e)
		}
		c.decompressor = z
		br = bufio.NewReader(z)
		magic, err = br.Peek(4)
		if err != nil {
			return nil, fmt.Errorf("read decompressed capture header: %w", err)
		}
	}
	if string(magic) == "\x0a\x0d\x0d\x0a" {
		framing := &checkedNGReader{reader: br, ctx: ctx, interfaceBudget: offlineInterfaceBudgetFromContext(ctx), readerBudget: offlineReaderBudgetFromContext(ctx)}
		c.ngFraming = framing
		ngOptions := pcapgo.NgReaderOptions{WantMixedLinkType: true}
		if framing.readerBudget != nil {
			ngOptions.InterfaceCapacity = int(framing.readerBudget.limits.MaxInterfaces)
		}
		r, e := pcapgo.NewNgReader(framing, ngOptions)
		if e != nil {
			return nil, fmt.Errorf("read PCAPNG header: %w", e)
		}
		ng := &offlineNGPacketReader{reader: r, framing: framing}
		data, ci, readErr := ng.ReadPacketData()
		if readErr != nil && readErr != io.EOF {
			return nil, fmt.Errorf("read initial PCAPNG record: %w", readErr)
		}
		if readErr == nil {
			ng.prefetched, ng.prefetchedInfo, ng.prefetchedReady = data, ci, true
			c.linkType = layers.LinkType(ng.location.Context.LinkType)
		} else if len(framing.interfaceInfo) > 0 {
			c.linkType = layers.LinkType(framing.interfaceInfo[0].linkType)
		} else {
			return nil, errors.New("PCAPNG is missing interface description")
		}
		c.reader = ng
	} else {
		if e := validateOfflinePCAPHeader(br); e != nil {
			return nil, e
		}
		r, e := newOfflinePCAPReader(br)
		if e != nil {
			return nil, fmt.Errorf("read PCAP header: %w", e)
		}
		if b := offlineReaderBudgetFromContext(ctx); b != nil {
			r.maxPacketBytes = b.limits.MaxPacketBytes
			r.maxRecordBytes = b.limits.MaxRecordBytes
			r.snaplen = min(r.context.Snaplen, uint32(b.limits.MaxPacketBytes))
		}
		c.reader, c.linkType = r, r.LinkType()
	}

	c.predicate = predicate
	if predicate != nil {
		c.bpfByLink = make(map[layers.LinkType]*bpfutil.OfflinePredicate)
		if err := c.selectBPF(c.linkType); err != nil {
			return nil, err
		}
		if ng, ok := c.reader.(*offlineNGPacketReader); ok {
			for _, info := range ng.framing.interfaceInfo {
				if err := c.selectBPF(layers.LinkType(info.linkType)); err != nil {
					return nil, err
				}
			}
			if err := c.selectBPF(c.linkType); err != nil {
				return nil, err
			}
		}
	}

	return c, nil
}

// Capture files use portable LINKTYPE values, whereas libpcap's BPF compiler
// takes native DLT values. Keep the file value for decoding and packet metadata.
func offlineBPFLinkType(linkType layers.LinkType) (layers.LinkType, error) {
	var name string
	switch linkType {
	case layers.LinkTypeRaw:
		name = "RAW"
	case layers.LinkTypeATM_RFC1483:
		name = "ATM_RFC1483"
	case layers.LinkTypeLoop:
		name = "LOOP"
	default:
		return linkType, nil
	}
	native := pcap.DatalinkNameToVal(name)
	if native < 0 {
		return 0, fmt.Errorf("unsupported native BPF link type %d for %s", native, name)
	}
	return layers.LinkType(native), nil
}

func validateOfflinePCAPHeader(reader *bufio.Reader) error {
	header, err := reader.Peek(24)
	if err != nil {
		return fmt.Errorf("read PCAP header: %w", err)
	}
	switch string(header[:4]) {
	case "\xd4\xc3\xb2\xa1", "\x4d\x3c\xb2\xa1", "\xa1\xb2\xc3\xd4", "\xa1\xb2\x3c\x4d":
		return nil
	default:
		return fmt.Errorf("unrecognized PCAP magic %x", header[:4])
	}
}

func (c *offlineCursor) Close() error {
	if c.closed && c.closer == nil && c.decompressor == nil {
		return nil
	}
	c.closed = true
	c.reader = nil
	var metadataErr error
	if c.ngFraming != nil {
		c.ngFraming.releaseInterfaces()
		metadataErr = c.ngFraming.releaseReaderMetadata()
		c.ngFraming = nil
	}
	if c.ip4 != nil {
		c.ip4.Close()
	}
	c.ip4 = nil
	c.bpfByLink = nil
	if c.ip6 != nil {
		c.ip6.Close()
	}
	c.ip6 = nil
	if c.spiCache != nil {
		c.spiCache.Clear()
		c.fragCache.Clear()
		c.spiCache, c.fragCache = nil, nil
	}
	c.reader = nil
	c.bpf = nil
	err := metadataErr
	if c.decompressor != nil {
		closeErr := c.decompressor.Close()
		err = errors.Join(err, closeErr)
		if closeErr == nil {
			c.decompressor = nil
		}
	}
	if c.closer != nil {
		closeErr := c.closer.Close()
		err = errors.Join(err, closeErr)
		if closeErr == nil {
			c.closer = nil
		}
	}
	if c.closer == nil && c.decompressor == nil {
		err = errors.Join(err, c.readerReservation.Close())
		c.readerReservation = nil
	}
	return err
}

func (c *offlineCursor) Next(ctx context.Context) (PacketInfo, error) {
	return c.next(ctx, nil)
}

// next may borrow decoder state only for synchronous locator construction.
// Public Next keeps returning independently owned layer objects.
func (c *offlineCursor) next(ctx context.Context, decoder *offlinePacketDecoder) (PacketInfo, error) {
	if c.closed {
		return PacketInfo{}, errors.New("offline cursor is closed")
	}
	c.fragmentDiagnostics.activate()
	for {
		if err := ctx.Err(); err != nil {
			return PacketInfo{}, err
		}
		if c.inputGuard != nil {
			if err := c.inputGuard.Validate(); err != nil {
				return PacketInfo{}, err
			}
		}
		if c.readerEOF {
			return PacketInfo{}, io.EOF
		}
		var data []byte
		var ci gopacket.CaptureInfo
		var err error
		borrowed := false
		if reader, ok := c.reader.(*offlinePCAPReader); ok && decoder != nil && c.scanBuffer != nil {
			data, ci, err = reader.readPacketDataInto(c.scanBuffer)
			borrowed = len(data) <= len(c.scanBuffer)
		} else {
			data, ci, err = c.reader.ReadPacketData()
		}
		if err == nil && c.onOriginalRecord != nil {
			c.onOriginalRecord()
		}
		if c.inputGuard != nil {
			if identityErr := c.inputGuard.Validate(); identityErr != nil {
				if packetReadEOF(err) {
					return PacketInfo{}, identityErr
				}
				return PacketInfo{}, errors.Join(err, identityErr)
			}
		}
		if err != nil {
			if c.backings != nil {
				if e := c.backings.Validate(); e != nil {
					return PacketInfo{}, e
				}
			}
			if err == io.EOF && ci.CaptureLength == 0 {
				if c.backingInput != nil {
					if e := c.backingInput.FinishScan(ctx); e != nil {
						return PacketInfo{}, e
					}
				}
				// No later record can complete this file's fragments. Release its
				// shared-pool reservations before priming another input argument.
				if c.ip4 != nil {
					c.ip4.Close()
				}
				if c.ip6 != nil {
					c.ip6.Close()
				}
				c.reader = nil
				if c.ngFraming != nil {
					c.ngFraming.releaseInterfaces()
					if cleanupErr := c.ngFraming.releaseReaderMetadata(); cleanupErr != nil {
						return PacketInfo{}, cleanupErr
					}
					c.ngFraming = nil
				}
				c.reader, c.readerEOF = nil, true
				return PacketInfo{}, io.EOF
			}
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return PacketInfo{}, fmt.Errorf("read source %q: %w", c.path, err)
		}
		if err := ctx.Err(); err != nil {
			return PacketInfo{}, err
		}
		var location offlinePacketLocation
		{
			located, ok := c.reader.(interface{ PacketLocation() offlinePacketLocation })
			if !ok {
				return PacketInfo{}, errors.New("offline reader does not expose a payload locator")
			}
			location = located.PacketLocation()
		}
		if err := c.selectRecordDomain(location.Context); err != nil {
			return PacketInfo{}, err
		}
		// Only the finite source-order runner synthesizes missing timestamps.
		// Preserve ci for physical provenance and original packet-view ownership;
		// the effective analysis timestamp is independent of that original fact.
		effectiveTimestamp := ci.Timestamp
		if c.highWater != nil && location.Context.TimestampMissing && c.highWater.seen {
			effectiveTimestamp = c.highWater.high
		}
		// Advance expiry before BPF: excluded/non-IPv4 records still establish
		// replay time, and backward timestamps cannot revive old fragments.
		clock := effectiveTimestamp
		if c.highWater != nil {
			// Synthetic zero is a valid effective observation, even before any
			// physically timed record. It establishes retention time just like
			// every other supplied effective timestamp.
			c.highWater.advance(clock)
			clock = c.highWater.high
		}
		c.espClock.advance(clock)
		c.ip4.AdvanceTime(clock)
		c.ip6.AdvanceTime(clock)
		// Provenance is explicit: every transform defaults to derived backing,
		// including subslices of a previously reassembled or rewritten packet.
		derived := false
		// Match original on-disk frames before reassembly/decapsulation, as libpcap does.
		if c.bpf != nil && !c.bpf.Matches(ci, data) {
			continue
		}
		if c.cleanup.IsZero() || clock.Sub(c.cleanup) >= c.ip4.config.SweepInterval {
			c.ip4.DiscardOlderThan(clock.Add(-c.ip4.config.StaleAge))
			c.spiCache.Sweep()
			c.fragCache.Sweep()
			c.cleanup = clock
		}
		// Borrowed scan buffers may be retained by fragment normalization.
		// Detach before any decoder/owner can keep a referent across reads.
		if borrowed {
			owned := make([]byte, len(data))
			copy(owned, data)
			data = owned
		}
		newPacket := packetview.DecodeOuter(data, c.linkType).Packet

		newPacket.Metadata().CaptureInfo = ci
		observationScope := c.sourceScope
		{
			facts := observationScope.Facts()
			if !observationScope.Available() {
				facts.InputFile = c.path
			}
			facts.FileArgumentIndex = c.sourceIndex
			facts.FileArgumentIndexKnown = true
			if location.Context.Format == offline.CaptureFormatPCAPNG {
				facts.FileSectionID = location.Context.SectionID
				facts.FileSectionIDKnown = true
				facts.FileInterfaceID = location.Context.InterfaceID
				facts.FileInterfaceIDKnown = true
			}
			var scopeErr error
			observationScope, scopeErr = observationscope.New(facts)
			if scopeErr != nil {
				return PacketInfo{}, scopeErr
			}
			observationScope = originalRecordScope(observationScope, newPacket)
			StampObservationScope(newPacket, observationScope)
		}
		effectiveLinkType := c.linkType
		legacyFragment := isIPFragment(newPacket)
		var original *OriginalRecord
		var contributors []offline.FragmentContributor
		var fragmentOriginals *packetview.FragmentOriginals
		if !c.preserveFragments || !legacyFragment {
			// Reassemble IPv4 fragments before any further processing. A fragmented
			// SIP message would otherwise have its SDP body stranded in a later
			// fragment and never parsed.
			if ipLayer := newPacket.Layer(layers.LayerTypeIPv4); ipLayer != nil {
				ip4 := ipLayer.(*layers.IPv4)
				if ip4.Flags&layers.IPv4MoreFragments != 0 || ip4.FragOffset > 0 {
					c.fragmentEstimate += 2 * len(data)
					if int(ip4.Length) < int(ip4.IHL)*4 || int(ip4.Length)-int(ip4.IHL)*4 > len(ip4.Payload) {
						return PacketInfo{}, fmt.Errorf("offline source %q contains a truncated IPv4 fragment", c.path)
					}
					namespace, err := fragmentNamespace(newPacket, ip4, "")
					if err != nil {
						return PacketInfo{}, err
					}
					observation, err := c.locateFragment(location, ci, data)
					if err != nil {
						return PacketInfo{}, err
					}
					reassembledIP, err := c.ip4.defragIPv4(ip4, effectiveTimestamp, namespace, observation)
					if err != nil {
						return PacketInfo{}, fmt.Errorf("offline source %q IPv4 reassembly: %w", c.path, err)
					}
					if reassembledIP == nil {
						if err := c.checkFragments(); err != nil {
							return PacketInfo{}, err
						}
						continue // Still waiting for more fragments
					}
					reassembled := rebuildReassembledPacket(newPacket, reassembledIP, c.linkType)
					contributors, fragmentOriginals, err = observation.result(reassembled != newPacket)
					if err != nil {
						return PacketInfo{}, fmt.Errorf("physical fragment group in %q: %w", c.path, err)
					}
					reassembled.Metadata().Timestamp = newPacket.Metadata().Timestamp
					newPacket = reassembled
					derived = true
				}
			}

			// Reassemble plain (non-ESP) IPv6 fragments. gopacket has no built-in
			// IPv6 reassembly; ESP-encapsulated fragments are handled by
			// decapsulateIPv6FragmentESP below.
			if fragLayer := newPacket.Layer(layers.LayerTypeIPv6Fragment); fragLayer != nil && fragLayer == outerIPv6FragmentLayer(newPacket) {
				if frag, ok := fragLayer.(*layers.IPv6Fragment); ok && (frag.NextHeader != layers.IPProtocolESP || (frag.FragmentOffset == 0 && !frag.MoreFragments)) {
					if ip6Layer := newPacket.Layer(layers.LayerTypeIPv6); ip6Layer != nil {
						ip6 := ip6Layer.(*layers.IPv6)
						c.fragmentEstimate += 2 * len(data)
						// The decoder clips truncated payloads to the captured bytes.
						// Reject them before the final fragment's clipped length can
						// be mistaken for the complete reassembled datagram length.
						capturedPayload := len(ip6.Payload)
						if ip6.HopByHop != nil {
							// gopacket removes this extension from IPv6.Payload, but
							// the advertised IPv6 length still includes its bytes.
							capturedPayload += ip6.HopByHop.ActualLength
						}
						if int(ip6.Length) > capturedPayload {
							return PacketInfo{}, fmt.Errorf("offline source %q contains a truncated IPv6 fragment", c.path)
						}
						namespace, err := fragmentNamespace(newPacket, ip6, "")
						if err != nil {
							return PacketInfo{}, err
						}
						observation, err := c.locateFragment(location, ci, data)
						if err != nil {
							return PacketInfo{}, err
						}
						reassembledIP6, err := c.ip6.defragIPv6(ip6, frag, effectiveTimestamp, namespace, observation)
						if err != nil {
							return PacketInfo{}, fmt.Errorf("offline source %q IPv6 reassembly: %w", c.path, err)
						}
						if reassembledIP6 == nil {
							if err := c.checkFragments(); err != nil {
								return PacketInfo{}, err
							}
							continue // Still waiting for more fragments
						}
						reassembled := rebuildReassembledIPv6Packet(newPacket, reassembledIP6, c.linkType)
						contributors, fragmentOriginals, err = observation.result(reassembled != newPacket)
						if err != nil {
							return PacketInfo{}, fmt.Errorf("physical fragment group in %q: %w", c.path, err)
						}
						reassembled.Metadata().Timestamp = newPacket.Metadata().Timestamp
						newPacket = reassembled
						derived = true
					}
				}
			}

			StampObservationScope(newPacket, observationScope)
			normalized, effectiveLink, record, normalizeErr := normalizePacketView(newPacket, c.linkType, legacyFragment, c.spiCache, c.fragCache, &c.espConfig)
			if normalizeErr != nil {
				return PacketInfo{}, normalizeErr
			}
			newPacket, effectiveLinkType, original = normalized, effectiveLink, record
			if original != nil && len(original.Recipe().Steps) > 0 {
				derived = true
			} else if original == nil && !derived {
				// Legacy fragment normalization can extract a tunneled fragment
				// or synthesize transport bytes without an original/recipe owner.
				// Equal sizes do not establish that a source locator is valid.
				derived = effectiveLinkType != c.linkType || !bytes.Equal(newPacket.Data(), data)
			}
		}

		newPacket.Metadata().Timestamp = effectiveTimestamp
		if observationScope.Available() {
			StampObservationScope(newPacket, observationScope)
		}
		if c.spiCache.Refused() || c.fragCache.Refused() {
			return PacketInfo{}, fmt.Errorf("offline source %q ESP state limit exceeded (%d entries across this pass)", c.path, c.espBudget.limit)
		}
		if !c.allowRegression && c.hasPrevious && newPacket.Metadata().Timestamp.Before(c.previous) {
			return PacketInfo{}, &offline.TimestampRegressionError{Source: offline.SourcePosition{Path: c.path, ArgumentIndex: c.sourceIndex, Sequence: c.sequence}, Previous: c.previous, Current: newPacket.Metadata().Timestamp}
		}
		c.previous = newPacket.Metadata().Timestamp
		c.hasPrevious = true
		c.sequence++
		result := PacketInfo{FragmentOriginals: fragmentOriginals, ObservationTime: clock, ObservationTimeKnown: c.highWater != nil, Original: original, ObservationScope: observationScope, LinkType: effectiveLinkType, Packet: newPacket, Interface: filepath.Base(c.path), SourcePath: c.path, SourceIndex: c.sourceIndex, SourceSequence: c.sequence - 1, SourceInterfaceID: uint32(ci.InterfaceIndex)}
		{
			var locator offline.Locator
			if c.backings != nil {
				// The backing store validates and resolves the normalized bytes.
				if derived {
					locator, err = c.backings.AppendDerived(ctx, int(c.sourceIndex), newPacket.Data())
				} else {
					locator, err = c.backings.Locator(c.backingID, location.PayloadOffset, data)
				}
				if err != nil {
					return PacketInfo{}, fmt.Errorf("locate normalized source %q: %w", c.path, err)
				}
			}
			if decoder == nil {
				result.Provenance = new(offline.PacketProvenance)
			} else {
				result.Provenance = &decoder.provenance
			}
			*result.Provenance = offline.PacketProvenance{Context: location.Context, Locator: locator, Derived: derived, SourceIndex: c.sourceIndex, SourcePath: c.path, PhysicalOrdinal: location.PhysicalOrdinal, LogicalSequence: c.sequence - 1, OriginalCapture: ci, OriginalLinkType: c.linkType, EffectiveCapture: newPacket.Metadata().CaptureInfo, EffectiveLinkType: effectiveLinkType}

			if len(contributors) > 0 {
				group, err := offline.StoreFragmentContributors(ctx, c.backings, int(c.sourceIndex), contributors)
				if err != nil {
					return PacketInfo{}, fmt.Errorf("store fragment contributors for %q: %w", c.path, err)
				}
				result.Provenance.Contributors = group
			}
			if original != nil {
				recipe := original.Recipe()
				result.Provenance.ViewRecipe = &recipe
				if c.backings != nil {
					physical, err := c.backings.Locator(c.backingID, location.PayloadOffset, original.Data())
					if err != nil {
						return PacketInfo{}, fmt.Errorf("locate original source %q: %w", c.path, err)
					}
					result.Provenance.OriginalLocator = physical
				}
			}
		}
		// Physical ownership travels only on the local packet. Do not retain it
		// again in the analysis capture metadata in offline provenance.
		stampFragmentOriginals(newPacket, fragmentOriginals)
		return result, nil
	}
}

func (c *offlineCursor) checkFragments() error {
	v6 := c.ip6.AggregateSnapshot()
	c.ip4.mu.Lock()
	defer c.ip4.mu.Unlock()
	flows := len(c.ip4.ipFlows) + v6.RetainedDatagrams
	if flows <= offlineMaxFragmentFlows && c.fragmentEstimate <= offlineMaxFragmentBytes {
		return nil
	}
	bytes := 0
	for _, f := range c.ip4.ipFlows {
		for e := f.List.Front(); e != nil; e = e.Next() {
			ip := e.Value.(*layers.IPv4)
			bytes += cap(ip.Contents) + cap(ip.Payload)
		}
	}
	bytes += v6.InFlightPayloadBytes
	c.fragmentEstimate = bytes
	if flows > offlineMaxFragmentFlows || bytes > offlineMaxFragmentBytes {
		return fmt.Errorf("offline source %q fragment budget exceeded (%d flows, %d bytes); supported limits are %d flows and %d bytes", c.path, flows, bytes, offlineMaxFragmentFlows, offlineMaxFragmentBytes)
	}
	return nil
}

func (c *offlineCursor) resetESPCaches() {
	if c.spiCache != nil {
		c.spiCache.Clear()
		c.fragCache.Clear()
		return
	}
	// Continuous cursor progress ages associations even when the next frame is
	// excluded by BPF or carries an earlier physical timestamp.
	now := func() time.Time { return c.espClock.high }
	c.spiCache, c.fragCache = newESPCaches(now, c.espBudget)
}

// A section ending retires all its pending datagrams. Inside a section the
// checked physical namespace separates interfaces and encapsulations under
// the same retained-state limits, without a permanent entry for each VLAN.
func (c *offlineCursor) selectRecordDomain(info offline.CaptureContext) error {
	if c.sectionKnown && c.sectionID != info.SectionID {
		c.ip4.discardPending()
		c.ip6.Close()
		c.ip6 = c.ip6.NewScope()
		c.resetESPCaches()
		c.fragmentEstimate = 0
		c.bpfByLink = make(map[layers.LinkType]*bpfutil.OfflinePredicate)
	}
	c.sectionID, c.sectionKnown = info.SectionID, true
	c.linkType = layers.LinkType(info.LinkType)
	return c.selectBPF(c.linkType)
}
func (c *offlineCursor) selectBPF(link layers.LinkType) error {
	if c.predicate == nil {
		return nil
	}
	if filter, ok := c.bpfByLink[link]; ok {
		c.bpf = filter
		return nil
	}
	native, err := offlineBPFLinkType(link)
	if err != nil {
		return err
	}
	snaplen := offlineMaxPacketBytes
	if c.readerReservation != nil {
		snaplen = int(c.readerReservation.budget.limits.MaxPacketBytes)
	}
	filter, err := c.predicate.CompileOffline(native, snaplen)
	if err != nil {
		return fmt.Errorf("compile BPF for link type %d: %w", link, err)
	}
	c.bpfByLink[link], c.bpf = filter, filter
	return nil
}

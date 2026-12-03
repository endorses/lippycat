package voip

import (
	"bytes"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	pcaputil "github.com/endorses/lippycat/internal/pkg/pcap"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// tcpOriginalMarker owns the physical records backing one complete TCP segment
// through native pages, queued parser spans, and any admitted message group.
type tcpOriginalMarker struct {
	inputRelease     sync.Once
	refs             atomic.Int64
	lease            *sipretention.Lease
	record           *packetview.OriginalRecord
	fragments        []tcpPhysicalOriginal
	scope            observationscope.Scope
	encapsulation    observationscope.Scope
	observation      tcpOriginalObservation
	parserGeneration uint64
	sequence         reassembly.Sequence
	payload          int
	wireFragment     bool
}

type tcpPhysicalOriginal struct {
	record  *packetview.OriginalRecord
	ordinal uint64
}

func (m *tcpOriginalMarker) linkType() layers.LinkType {
	if len(m.fragments) != 0 {
		return m.fragments[0].record.LinkType()
	}
	return m.record.LinkType()
}

type tcpOriginalObservation struct {
	ordinal        uint64
	liveGeneration uint64 // Zero identifies a finite file record.
	liveHandle     uint32
}

func (m *tcpOriginalMarker) releaseInput() {
	m.inputRelease.Do(func() { m.release(1) })
}

func (m *tcpOriginalMarker) hold(count int) {
	if m != nil && count != 0 && m.refs.Add(int64(count)) <= int64(count) {
		panic("retaining released SIP TCP original")
	}
}

func (m *tcpOriginalMarker) release(count int) {
	if m == nil || count == 0 {
		return
	}
	switch refs := m.refs.Add(-int64(count)); {
	case refs < 0:
		panic("releasing unowned SIP TCP original")
	case refs == 0:
		m.record = nil
		m.fragments = nil
		m.scope = observationscope.Scope{}
		m.encapsulation = observationscope.Scope{}
		m.lease.Release()
	}
}

func tcpOriginalFromCapture(info gopacket.CaptureInfo) *tcpOriginalMarker {
	var original *tcpOriginalMarker
	for _, value := range info.AncillaryData {
		if marker, ok := value.(*tcpOriginalMarker); ok {
			if original != nil {
				return nil
			}
			original = marker
		}
	}
	return original
}

// RetainTCPOriginal takes ownership of an eligible native TCP observation.
// Append a non-nil marker to the assembler context's AncillaryData and release
// the caller's ownership after the synchronous assembly call returns. An
// observation that cannot supply an exact full original produces no marker.
func RetainTCPOriginal(info capture.PacketInfo, owner *sipretention.Owner) (marker any, release func(), err error) {
	if info.FragmentOriginalRecords() != nil {
		return nil, nil, nil
	}
	tcp, encapsulation := checkedTCPOriginalPacket(info)
	if tcp == nil {
		return nil, nil, nil
	}
	data, ci := info.Packet.Data(), info.Packet.Metadata().CaptureInfo
	record := info.OriginalRecord()
	observation, known := identifyTCPOriginal(info, record, ci, data)
	if !known {
		return nil, nil, nil
	}
	if owner == nil {
		return nil, nil, sipretention.ErrTooLarge
	}
	metadata := tcpOriginalMarkerMetadata(info.ObservationScope, encapsulation) + uint64(unsafe.Sizeof(packetview.OriginalRecord{}))
	claim, err := owner.TryReserve(uint64(len(data)), metadata)
	if err != nil {
		return nil, nil, err
	}
	if record == nil {
		record, err = packetview.NewOriginalRecord(data, info.LinkType, ci, packetview.Recipe{Version: packetview.Version})
		if err != nil {
			claim.Release()
			return nil, nil, err
		}
	}
	original := newTCPOriginalMarker(info, tcp, encapsulation, observation, claim)
	original.record = record
	return original, original.releaseInput, nil
}

// RetainFiniteFragmentTCPOriginal owns the verified physical backing of one
// Ethernet TCP segment from one file for native tap PCAP output.
func RetainFiniteFragmentTCPOriginal(info capture.PacketInfo, owner *sipretention.Owner) (marker any, release func(), err error) {
	return retainFiniteFragmentTCPOriginal(info, owner, false)
}

func retainFiniteWireFragmentTCPOriginal(info capture.PacketInfo, owner *sipretention.Owner) (marker any, release func(), err error) {
	return retainFiniteFragmentTCPOriginal(info, owner, true)
}

func retainFiniteFragmentTCPOriginal(info capture.PacketInfo, owner *sipretention.Owner, wire bool) (marker any, release func(), err error) {
	group, p := info.FragmentOriginalRecords(), info.Provenance
	if group.Len() == 0 || group.PhysicalPolicyGeneration() != 0 || p == nil || p.Context.TimestampMissing ||
		info.LinkType != layers.LinkTypeEthernet || p.OriginalLinkType != info.LinkType || p.EffectiveLinkType != info.LinkType ||
		p.SourcePath == "" || (info.SourcePath != "" && info.SourcePath != p.SourcePath) ||
		!matchFiniteTCPFileScope(info.ObservationScope, p) || info.OriginalRecord() != nil {
		return nil, nil, nil
	}
	tcp, encapsulation := checkedTCPOriginalPacket(info)
	if tcp == nil || !sameTCPOriginalCapture(info.Packet.Metadata().CaptureInfo, p.EffectiveCapture) ||
		capture.VerifyFragmentOriginals(group, info.Packet.Data(), p) != nil {
		return nil, nil, nil
	}
	observation := tcpOriginalObservation{ordinal: p.PhysicalOrdinal}
	return retainVerifiedFragmentTCPOriginal(info, group, tcp, encapsulation, observation, owner, wire)
}

// RetainLiveFragmentTCPOriginal owns the verified physical backing of one
// live Ethernet TCP segment for native tap PCAP output. The live TCP capture
// stamp proves eligibility independently of the fragment group's generation.
func RetainLiveFragmentTCPOriginal(info capture.PacketInfo, owner *sipretention.Owner) (marker any, release func(), err error) {
	return retainLiveFragmentTCPOriginal(info, owner, false)
}

func retainLiveWireFragmentTCPOriginal(info capture.PacketInfo, owner *sipretention.Owner) (marker any, release func(), err error) {
	return retainLiveFragmentTCPOriginal(info, owner, true)
}

func retainLiveFragmentTCPOriginal(info capture.PacketInfo, owner *sipretention.Owner, wire bool) (marker any, release func(), err error) {
	group := info.FragmentOriginalRecords()
	if group.Len() == 0 || info.Provenance != nil || info.OriginalRecord() != nil {
		return nil, nil, nil
	}
	live, known := capture.LiveFragmentTCPOriginalObservationForPacket(info.Packet, group)
	handle, handleKnown := group.LiveCaptureHandle()
	if !known || !handleKnown || live.HandleIndex != handle || live.PolicyGeneration != group.PhysicalPolicyGeneration() {
		return nil, nil, nil
	}
	_, link, ci, ordinal, known := group.Record(group.Len() - 1)
	if !known || link != info.LinkType || ordinal != live.PhysicalOrdinal || !ci.Timestamp.Equal(live.Timestamp) {
		return nil, nil, nil
	}
	tcp, encapsulation := checkedTCPOriginalPacket(info)
	if tcp == nil || ci.InterfaceIndex != info.Packet.Metadata().InterfaceIndex {
		return nil, nil, nil
	}
	observation, known := identifyLiveTCPObservation(info, info.Packet.Metadata().CaptureInfo, live)
	if !known || pcaputil.ValidateOriginalRecords(group) != nil {
		return nil, nil, nil
	}
	if _, err := capture.VerifyLiveFragmentRecipeScope(group, info.Packet.Data(), info.LinkType, nil); err != nil {
		return nil, nil, nil
	}
	return retainVerifiedFragmentTCPOriginal(info, group, tcp, encapsulation, observation, owner, wire)
}

func retainVerifiedFragmentTCPOriginal(info capture.PacketInfo, group *packetview.FragmentOriginals, tcp *layers.TCP, encapsulation observationscope.Scope, observation tcpOriginalObservation, owner *sipretention.Owner, wire bool) (any, func(), error) {
	payload := uint64(0)
	exact := true
	for i := 0; i < group.Len(); i++ {
		raw, link, ci, _, known := group.Record(i)
		if !known || ci.Timestamp.IsZero() || ci.Length != len(raw) {
			return nil, nil, nil
		}
		// Native PCAP can keep additional physical layouts. Only complete,
		// exact fragment membership can also prove per-record TCP accounting.
		exact = exact && (observation.liveGeneration == 0 && capture.OfflineTCPFragmentRecordEligible(raw, link, ci, info.Provenance.Context) ||
			observation.liveGeneration != 0 && capture.LiveTCPFragmentRecordEligible(raw, link, ci))
		if wire && !exact {
			return nil, nil, nil
		}
		payload += uint64(len(raw))
	}
	if owner == nil {
		return nil, nil, sipretention.ErrTooLarge
	}
	metadata := tcpOriginalMarkerMetadata(info.ObservationScope, encapsulation) +
		uint64(group.Len())*uint64(unsafe.Sizeof(tcpPhysicalOriginal{})+unsafe.Sizeof(packetview.OriginalRecord{}))
	claim, err := owner.TryReserve(payload, metadata)
	if err != nil {
		return nil, nil, err
	}
	original := newTCPOriginalMarker(info, tcp, encapsulation, observation, claim)
	original.wireFragment = exact
	original.fragments = make([]tcpPhysicalOriginal, group.Len())
	for i := range original.fragments {
		raw, link, ci, ordinal, _ := group.Record(i)
		record, err := packetview.NewOriginalRecord(raw, link, ci, packetview.Recipe{Version: packetview.Version})
		if err != nil {
			original.releaseInput()
			return nil, nil, err
		}
		original.fragments[i] = tcpPhysicalOriginal{record: record, ordinal: ordinal}
	}
	return original, original.releaseInput, nil
}

func checkedTCPOriginalPacket(info capture.PacketInfo) (*layers.TCP, observationscope.Scope) {
	packet := info.Packet
	if packet == nil || packet.ErrorLayer() != nil || packet.Metadata().Truncated {
		return nil, observationscope.Scope{}
	}
	data, ci := packet.Data(), packet.Metadata().CaptureInfo
	if ci.Timestamp.IsZero() || ci.CaptureLength != len(data) || ci.Length != len(data) {
		return nil, observationscope.Scope{}
	}
	stamped := capture.PacketObservationScope(packet)
	if stamped.Available() && stamped != info.ObservationScope {
		return nil, observationscope.Scope{}
	}
	tcp := nativeOriginalTCP(packet)
	if tcp == nil || len(tcp.Payload) == 0 {
		return nil, observationscope.Scope{}
	}
	encapsulation, known := capture.PacketEncapsulationScope(packet)
	if !known || (info.NativeEncapsulationScope.Available() && info.NativeEncapsulationScope != encapsulation) {
		return nil, observationscope.Scope{}
	}
	return tcp, encapsulation
}

func tcpOriginalMarkerMetadata(scope, encapsulation observationscope.Scope) uint64 {
	return uint64(unsafe.Sizeof(tcpOriginalMarker{})) + uint64(scope.RetainedTextBytes()) + uint64(encapsulation.RetainedTextBytes())
}

func newTCPOriginalMarker(info capture.PacketInfo, tcp *layers.TCP, encapsulation observationscope.Scope, observation tcpOriginalObservation, claim *sipretention.Lease) *tcpOriginalMarker {
	sequence := reassembly.Sequence(tcp.Seq)
	if tcp.SYN {
		sequence = sequence.Add(1)
	}
	original := &tcpOriginalMarker{
		lease: claim, scope: info.ObservationScope, encapsulation: encapsulation, observation: observation,
		parserGeneration: capture.CapturePolicyGeneration(info.Packet), sequence: sequence, payload: len(tcp.Payload),
	}
	original.refs.Store(1)
	return original
}

func identifyTCPOriginal(info capture.PacketInfo, record *packetview.OriginalRecord, ci gopacket.CaptureInfo, raw []byte) (tcpOriginalObservation, bool) {
	scope, p := info.ObservationScope, info.Provenance
	if p == nil {
		return identifyLiveTCPOriginal(info, record, ci, raw)
	}
	if p.Derived || p.Contributors != (offline.Locator{}) || p.Context.TimestampMissing || p.SourcePath == "" ||
		p.OriginalLinkType != info.LinkType || p.EffectiveLinkType != info.LinkType ||
		!sameTCPOriginalCapture(ci, p.OriginalCapture) || !sameTCPOriginalCapture(ci, p.EffectiveCapture) {
		return tcpOriginalObservation{}, false
	}
	if record != nil || p.ViewRecipe != nil {
		if p.ViewRecipe == nil || !isTCPIdentityRecipe(*p.ViewRecipe) ||
			!checkedTCPIdentityRecord(record, info.LinkType, ci, raw) {
			return tcpOriginalObservation{}, false
		}
	}
	return tcpOriginalObservation{ordinal: p.PhysicalOrdinal}, matchFiniteTCPFileScope(scope, p)
}

func matchFiniteTCPFileScope(scope observationscope.Scope, p *offline.PacketProvenance) bool {
	argument, argumentKnown := scope.FileArgumentIndex()
	if scope.InputFile() != p.SourcePath || !argumentKnown || argument != p.SourceIndex {
		return false
	}
	switch p.Context.Format {
	case offline.CaptureFormatPCAP:
	case offline.CaptureFormatPCAPNG:
		section, sk := scope.FileSectionID()
		iface, ik := scope.FileInterfaceID()
		if !sk || !ik || section != p.Context.SectionID || iface != p.Context.InterfaceID {
			return false
		}
	default:
		return false
	}
	return true
}

func identifyLiveTCPOriginal(info capture.PacketInfo, record *packetview.OriginalRecord, ci gopacket.CaptureInfo, raw []byte) (tcpOriginalObservation, bool) {
	live, ok := capture.LiveTCPOriginalObservationForPacket(info.Packet)
	if !ok || !checkedTCPIdentityRecord(record, info.LinkType, ci, raw) {
		return tcpOriginalObservation{}, false
	}
	return identifyLiveTCPObservation(info, ci, live)
}

func identifyLiveTCPObservation(info capture.PacketInfo, ci gopacket.CaptureInfo, live capture.LiveTCPOriginalObservation) (tcpOriginalObservation, bool) {
	scope := info.ObservationScope
	if info.LinkType != layers.LinkTypeEthernet || info.SourcePath != "" || scope.InputFile() != "" ||
		scope.CaptureEpoch() == "" || scope.InterfaceName() == "" ||
		capture.PacketObservationScope(info.Packet) != scope || live.CaptureEpoch != scope.CaptureEpoch() ||
		live.PolicyGeneration == 0 || !live.Timestamp.Equal(ci.Timestamp) {
		return tcpOriginalObservation{}, false
	}
	if handle, known := scope.LiveHandleIndex(); known && handle != live.HandleIndex {
		return tcpOriginalObservation{}, false
	}
	return tcpOriginalObservation{ordinal: live.PhysicalOrdinal, liveGeneration: live.PolicyGeneration, liveHandle: live.HandleIndex}, true
}

func sameTCPOriginalCapture(a, b gopacket.CaptureInfo) bool {
	return a.CaptureLength == b.CaptureLength && a.Length == b.Length &&
		a.InterfaceIndex == b.InterfaceIndex && a.Timestamp.Equal(b.Timestamp)
}

func isTCPIdentityRecipe(recipe packetview.Recipe) bool {
	return recipe.Version == packetview.Version && len(recipe.Steps) == 0
}

func checkedTCPIdentityRecord(record *packetview.OriginalRecord, link layers.LinkType, ci gopacket.CaptureInfo, data []byte) bool {
	return record != nil && record.LinkType() == link && isTCPIdentityRecipe(record.Recipe()) &&
		sameTCPOriginalCapture(ci, record.CaptureInfo()) && bytes.Equal(data, record.Data())
}

func nativeOriginalTCP(packet gopacket.Packet) *layers.TCP {
	tcp, ok := packet.TransportLayer().(*layers.TCP)
	if !ok {
		return nil
	}
	tcpLength := len(tcp.Contents) + len(tcp.Payload)
	switch ip := packet.NetworkLayer().(type) {
	case *layers.IPv4:
		if ip.Protocol == layers.IPProtocolTCP && ip.Flags&layers.IPv4MoreFragments == 0 && ip.FragOffset == 0 &&
			len(ip.Payload) == tcpLength && int(ip.Length) == len(ip.Contents)+tcpLength {
			return tcp
		}
	case *layers.IPv6:
		if ip.NextHeader == layers.IPProtocolTCP && len(ip.Payload) == tcpLength && int(ip.Length) == tcpLength {
			return tcp
		}
	}
	return nil
}

// TCPContributors owns exact, full physical records of a framed native SIP
// message. A handler receives a borrowed handle for the duration of its call.
type TCPContributors struct {
	mu    sync.Mutex
	group *tcpOriginalGroup
	lease *sipretention.Lease
}

type tcpOriginalGroup struct {
	refs         atomic.Int64
	lease        *sipretention.Lease
	markers      []*tcpOriginalMarker
	records      []*packetview.OriginalRecord
	ordinals     []uint64
	live         packetview.LiveTCPProvenance
	hasFragments bool
	completions  []packetview.TCPFragmentCompletion
}

// Sort records and ordinals together before publishing the group.
func (g *tcpOriginalGroup) Len() int           { return len(g.records) }
func (g *tcpOriginalGroup) Less(i, j int) bool { return g.ordinals[i] < g.ordinals[j] }
func (g *tcpOriginalGroup) Swap(i, j int) {
	g.records[i], g.records[j] = g.records[j], g.records[i]
	g.ordinals[i], g.ordinals[j] = g.ordinals[j], g.ordinals[i]
	if g.completions != nil {
		g.completions[i], g.completions[j] = g.completions[j], g.completions[i]
	}
}

// FiniteOrdinals returns borrowed file positions for the finite TCP wire
// sidecar. Fragment-backed groups are available locally through Records.
func (g *TCPContributors) FiniteOrdinals() []uint64 {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.group == nil || g.group.live.PolicyGeneration != 0 || g.group.hasFragments {
		return nil
	}
	return g.group.ordinals
}

// finiteReplayObservation returns record positions and optional per-record
// fragment membership. Both slices borrow the contributor owner's lease.
func (g *TCPContributors) finiteReplayObservation() ([]uint64, []packetview.TCPFragmentCompletion) {
	if g == nil {
		return nil, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.group == nil || g.group.live.PolicyGeneration != 0 || g.group.hasFragments && g.group.completions == nil {
		return nil, nil
	}
	return g.group.ordinals, g.group.completions
}

// Records returns borrowed records in physical capture order. The slice and
// record bytes are read-only and valid until the handle is released.
func (g *TCPContributors) Records() []*packetview.OriginalRecord {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.group == nil {
		return nil
	}
	return g.group.records
}

// LiveCaptureGeneration returns the physical policy publication shared by all
// live contributors. Zero denotes a finite group or an unavailable handle.
func (g *TCPContributors) LiveCaptureGeneration() uint64 {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.group == nil {
		return 0
	}
	return g.group.live.PolicyGeneration
}

// LiveObservation returns borrowed capture facts and ordinals for the live TCP
// wire sidecar. Fragment-backed groups are available locally through Records.
func (g *TCPContributors) LiveObservation() (packetview.LiveTCPProvenance, []uint64) {
	provenance, ordinals, members := g.liveWireObservation()
	if len(members) != 0 {
		return packetview.LiveTCPProvenance{}, nil
	}
	return provenance, ordinals
}

// liveWireObservation returns capture proof and optional per-record fragment
// membership. Both slices borrow the contributor owner's lease.
func (g *TCPContributors) liveWireObservation() (packetview.LiveTCPProvenance, []uint64, []packetview.TCPFragmentCompletion) {
	if g == nil {
		return packetview.LiveTCPProvenance{}, nil, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.group == nil || g.group.live.PolicyGeneration == 0 || g.group.hasFragments && g.group.completions == nil {
		return packetview.LiveTCPProvenance{}, nil, nil
	}
	return g.group.live, g.group.ordinals, g.group.completions
}

// Retain creates independent result ownership using the same producer budget.
func (g *TCPContributors) Retain() (*TCPContributors, error) {
	if g == nil {
		return nil, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.group == nil {
		return nil, sipretention.ErrReleased
	}
	claim, err := g.group.lease.Owner().TryReserve(0, uint64(unsafe.Sizeof(TCPContributors{})))
	if err != nil {
		return nil, err
	}
	g.group.refs.Add(1)
	return &TCPContributors{group: g.group, lease: claim}, nil
}

// Release ends the ownership of this handle. It can be called more than once.
func (g *TCPContributors) Release() {
	if g == nil {
		return
	}
	g.mu.Lock()
	group, claim := g.group, g.lease
	g.group, g.lease = nil, nil
	g.mu.Unlock()
	if group != nil && group.refs.Add(-1) == 0 {
		for _, marker := range group.markers {
			marker.release(1)
		}
		group.markers, group.records, group.ordinals, group.completions = nil, nil, nil, nil
		group.lease.Release()
	}
	claim.Release()
}

// visitExactTCPOriginals proves each segment covered the message with its
// entire captured TCP payload. Adjacent spans can be pages of the same
// segment. TCP order here can differ from the eventual physical record order.
func visitExactTCPOriginals(spans []sipRetainedRange, begin, end int64, visit func(*tcpOriginalMarker)) bool {
	if begin >= end {
		return false
	}
	var first, current *tcpOriginalMarker
	var sequence reassembly.Sequence
	offset := begin
	used := 0
	for _, span := range spans {
		if span.end <= begin {
			continue
		}
		if span.begin >= end {
			break
		}
		original := span.original
		if original == nil || span.begin != offset || span.end > end {
			return false
		}
		if current != original {
			if current != nil && (used != current.payload || span.sequence != sequence) {
				return false
			}
			if first == nil {
				first = original
			} else if first.scope != original.scope || first.encapsulation != original.encapsulation ||
				first.parserGeneration != original.parserGeneration ||
				first.observation.liveGeneration != original.observation.liveGeneration ||
				first.observation.liveHandle != original.observation.liveHandle ||
				first.linkType() != original.linkType() {
				return false
			}
			current, used = original, 0
			visit(current)
		}
		if span.sequence != current.sequence.Add(used) || len(span.data) > current.payload-used {
			return false
		}
		used += len(span.data)
		sequence = span.sequence.Add(len(span.data))
		offset = span.end
	}
	return offset == end && current != nil && used == current.payload
}

func (s *bufferedSIPStream) retainExactTCPOriginalsLocked(begin, end int64) (*TCPContributors, error) {
	var markerCount, recordCount int
	var tooManyRecords, hasFragments bool
	wireFragments := true
	var completion *tcpOriginalMarker
	if !visitExactTCPOriginals(s.retained, begin, end, func(original *tcpOriginalMarker) {
		markerCount++
		members := max(1, len(original.fragments))
		if recordCount > math.MaxInt-members {
			tooManyRecords = true
			return
		}
		recordCount += members
		hasFragments = hasFragments || len(original.fragments) != 0
		if len(original.fragments) != 0 && !original.wireFragment {
			wireFragments = false
		}
		completion = original
	}) {
		return nil, nil
	}
	fixed := uint64(unsafe.Sizeof(tcpOriginalGroup{}) + unsafe.Sizeof(TCPContributors{}))
	perMarker := uint64(unsafe.Sizeof((*tcpOriginalMarker)(nil)))
	perRecord := uint64(unsafe.Sizeof((*packetview.OriginalRecord)(nil)) + unsafe.Sizeof(uint64(0)))
	wireFragments = hasFragments && wireFragments
	if wireFragments {
		perRecord += uint64(unsafe.Sizeof(packetview.TCPFragmentCompletion{}))
	}
	if tooManyRecords || uint64(recordCount) > (math.MaxUint64-fixed)/(perMarker+perRecord) {
		return nil, sipretention.ErrTooLarge
	}
	claim, err := s.factory.retentionOwner().TryReserve(0, fixed+uint64(markerCount)*perMarker+uint64(recordCount)*perRecord)
	if err != nil {
		return nil, err
	}
	group := &tcpOriginalGroup{
		lease: claim, markers: make([]*tcpOriginalMarker, 0, markerCount), hasFragments: hasFragments,
		records: make([]*packetview.OriginalRecord, 0, recordCount), ordinals: make([]uint64, 0, recordCount),
	}
	if wireFragments {
		group.completions = make([]packetview.TCPFragmentCompletion, 0, recordCount)
	}
	add := func(record *packetview.OriginalRecord, ordinal uint64, completion packetview.TCPFragmentCompletion) {
		group.records = append(group.records, record)
		group.ordinals = append(group.ordinals, ordinal)
		if wireFragments {
			group.completions = append(group.completions, completion)
		}
	}
	visitExactTCPOriginals(s.retained, begin, end, func(original *tcpOriginalMarker) {
		group.markers = append(group.markers, original)
		if len(original.fragments) == 0 {
			add(original.record, original.observation.ordinal, packetview.TCPFragmentCompletion{})
			return
		}
		for _, member := range original.fragments {
			add(member.record, member.ordinal, packetview.TCPFragmentCompletion{Ordinal: original.observation.ordinal, Known: true})
		}
	})
	sort.Sort(group)
	for i := 1; i < len(group.ordinals); i++ {
		if group.ordinals[i-1] == group.ordinals[i] {
			claim.Release()
			return nil, nil
		}
	}
	if policy := completion.observation.liveGeneration; policy != 0 {
		group.live = packetview.LiveTCPProvenance{
			CaptureEpoch: completion.scope.CaptureEpoch(), HandleIndex: completion.observation.liveHandle,
			PolicyGeneration: policy, CompletionOrdinal: completion.observation.ordinal,
		}
	}
	for _, original := range group.markers {
		original.hold(1)
	}
	group.refs.Store(1)
	return &TCPContributors{group: group}, nil
}

package voip

import (
	"bytes"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// tcpOriginalMarker owns a full physical record from the input call through
// native pages, queued parser spans, and any admitted message group.
type tcpOriginalMarker struct {
	inputRelease  sync.Once
	refs          atomic.Int64
	lease         *sipretention.Lease
	record        *packetview.OriginalRecord
	scope         observationscope.Scope
	encapsulation observationscope.Scope
	ordinal       uint64
	generation    uint64
	sequence      reassembly.Sequence
	payload       int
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

// RetainTCPOriginal takes ownership of an eligible native finite-file TCP observation.
// Append a non-nil marker to the assembler context's AncillaryData and release
// the caller's ownership after the synchronous assembly call returns. An
// observation that cannot supply an exact full original produces no marker.
func RetainTCPOriginal(info capture.PacketInfo, owner *sipretention.Owner) (marker any, release func(), err error) {
	p, packet := info.Provenance, info.Packet
	if p == nil || packet == nil || info.FragmentOriginalRecords() != nil ||
		p.Derived || p.Contributors != (offline.Locator{}) || p.Context.TimestampMissing || p.SourcePath == "" ||
		p.OriginalLinkType != info.LinkType || p.EffectiveLinkType != info.LinkType ||
		packet.ErrorLayer() != nil || packet.Metadata().Truncated {
		return nil, nil, nil
	}
	data, ci := packet.Data(), p.OriginalCapture
	effective := packet.Metadata().CaptureInfo
	if ci.Timestamp.IsZero() || ci.CaptureLength != len(data) || ci.Length != len(data) ||
		!sameTCPOriginalCapture(ci, effective) || !sameTCPOriginalCapture(ci, p.EffectiveCapture) {
		return nil, nil, nil
	}
	record := info.OriginalRecord()
	if (record != nil || p.ViewRecipe != nil) && !checkedTCPIdentityRecord(record, p.ViewRecipe, info.LinkType, ci, data) {
		return nil, nil, nil
	}
	scope := info.ObservationScope
	stamped := capture.PacketObservationScope(packet)
	if stamped.Available() && stamped != scope {
		return nil, nil, nil
	}
	argument, argumentKnown := scope.FileArgumentIndex()
	if scope.InputFile() != p.SourcePath || !argumentKnown || argument != p.SourceIndex {
		return nil, nil, nil
	}
	switch p.Context.Format {
	case offline.CaptureFormatPCAP:
	case offline.CaptureFormatPCAPNG:
		section, sk := scope.FileSectionID()
		iface, ik := scope.FileInterfaceID()
		if !sk || !ik || section != p.Context.SectionID || iface != p.Context.InterfaceID {
			return nil, nil, nil
		}
	default:
		return nil, nil, nil
	}
	tcp := nativeOriginalTCP(packet)
	if tcp == nil || len(tcp.Payload) == 0 {
		return nil, nil, nil
	}
	encapsulation, known := capture.PacketEncapsulationScope(packet)
	if !known || (info.NativeEncapsulationScope.Available() && info.NativeEncapsulationScope != encapsulation) {
		return nil, nil, nil
	}
	if owner == nil {
		return nil, nil, sipretention.ErrTooLarge
	}
	metadata := uint64(unsafe.Sizeof(tcpOriginalMarker{})+unsafe.Sizeof(packetview.OriginalRecord{})) +
		uint64(scope.RetainedTextBytes()) + uint64(encapsulation.RetainedTextBytes())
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
	sequence := reassembly.Sequence(tcp.Seq)
	if tcp.SYN {
		sequence = sequence.Add(1)
	}
	original := &tcpOriginalMarker{
		lease: claim, record: record, scope: scope, encapsulation: encapsulation, ordinal: p.PhysicalOrdinal,
		generation: capture.CapturePolicyGeneration(packet), sequence: sequence, payload: len(tcp.Payload),
	}
	original.refs.Store(1)
	return original, original.releaseInput, nil
}

func sameTCPOriginalCapture(a, b gopacket.CaptureInfo) bool {
	return a.CaptureLength == b.CaptureLength && a.Length == b.Length &&
		a.InterfaceIndex == b.InterfaceIndex && a.Timestamp.Equal(b.Timestamp)
}

func checkedTCPIdentityRecord(record *packetview.OriginalRecord, recipe *packetview.Recipe, link layers.LinkType, ci gopacket.CaptureInfo, data []byte) bool {
	if record == nil || recipe == nil || recipe.Version != packetview.Version || len(recipe.Steps) != 0 ||
		record.LinkType() != link || !sameTCPOriginalCapture(ci, record.CaptureInfo()) || !bytes.Equal(data, record.Data()) {
		return false
	}
	identity := record.Recipe()
	return identity.Version == packetview.Version && len(identity.Steps) == 0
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
	refs    atomic.Int64
	lease   *sipretention.Lease
	markers []*tcpOriginalMarker
	records []*packetview.OriginalRecord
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
		group.markers, group.records = nil, nil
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
				first.generation != original.generation || first.record.LinkType() != original.record.LinkType() {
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
	count := 0
	if !visitExactTCPOriginals(s.retained, begin, end, func(*tcpOriginalMarker) { count++ }) {
		return nil, nil
	}
	fixed := uint64(unsafe.Sizeof(tcpOriginalGroup{}) + unsafe.Sizeof(TCPContributors{}))
	perRecord := uint64(unsafe.Sizeof((*tcpOriginalMarker)(nil)) + unsafe.Sizeof((*packetview.OriginalRecord)(nil)))
	if uint64(count) > (math.MaxUint64-fixed)/perRecord {
		return nil, sipretention.ErrTooLarge
	}
	claim, err := s.factory.retentionOwner().TryReserve(0, fixed+uint64(count)*perRecord)
	if err != nil {
		return nil, err
	}
	markers := make([]*tcpOriginalMarker, 0, count)
	visitExactTCPOriginals(s.retained, begin, end, func(original *tcpOriginalMarker) { markers = append(markers, original) })
	slices.SortFunc(markers, func(a, b *tcpOriginalMarker) int {
		switch {
		case a.ordinal < b.ordinal:
			return -1
		case a.ordinal > b.ordinal:
			return 1
		default:
			return 0
		}
	})
	for i := 1; i < len(markers); i++ {
		if markers[i-1].ordinal == markers[i].ordinal {
			claim.Release()
			return nil, nil
		}
	}
	records := make([]*packetview.OriginalRecord, count)
	for i, original := range markers {
		original.hold(1)
		records[i] = original.record
	}
	group := &tcpOriginalGroup{lease: claim, markers: markers, records: records}
	group.refs.Store(1)
	return &TCPContributors{group: group}, nil
}

package capture

import (
	"sync"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/google/gopacket"
)

type fragmentOriginalStamp struct{ group *packetview.FragmentOriginals }

// FragmentOriginalRecords recovers the immutable group through native callbacks
// which carry a packet alone. The group supplies physical facts, never authority.
func (info PacketInfo) FragmentOriginalRecords() *packetview.FragmentOriginals {
	if info.FragmentOriginals != nil {
		return info.FragmentOriginals
	}
	if info.Packet != nil && info.Packet.Metadata() != nil {
		for _, v := range info.Packet.Metadata().AncillaryData {
			switch s := v.(type) {
			case fragmentOriginalStamp:
				return s.group
			case liveFragmentTCPOriginalStamp:
				return s.group
			}
		}
	}
	return nil
}

func (info PacketInfo) PhysicalBacking() payloadbudget.PhysicalBacking {
	if g := info.FragmentOriginalRecords(); g != nil {
		return g
	}
	if info.LiveUDPConnFragments != nil {
		return info.LiveUDPConnFragments
	}
	if r := info.OriginalRecord(); r != nil {
		return r
	}
	return nil
}

func stampFragmentOriginals(p gopacket.Packet, g *packetview.FragmentOriginals) {
	if g != nil {
		m := p.Metadata()
		items := make([]any, len(m.AncillaryData), len(m.AncillaryData)+1)
		copy(items, m.AncillaryData)
		m.AncillaryData = append(items, fragmentOriginalStamp{g})
	}
}

const maxFragmentOriginalBytes = offlineMaxFragmentBytes

// A producer reserves reader frames and their packed destination across both
// families and every scope. Concurrent live readers retain each completed
// extent through capture-queue handoff.
type fragmentOriginalBudget struct {
	mu          sync.Mutex
	limit, used int
}
type pendingFragmentOriginals struct {
	budget                           *fragmentOriginalBudget
	charge                           int
	records                          []packetview.FragmentRecord
	liveGeneration, parserGeneration uint64
	liveHandle                       uint32
}

// Connection accounting is optional. Once any piece lacks matching, funded
// evidence, retain only the logical fragments through the normal reassembler.
// Charges for earlier pieces are released when the datagram is retired.
func (o *fragmentObservation) reserveFor(p *pendingFragmentOriginals, previous int) (*fragmentObservation, bool) {
	if o != nil && o.optionalLiveUDP {
		if o.liveGeneration == 0 || previous > 0 && (p == nil || len(p.records) != previous || p.liveHandle != o.liveHandle || p.liveGeneration != o.liveGeneration || p.parserGeneration != o.parserGeneration) || !o.reserve() {
			return nil, true
		}
		return o, true
	}
	return o, o.reserve()
}

func (o *fragmentObservation) physical() bool { return o != nil && o.budget != nil }
func (o *fragmentObservation) reserve() bool {
	if !o.physical() {
		return true
	}
	// The directory doubles by explicit allocation. Three descriptor slots
	// per live record cover old and new storage during a growth operation.
	if cap(o.data) > o.budget.limit {
		return false
	}
	charge := cap(o.data) + len(o.data) + packetview.FragmentDirectoryEntryBytes + 3*int(unsafe.Sizeof(packetview.FragmentRecord{}))
	o.budget.mu.Lock()
	defer o.budget.mu.Unlock()
	if charge > o.budget.limit-o.budget.used {
		return false
	}
	o.budget.used += charge
	o.charge = charge
	return true
}
func (p *pendingFragmentOriginals) append(o *fragmentObservation) {
	if !o.physical() {
		return
	}
	p.budget = o.budget
	if o.optionalLiveUDP {
		p.liveGeneration, p.parserGeneration, p.liveHandle = o.liveGeneration, o.parserGeneration, o.liveHandle
	}
	p.charge += o.charge
	if len(p.records) == cap(p.records) {
		records := make([]packetview.FragmentRecord, len(p.records), max(1, 2*len(p.records)))
		copy(records, p.records)
		p.records = records
	}
	p.records = append(p.records, packetview.FragmentRecord{
		Data: o.data, Capture: o.record.Capture, LinkType: o.record.LinkType,
		PhysicalOrdinal: o.record.PhysicalOrdinal, TimestampKnown: !o.record.Context.TimestampMissing,
	})
}
func (p *pendingFragmentOriginals) release() {
	if p.budget == nil {
		return
	}
	p.budget.mu.Lock()
	p.budget.used -= p.charge
	p.budget.mu.Unlock()
	*p = pendingFragmentOriginals{}
}

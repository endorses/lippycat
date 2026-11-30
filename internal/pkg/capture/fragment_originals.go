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
			if s, ok := v.(fragmentOriginalStamp); ok {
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

// A single pass reservation covers both address families and every scope.
// The encoded destination and the immutable reader frame are both budgeted
// before admission, including during the completion copy. The ordered source
// hands off one finished group before it reads another logical packet.
type fragmentOriginalBudget struct {
	mu          sync.Mutex
	limit, used int
}
type pendingFragmentOriginals struct {
	budget  *fragmentOriginalBudget
	charge  int
	records []packetview.FragmentRecord
}

func (o *fragmentObservation) physical() bool { return o != nil && o.budget != nil }
func (o *fragmentObservation) reserve() bool {
	if !o.physical() {
		return true
	}
	// The directory doubles by explicit allocation. Three descriptor slots
	// per live record cover old and new storage during a growth operation.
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

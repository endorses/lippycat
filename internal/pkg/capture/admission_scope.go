package capture

import (
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
)

// FilterScopeProvider optionally partitions capture-side reassembly and decap
// state consistently with the attached filter's observation domains.
type FilterScopeProvider interface{ CaptureScope(string) uint32 }

type captureDomainState struct {
	ipv4      *IPv4Defragmenter
	ipv6      *IPv6Defragmenter
	esp       *ttlCache[espAssociationKey, layers.IPProtocol]
	fragments *ttlCache[espFragmentKey, ipv6FragInfo]
	espBudget *espContextBudget
}

// All live domains share these expiry clocks, independently of their fragment keys.
func (s *captureDomainState) sweepFragments(now time.Time) int {
	s.ipv6.AdvanceTime(now)
	return s.ipv4.expireAt(now)
}

func captureScope(installer FilterInstaller, name string) uint32 {
	if provider, ok := installer.(FilterScopeProvider); ok {
		return provider.CaptureScope(name)
	}
	return 0
}

const maxESPContextEntries = 4096

func newESPContextBudget() *espContextBudget {
	return &espContextBudget{limit: maxESPContextEntries}
}

func newESPCaches(now func() time.Time, budget *espContextBudget) (*ttlCache[espAssociationKey, layers.IPProtocol], *ttlCache[espFragmentKey, ipv6FragInfo]) {
	return newTTLCacheWithClock[espAssociationKey, layers.IPProtocol](5*time.Minute, now, budget),
		newTTLCacheWithClock[espFragmentKey, ipv6FragInfo](30*time.Second, now, budget)
}

func newCaptureDomainStates(ifaces []pcaptypes.PcapInterface, installer FilterInstaller, base4 *IPv4Defragmenter, base6 *IPv6Defragmenter, now func() time.Time) map[uint32]*captureDomainState {
	budget := newESPContextBudget()
	esp, fragments := newESPCaches(now, budget)
	states := map[uint32]*captureDomainState{0: {ipv4: base4, ipv6: base6, esp: esp, fragments: fragments, espBudget: budget}}
	if installer == nil {
		return states
	}
	for _, iface := range ifaces {
		if iface == nil {
			continue
		}
		domain := captureScope(installer, iface.Name())
		if states[domain] == nil {
			esp, fragments := newESPCaches(now, budget)
			states[domain] = &captureDomainState{
				ipv4: base4.NewScope(), ipv6: base6.NewScope(), esp: esp, fragments: fragments, espBudget: budget,
			}
		}
	}
	return states
}

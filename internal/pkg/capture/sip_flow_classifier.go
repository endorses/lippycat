package capture

import (
	"bytes"
	"container/heap"
	"slices"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	tcpSIPFlowIdleTimeout = 2 * time.Minute
	tcpSIPFlowMaxEntries  = 4096
)

var sipStartPrefixes = [][]byte{
	[]byte("ACK "), []byte("BYE "), []byte("CANCEL "), []byte("INFO "),
	[]byte("INVITE "), []byte("MESSAGE "), []byte("NOTIFY "), []byte("OPTIONS "),
	[]byte("PRACK "), []byte("PUBLISH "), []byte("REFER "), []byte("REGISTER "),
	[]byte("SUBSCRIBE "), []byte("UPDATE "), []byte("SIP/2.0 "),
}

type tcpSIPEndpoint struct {
	address [16]byte
	port    uint16
	ipv6    bool
}

type tcpSIPFlowKey struct {
	scope, prefix              observationscope.Scope
	legacyFile                 bool
	inputPath                  string
	inputIndex, inputInterface uint32
	first                      tcpSIPEndpoint
	second                     tcpSIPEndpoint
}

type tcpSIPFlowState struct {
	key       tcpSIPFlowKey
	lastSeen  time.Time
	insertion uint64
	index     int
}

type tcpSIPFlowHeap []*tcpSIPFlowState

func (h tcpSIPFlowHeap) Len() int { return len(h) }
func (h tcpSIPFlowHeap) Less(i, j int) bool {
	if h[i].lastSeen.Equal(h[j].lastSeen) {
		return h[i].insertion < h[j].insertion
	}
	return h[i].lastSeen.Before(h[j].lastSeen)
}
func (h tcpSIPFlowHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i]; h[i].index = i; h[j].index = j }
func (h *tcpSIPFlowHeap) Push(x any) {
	state := x.(*tcpSIPFlowState)
	state.index = len(*h)
	*h = append(*h, state)
}
func (h *tcpSIPFlowHeap) Pop() any {
	old := *h
	state := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	state.index = -1
	return state
}

// tcpSIPFlowClassifier retains only promoted scheduling hints. It examines
// packet-local bytes, never concatenates payloads or reconstructs applications.
// One owner bounds all scoped bidirectional promotions together.
type tcpSIPFlowClassifier struct {
	mu          sync.Mutex
	flows       map[tcpSIPFlowKey]*tcpSIPFlowState
	activity    tcpSIPFlowHeap
	idleTimeout time.Duration
	maxEntries  int
	config      SIPPriorityConfig
	highWater   time.Time
	insertion   uint64
	stats       SIPFlowClassifierStats
}

// SIPFlowClassifierStats contains cumulative, monotonic classification events.
// ClassifiedSegments counts segments protected because their flow was already
// promoted; Promotions counts newly recognized flows.
type SIPFlowClassifierStats struct {
	Promotions         uint64
	ClassifiedSegments uint64
	IdleExpirations    uint64
	CapacityEvictions  uint64
	ConnectionCloses   uint64
}

func newTCPSIPFlowClassifier() *tcpSIPFlowClassifier {
	// The zero config is valid by construction.
	return newResolvedTCPSIPFlowClassifier(SIPPriorityConfig{PromotionMaxFlows: tcpSIPFlowMaxEntries, PromotionIdleTimeout: tcpSIPFlowIdleTimeout, CleartextPorts: []uint16{5060}})
}

func newTCPSIPFlowClassifierWithConfig(config SIPPriorityConfig) (*tcpSIPFlowClassifier, error) {
	resolved, err := config.Resolve()
	if err != nil {
		return nil, err
	}
	return newResolvedTCPSIPFlowClassifier(resolved), nil
}

func newResolvedTCPSIPFlowClassifier(config SIPPriorityConfig) *tcpSIPFlowClassifier {
	return &tcpSIPFlowClassifier{flows: make(map[tcpSIPFlowKey]*tcpSIPFlowState), idleTimeout: config.PromotionIdleTimeout, maxEntries: config.PromotionMaxFlows, config: config}
}

func (c *tcpSIPFlowClassifier) classify(network gopacket.NetworkLayer, tcp *layers.TCP, now time.Time) bool {
	return c.classifyScoped(observationscope.Scope{}, network, tcp, now)
}

func (c *tcpSIPFlowClassifier) classifyScoped(scope observationscope.Scope, network gopacket.NetworkLayer, tcp *layers.TCP, now time.Time) bool {
	if tcp == nil {
		return false
	}
	key, _, ok := makeScopedTCPSIPFlowKey(scope, network, tcp)
	return c.classifyKey(key, ok, tcp, now)
}

func (c *tcpSIPFlowClassifier) classifyPacket(info PacketInfo, now time.Time) bool {
	if info.Packet == nil {
		return false
	}
	tcp, ok := info.Packet.TransportLayer().(*layers.TCP)
	if !ok || tcp == nil {
		return false
	}
	key, _, valid := makePacketTCPSIPFlowKey(info, tcp)
	return c.classifyKey(key, valid, tcp, now)
}

func (c *tcpSIPFlowClassifier) classifyKey(key tcpSIPFlowKey, valid bool, tcp *layers.TCP, now time.Time) bool {
	payload := tcp.LayerPayload()
	c.mu.Lock()
	defer c.mu.Unlock()
	now = c.advance(now)
	if !valid {
		return c.qualifies(tcp, payload)
	}
	state := c.flows[key]
	// Only an opening SYN invalidates an existing tuple incarnation. A reverse
	// SYN-ACK can follow a payload-bearing SYN or an observed SIP start.
	if tcp.SYN && !tcp.ACK && state != nil {
		c.remove(state)
		state = nil
	}
	isSIP := false
	if state != nil {
		// Existing connection controls keep their scheduling protection without
		// extending the payload activity deadline.
		isSIP = true
		c.stats.ClassifiedSegments++
		if len(payload) > 0 {
			state.lastSeen = now
			heap.Fix(&c.activity, state.index)
		}
	} else if c.qualifies(tcp, payload) {
		isSIP = true
		c.stats.Promotions++
		if !tcp.FIN && !tcp.RST {
			if len(c.flows) >= c.maxEntries {
				c.remove(c.activity[0])
				c.stats.CapacityEvictions++
			}
			c.insertion++
			state = &tcpSIPFlowState{key: key, lastSeen: now, insertion: c.insertion}
			c.flows[key] = state
			heap.Push(&c.activity, state)
		}
	}
	if tcp.FIN || tcp.RST {
		if state != nil {
			c.stats.ConnectionCloses++
			c.remove(state)
		}
	}
	return isSIP
}

func (c *tcpSIPFlowClassifier) qualifies(tcp *layers.TCP, payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	if mightBeSIP(payload) {
		return true
	}
	if c.config.PartialPrefixHints && couldStartSIP(payload) {
		return true
	}
	return c.portHint(uint16(tcp.SrcPort), uint16(tcp.DstPort))
}

// classifyUDP uses packet-local evidence only; UDP never creates a TCP
// promotion or uses the optional TCP partial-prefix hint.
func (c *tcpSIPFlowClassifier) classifyUDP(udp *layers.UDP) bool {
	if udp == nil || len(udp.LayerPayload()) == 0 {
		return false
	}
	return mightBeSIP(udp.LayerPayload()) || c.portHint(uint16(udp.SrcPort), uint16(udp.DstPort))
}

func (c *tcpSIPFlowClassifier) portHint(source, destination uint16) bool {
	return c.config.PortHints && (slices.Contains(c.config.CleartextPorts, source) || slices.Contains(c.config.CleartextPorts, destination))
}

func (c *tcpSIPFlowClassifier) remove(state *tcpSIPFlowState) {
	delete(c.flows, state.key)
	heap.Remove(&c.activity, state.index)
}

func (c *tcpSIPFlowClassifier) advance(now time.Time) time.Time {
	if now.After(c.highWater) {
		c.highWater = now
	}
	for len(c.activity) > 0 && !c.activity[0].lastSeen.Add(c.idleTimeout).After(c.highWater) {
		c.remove(c.activity[0])
		c.stats.IdleExpirations++
	}
	return c.highWater
}

func (c *tcpSIPFlowClassifier) advanceTime(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advance(now)
}

func (c *tcpSIPFlowClassifier) snapshot(now time.Time) (SIPFlowClassifierStats, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advance(now)
	return c.stats, len(c.flows)
}

// snapshotCurrent observes state without advancing the owner's capture clock.
func (c *tcpSIPFlowClassifier) snapshotCurrent() (SIPFlowClassifierStats, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats, len(c.flows)
}

func (c *tcpSIPFlowClassifier) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.flows)
	clear(c.activity)
	c.activity = nil
}

func couldStartSIP(prefix []byte) bool {
	for _, candidate := range sipStartPrefixes {
		if bytes.HasPrefix(candidate, prefix) || bytes.HasPrefix(prefix, candidate) {
			return true
		}
	}
	return false
}

func packetSchedulingScope(info PacketInfo) observationscope.Scope {
	if info.ObservationScope.Available() {
		return info.ObservationScope
	}
	return PacketObservationScope(info.Packet)
}

func makePacketTCPSIPFlowKey(info PacketInfo, tcp *layers.TCP) (tcpSIPFlowKey, int, bool) {
	if info.Packet == nil {
		return tcpSIPFlowKey{}, 0, false
	}
	scope := PacketObservationScope(info.Packet)
	if info.ObservationScope.Available() {
		if scope.Available() && scope != info.ObservationScope {
			return tcpSIPFlowKey{}, 0, false
		}
		scope = info.ObservationScope
	}
	prefix, network, ok := espPacketPrefix(info.Packet, tcp)
	if !ok {
		return tcpSIPFlowKey{}, 0, false
	}
	prefix, ok = sipSchedulingPrefix(info, prefix)
	if !ok || (info.NativeEncapsulationScope.Available() && info.NativeEncapsulationScope != prefix) {
		return tcpSIPFlowKey{}, 0, false
	}
	file := info.SourcePath != "" || info.Provenance != nil
	if _, shared := scope.ObservationDomain(); !file && scope.InputFile() == "" && !shared {
		index := CaptureInterfaceIndex(info.Packet)
		knownIndex, known := scope.InterfaceIndex()
		if known && index != 0 && knownIndex != index {
			return tcpSIPFlowKey{}, 0, false
		}
		if (scope.InterfaceName() == "" && info.Interface != "") || (!known && index != 0) {
			facts := scope.Facts()
			if facts.InterfaceName == "" {
				facts.InterfaceName = info.Interface
			}
			if !known && index != 0 {
				facts.InterfaceIndex, facts.InterfaceIndexKnown = index, true
			}
			var err error
			scope, err = observationscope.New(facts)
			if err != nil {
				return tcpSIPFlowKey{}, 0, false
			}
		}
	}
	key, direction, ok := makeScopedTCPSIPFlowKey(scope, network, tcp)
	if !ok {
		return key, direction, false
	}
	key.prefix = prefix
	if file {
		key.legacyFile = true
		key.inputPath = info.SourcePath
		key.inputIndex = info.SourceIndex
		key.inputInterface = info.SourceInterfaceID
	}
	return key, direction, true
}

// A restored single-frame view may retain its original without the stripped
// path stamp. Prove the path against the effective bytes before reusing a TCP
// promotion or its regular-lane predecessor.
func sipSchedulingPrefix(info PacketInfo, visible observationscope.Scope) (observationscope.Scope, bool) {
	stamped := HasPacketEncapsulationStamp(info.Packet)
	original := info.OriginalRecord()
	if original == nil {
		if info.Provenance != nil && (info.Provenance.ViewRecipe != nil || (info.Provenance.Derived && !stamped)) {
			return observationscope.Scope{}, false
		}
		return visible, true
	}
	recipe := original.Recipe()
	if other := OriginalRecordForPacket(info.Packet); other != nil && other != original {
		otherRecipe := other.Recipe()
		if other.LinkType() != original.LinkType() || otherRecipe.Version != recipe.Version || !slices.Equal(otherRecipe.Steps, recipe.Steps) || !bytes.Equal(other.Data(), original.Data()) {
			return observationscope.Scope{}, false
		}
	}
	if info.Provenance != nil && info.Provenance.ViewRecipe != nil {
		claimed := info.Provenance.ViewRecipe
		if claimed.Version != recipe.Version || !slices.Equal(claimed.Steps, recipe.Steps) {
			return observationscope.Scope{}, false
		}
	}
	if len(recipe.Steps) == 0 && !stamped {
		// Plain original-backed TCP frames already expose the entire path.
		return visible, original.LinkType() == info.LinkType && bytes.Equal(original.Data(), info.Packet.Data()) && (info.Provenance == nil || !info.Provenance.Derived)
	}
	view, err := packetview.Apply(original.Data(), original.LinkType(), recipe)
	if err != nil || view.Status != packetview.Terminal || view.LinkType != info.LinkType || !bytes.Equal(view.Packet.Data(), info.Packet.Data()) {
		return observationscope.Scope{}, false
	}
	full, known := OriginalPacketEncapsulation(original)
	return full, known && (!stamped || visible == full)
}

func makeScopedTCPSIPFlowKey(scope observationscope.Scope, network gopacket.NetworkLayer, tcp *layers.TCP) (tcpSIPFlowKey, int, bool) {
	key, direction, ok := makeTCPSIPFlowKey(network, tcp)
	if !ok {
		return key, direction, false
	}
	// Only an explicit observation domain groups physical mirror interfaces.
	if _, shared := scope.ObservationDomain(); shared {
		facts := scope.Facts()
		facts.InterfaceName = ""
		facts.InterfaceIndex = 0
		facts.InterfaceIndexKnown = false
		var err error
		scope, err = observationscope.New(facts)
		if err != nil {
			return tcpSIPFlowKey{}, 0, false
		}
	}
	key.scope = scope
	return key, direction, true
}

func makeTCPSIPFlowKey(network gopacket.NetworkLayer, tcp *layers.TCP) (tcpSIPFlowKey, int, bool) {
	if tcp == nil {
		return tcpSIPFlowKey{}, 0, false
	}
	var source, destination tcpSIPEndpoint
	switch ip := network.(type) {
	case *layers.IPv4:
		if ip == nil || ip.SrcIP.To4() == nil || ip.DstIP.To4() == nil {
			return tcpSIPFlowKey{}, 0, false
		}
		copy(source.address[12:], ip.SrcIP.To4())
		copy(destination.address[12:], ip.DstIP.To4())
	case *layers.IPv6:
		if ip == nil || ip.SrcIP.To16() == nil || ip.DstIP.To16() == nil {
			return tcpSIPFlowKey{}, 0, false
		}
		copy(source.address[:], ip.SrcIP.To16())
		copy(destination.address[:], ip.DstIP.To16())
		source.ipv6, destination.ipv6 = true, true
	default:
		return tcpSIPFlowKey{}, 0, false
	}
	source.port, destination.port = uint16(tcp.SrcPort), uint16(tcp.DstPort)
	if endpointLess(destination, source) {
		return tcpSIPFlowKey{first: destination, second: source}, 1, true
	}
	return tcpSIPFlowKey{first: source, second: destination}, 0, true
}

func endpointLess(a, b tcpSIPEndpoint) bool {
	if a.ipv6 != b.ipv6 {
		return !a.ipv6
	}
	if comparison := bytes.Compare(a.address[:], b.address[:]); comparison != 0 {
		return comparison < 0
	}
	return a.port < b.port
}

package capture

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/radius"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/spf13/viper"
)

type PacketInfo struct {
	// PreparedUDPFragments is supplied only by the checked finite receiver.
	PreparedUDPFragments *VerifiedUDPFragments `json:"-" yaml:"-"`

	forwardingPayload       *payloadbudget.Lease
	finiteForwardingPayload *finiteForwardingLease

	// SelectionRevalidationOpaque suppresses deliberate-selection diagnostics
	// when a local callback can fail opaque authority validation. It grants no
	// selection authority and is never transported.
	SelectionRevalidationOpaque bool `json:"-" yaml:"-"`

	LiveUDPConnFragments *packetview.FragmentOriginals `json:"-" yaml:"-"` // Local analysis only, never packet output.
	FragmentOriginals    *packetview.FragmentOriginals `json:"-" yaml:"-"` // Local physical contributors to a reassembled datagram.
	TCPOriginals         []*packetview.OriginalRecord  `json:"-" yaml:"-"` // Physical contributors owned by the message result.
	TCPOriginalOrdinals  []uint64                      `json:"-" yaml:"-"` // Physical ordinals parallel to TCPOriginals.
	Original             *OriginalRecord               // Physical nonfragment capture; Packet/LinkType remain analysis view.

	// Fragment membership is parallel to TCP originals when supplied.
	TCPOriginalFragmentCompletions []packetview.TCPFragmentCompletion `json:"-" yaml:"-"`
	// ObservationScope retains supplied local capture identity. It grants no
	// selection authority and does not change correlation domains on its own.
	ObservationTime      time.Time // Replay pass high-water at this record, distinct from physical time.
	ObservationTimeKnown bool
	ObservationScope     observationscope.Scope
	// NativeEncapsulationScope carries a checked prefix through local derived views.
	NativeEncapsulationScope observationscope.Scope `json:"-"`
	inputPayload             *inputPayloadLease     // input-only ownership, stripped at merged handoff
	queuedTCP                *queuedTCPFlow         // internal regular-lane ordering marker
	drainBarrier             *packetDrainBarrier    // internal consumer-acknowledged control marker
	RADIUS                   *radius.Observation
	Provenance               *offline.PacketProvenance // Immutable normalized-byte locator; nil on legacy/live paths.
	LinkType                 layers.LinkType
	Packet                   gopacket.Packet
	Interface                string // Display name of the interface or offline input.
	SourcePath               string // Exact offline input path; empty for live capture.
	SourceIndex              uint32 // Zero-based offline input argument index.
	SourceSequence           uint64 // Zero-based logical packet position within that input.
	SourceInterfaceID        uint32 // PCAPNG interface domain; zero for classic PCAP.
}

// ipv6FragInfo holds transport-layer information extracted from the first IPv6 fragment.
// It is used to synthesise a complete transport header for non-first fragments, which
// carry only the raw continuation bytes of the original datagram.
type ipv6FragInfo struct {
	spi        uint32 // Supplied by the validated initial fragment, never continuation bytes.
	innerProto layers.IPProtocol
	srcPort    uint16
	dstPort    uint16
}

// The standalone packet helpers share legacy ESP context. Capture sessions
// allocate their own caches for validated SPI and initial fragment evidence.
var espNullSPICache, ipv6FragIDCache = newESPCaches(time.Now, newESPContextBudget())

// espNullConfig caches the --esp-null and --esp-icv-size configuration.
// Initialized once on first use via sync.Once to avoid per-packet Viper reads.
var (
	espNullConfigOnce sync.Once
	espNullEnabled    bool // true when --esp-null flag is set
	espHeuristicOn    bool // true when --esp-heuristic flag is set
	espFixedICVSize   int  // -1 = auto-detect, >=0 = fixed ICV size in bytes
)

// getESPNullConfig returns the cached ESP-NULL configuration, initializing it
// from Viper on first call. This avoids per-packet Viper reads.
func getESPNullConfig() (enabled bool, icvSize int) {
	espNullConfigOnce.Do(func() {
		espNullEnabled = viper.GetBool("esp_null")
		espHeuristicOn = viper.GetBool("esp_heuristic")
		if viper.IsSet("esp_icv_size") {
			espFixedICVSize = viper.GetInt("esp_icv_size")
		} else {
			espFixedICVSize = -1 // auto-detect
		}
		// Validate ICV size.
		validICVSizes := map[int]bool{-1: true, 0: true, 8: true, 12: true, 16: true}
		if !validICVSizes[espFixedICVSize] {
			logger.Error("Invalid --esp-icv-size value, using auto-detect",
				"value", espFixedICVSize,
				"valid", "0, 8, 12, 16 (or -1 for auto)")
			espFixedICVSize = -1
		}
		// Warn if --esp-icv-size is set without --esp-null.
		if !espNullEnabled && espFixedICVSize >= 0 {
			logger.Warn("--esp-icv-size has no effect without --esp-null")
		}
		switch {
		case espNullEnabled:
			logger.Info("ESP-NULL explicit mode enabled", "icv_size", espFixedICVSize)
		case espHeuristicOn:
			logger.Info("ESP-NULL heuristic mode enabled")
		}
	})
	return espNullEnabled, espFixedICVSize
}

// ESPDecapEnabled reports whether ESP decapsulation should run at all. ESP
// rewriting is opt-in: --esp-null (trailer/SPI validation) or --esp-heuristic
// (content sniffing). Without either, ESP packets are left untouched.
func ESPDecapEnabled() bool {
	getESPNullConfig()
	return espNullEnabled || espHeuristicOn
}

// ResetESPConfigCache forces the ESP configuration to be re-read from Viper.
// Only needed when the flags change after first use (tests).
func ResetESPConfigCache() {
	espNullConfigOnce = sync.Once{}
}

type PacketBuffer struct {
	ownerEpoch        string // immutable diagnostic identity for this queue owner
	forwardingPayload *payloadbudget.Pool
	finiteForwarding  *finiteForwardingGate

	inputPayload      *inputPayloadPool
	ch                chan PacketInfo
	sipCh             chan PacketInfo // High-priority channel for SIP packets
	mergedCh          chan PacketInfo // Merged output channel (prioritizes SIP)
	drainRequests     chan *packetDrainBarrier
	consumerMu        sync.Mutex // initial discard reservation versus first Receive exposure
	consumerClaimed   bool       // guarded by consumerMu; channel ownership is permanent
	ctx               context.Context
	cancel            context.CancelFunc
	retired           int64 // abandoned owned PacketInfo products, before selection
	dropped           int64
	countersSaturated uint32
	sipDropped        int64
	sipDemoted        int64
	sipOrdered        int64
	tcpEnqueueGate    packetAdmissionGate // serialize lane selection and insertion across senders
	tcpOrderMu        sync.Mutex
	tcpRegular        map[tcpSIPFlowKey]*queuedTCPFlow
	// sipClassified counts packets routed as recognized SIP, including UDP starts
	// and every TCP segment protected by stateful flow classification.
	sipClassified int64
	bufferSize    int
	resolved      ResolvedPacketBufferConfig
	overflowGate  *overflowSummaryGate
	inputStopped  atomic.Bool    // terminal admission fence; independent of joined input closure
	closed        int32          // atomic flag: 0 = open, 1 = closed
	sendersMu     sync.Mutex     // protects closed-check-and-add sequence to prevent race with Wait()
	sendersWg     sync.WaitGroup // tracks active Send() operations to prevent race on channel close
	mergerWg      sync.WaitGroup // tracks merger goroutine
	pauseFn       func() bool    // optional: if set and returns true, Send skips packet (for TUI pause)
	pauseMu       sync.RWMutex   // protects pauseFn
	heartbeatFn   func() []any   // optional bounded fields appended to capture heartbeats
	heartbeatMu   sync.RWMutex   // protects heartbeatFn
	sipFlows      *tcpSIPFlowClassifier
	now           func() time.Time
}

// SetHeartbeatFieldsProvider installs a callback for bounded, source-specific
// telemetry appended to the periodic capture heartbeat.
func (pb *PacketBuffer) SetHeartbeatFieldsProvider(provider func() []any) {
	pb.heartbeatMu.Lock()
	defer pb.heartbeatMu.Unlock()
	pb.heartbeatFn = provider
}

func (pb *PacketBuffer) heartbeatFields() []any {
	pb.heartbeatMu.RLock()
	provider := pb.heartbeatFn
	pb.heartbeatMu.RUnlock()
	if provider == nil {
		return nil
	}
	return provider()
}

type packetLanes struct {
	regular, sip, output chan PacketInfo
}

// PreparedPacketLanes holds channel storage without starting a capture or merger.
// Pass it to one checked packet buffer constructor with the same capacities.
type PreparedPacketLanes struct {
	mu    sync.Mutex
	lanes packetLanes
}

func PreparePacketLanes(config PacketBufferConfig) (*PreparedPacketLanes, error) {
	resolved, err := ResolvePacketBufferConfig(config)
	if err != nil {
		return nil, err
	}
	lanes, err := allocatePacketLanes(resolved)
	if err != nil {
		return nil, err
	}
	return &PreparedPacketLanes{lanes: lanes}, nil
}

func allocatePacketLanes(config ResolvedPacketBufferConfig) (packetLanes, error) {
	regular, err := makePacketLane("buffer_size", config.RegularCapacity)
	if err != nil {
		return packetLanes{}, err
	}
	sip, err := makePacketLane("sip_buffer_size", config.SIPCapacity)
	if err != nil {
		return packetLanes{}, err
	}
	output, err := makePacketLane("packet_buffer_output_size", config.OutputCapacity)
	if err != nil {
		return packetLanes{}, err
	}
	return packetLanes{regular: regular, sip: sip, output: output}, nil
}

func makePacketLane(field string, capacity int) (lane chan PacketInfo, err error) {
	// The runtime can refuse a channel even when its byte count fits in an int.
	defer func() {
		if cause := recover(); cause != nil {
			err = fmt.Errorf("%s: cannot create packet channel with capacity %d: %v", field, capacity, cause)
		}
	}()
	return make(chan PacketInfo, capacity), nil
}

func (p *PreparedPacketLanes) take(config ResolvedPacketBufferConfig) (packetLanes, error) {
	if p == nil {
		return allocatePacketLanes(config)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	lanes := p.lanes
	if lanes.regular == nil {
		return packetLanes{}, errors.New("prepared packet lanes already consumed")
	}
	if cap(lanes.regular) != config.RegularCapacity || cap(lanes.sip) != config.SIPCapacity || cap(lanes.output) != config.OutputCapacity {
		return packetLanes{}, errors.New("prepared packet lane capacities differ from configuration")
	}
	p.lanes = packetLanes{}
	return lanes, nil
}

func NewPacketBuffer(ctx context.Context, bufferSize int) *PacketBuffer {
	pb, err := NewPacketBufferWithConfig(ctx, PacketBufferConfig{RegularCapacity: bufferSize})
	if err != nil {
		// Preserve the legacy constructor's panic for negative channel sizes while
		// production configuration uses the error-returning constructor.
		panic(err)
	}
	return pb
}

// NewPacketBufferWithConfig validates and resolves all lane capacities before
// starting the merger goroutine.
func NewPacketBufferWithConfig(ctx context.Context, config PacketBufferConfig) (*PacketBuffer, error) {
	return newPacketBufferWithRuntime(ctx, config, defaultOverflowSummaryInterval, time.Now, nil)
}

func newPacketBufferWithRuntime(ctx context.Context, config PacketBufferConfig, summaryInterval time.Duration, now func() time.Time, emit func(overflowSummary)) (*PacketBuffer, error) {
	resolved, err := ResolvePacketBufferConfig(config)
	if err != nil {
		return nil, err
	}
	sipFlows, err := newTCPSIPFlowClassifierWithConfig(config.SIPPriority)
	if err != nil {
		return nil, err
	}
	lanes, err := config.PreparedLanes.take(resolved)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	observationNow := config.LiveObservationNow
	if observationNow == nil {
		observationNow = now
	}
	ctx, cancel := context.WithCancel(ctx)
	pb := &PacketBuffer{
		ownerEpoch:        rand.Text(),
		inputPayload:      newInputPayloadPool(resolved.InputPayloadBytes),
		forwardingPayload: config.ForwardingPayloadPool,
		ch:                lanes.regular,
		sipCh:             lanes.sip,
		mergedCh:          lanes.output,
		drainRequests:     make(chan *packetDrainBarrier),
		ctx:               ctx,
		cancel:            cancel,
		bufferSize:        resolved.RegularCapacity,
		resolved:          resolved,
		closed:            0,
		sipFlows:          sipFlows,
		now:               observationNow,
	}
	if config.FiniteForwardingBackpressure && config.ForwardingPayloadPool != nil {
		pb.finiteForwarding = &finiteForwardingGate{pressure: make(chan struct{}, 1)}
	}
	pb.overflowGate = newOverflowSummaryGate(summaryInterval, now, emit)

	// Start the merger goroutine, which provides preferential SIP service.
	pb.mergerWg.Add(1)
	go pb.mergeChannels()
	logger.Info("Packet buffer capacities resolved",
		"regular_capacity", resolved.RegularCapacity,
		"sip_capacity", resolved.SIPCapacity,
		"output_capacity", resolved.OutputCapacity,
		"aggregate_capacity", resolved.RegularCapacity+resolved.SIPCapacity+resolved.OutputCapacity,
		"input_payload_limit_bytes", resolved.InputPayloadBytes,
		"regular_input_payload_limit_bytes", resolved.RegularPayloadBytes,
		"payload_scope", "input admission, lanes and merger in-flight; excludes output and collectors")

	return pb, nil
}

// mergeChannels reads from both input lanes with preferential SIP service. Go
// select does not provide strict global ordering between ready lanes.
func (pb *PacketBuffer) mergeChannels() {
	defer pb.mergerWg.Done()
	defer close(pb.mergedCh)
	defer pb.releaseAbandonedInputPayloads()

	for {
		// Control requests use the same merger as both input lanes. Admission is
		// held by Drain until this merger has placed its marker after old input.
		select {
		case barrier := <-pb.drainRequests:
			if !pb.emitDrainBarrier(barrier) {
				return
			}
			continue
		default:
		}
		// Preferential probe: check the SIP lane before the shared select.
		select {
		case pkt, ok := <-pb.sipCh:
			if !ok {
				// SIP channel closed, drain main channel
				pb.drainMainChannel()
				return
			}
			if !pb.emitPacket(pkt) {
				return
			}
		default:
			// No SIP packet was immediately available; check both lanes.
			select {
			case barrier := <-pb.drainRequests:
				if !pb.emitDrainBarrier(barrier) {
					return
				}
			case pkt, ok := <-pb.sipCh:
				if !ok {
					pb.drainMainChannel()
					return
				}
				if !pb.emitPacket(pkt) {
					return
				}
			case pkt, ok := <-pb.ch:
				if !ok {
					// Main channel closed, drain SIP channel
					pb.drainSIPChannel()
					return
				}
				if !pb.emitPacket(pkt) {
					return
				}
			case <-pb.ctx.Done():
				return
			}
		}
	}
}

// drainMainChannel drains remaining packets from main channel after SIP channel closes
func (pb *PacketBuffer) drainMainChannel() {
	for {
		select {
		case pkt, ok := <-pb.ch:
			if !ok {
				return
			}
			if !pb.emitPacket(pkt) {
				return
			}
		case <-pb.ctx.Done():
			return
		}
	}
}

// drainSIPChannel drains remaining packets from SIP channel after main channel closes
func (pb *PacketBuffer) drainSIPChannel() {
	for {
		select {
		case pkt, ok := <-pb.sipCh:
			if !ok {
				return
			}
			if !pb.emitPacket(pkt) {
				return
			}
		case <-pb.ctx.Done():
			return
		}
	}
}

// SetPauseFn sets an optional pause check function.
// If set and returns true, Send() will skip packets (drop them silently).
// This is used by the TUI to pause packet capture without stopping the capture source.
func (pb *PacketBuffer) SetPauseFn(fn func() bool) {
	pb.pauseMu.Lock()
	defer pb.pauseMu.Unlock()
	pb.pauseFn = fn
}

func (pb *PacketBuffer) Send(pkt PacketInfo) (accepted bool) {
	// Refused new calls never enter a potentially blocking pause hook.
	if pb.sendUnavailable(context.Background()) != nil {
		return false
	}
	// Fast path: check pause state first (skip packet if paused)
	pb.pauseMu.RLock()
	pauseFn := pb.pauseFn
	pb.pauseMu.RUnlock()
	if pauseFn != nil && pauseFn() {
		return false // Paused - drop packet silently
	}

	// Fast path: check if already closed (no lock needed for read)
	if pb.inputStopped.Load() || atomic.LoadInt32(&pb.closed) == 1 {
		return false
	}

	// Use mutex to ensure closed-check-and-add is atomic with respect to Close()
	// This prevents the race between Add() and Wait() on sendersWg
	pb.sendersMu.Lock()
	if pb.inputStopped.Load() || atomic.LoadInt32(&pb.closed) == 1 {
		pb.sendersMu.Unlock()
		return false
	}
	pb.sendersWg.Add(1)
	pb.sendersMu.Unlock()

	defer pb.sendersWg.Done()
	if err := pb.lockEnqueue(context.Background()); err != nil {
		return false
	}
	defer pb.tcpEnqueueGate.unlock()

	// Check context cancellation first with higher priority
	select {
	case <-pb.ctx.Done():
		return false
	default:
	}

	// Fast SIP detection - route SIP to priority channel
	isSIP := pb.isSIPPacketInfo(pkt)
	var reserveErr error
	pkt, reserveErr = pb.reserveLiveInput(pkt, false)
	if reserveErr != nil {
		pkt.ReleaseForwardingPayload()
		if pb.sendUnavailable(context.Background()) == nil {
			if isSIP {
				pb.incrementCounter(&pb.sipClassified)
				pb.incrementCounter(&pb.sipDropped)
			} else {
				pb.incrementCounter(&pb.dropped)
			}
			pb.reportBufferPressure(false)
		}
		return false
	}
	defer func() {
		if !accepted {
			pkt.releaseInputPayload()
			pkt.ReleaseForwardingPayload()
		}
	}()

	if isSIP {
		pb.incrementCounter(&pb.sipClassified)
		if pb.hasRegularTCPPredecessor(pkt) {
			if pb.enqueueLiveRegular(&pkt) {
				pb.incrementCounter(&pb.sipOrdered)
				return true
			}
			if pb.sendUnavailable(context.Background()) != nil {
				return false
			}
			pb.incrementCounter(&pb.sipDropped)
			pb.reportBufferPressure(false)
			return false
		}
		// Try SIP priority channel first
		select {
		case pb.sipCh <- pkt:
			return true
		case <-pb.tcpEnqueueGate.stopped:
			return false
		case <-pb.ctx.Done():
			return false
		default:
			// The priority lane is full; try the regular lane as fallback.
			if pb.enqueueLiveRegular(&pkt) {
				pb.incrementCounter(&pb.sipDemoted)
				pb.reportBufferPressure(false)
				return true
			}
			// Both input lanes are full: this is a final SIP drop.
			if pb.sendUnavailable(context.Background()) != nil {
				return false
			}
			pb.incrementCounter(&pb.sipDropped)
			pb.reportBufferPressure(false)
			return false
		}
	}

	// Regular TCP packets retain tuple order until emitted.
	if pb.enqueueLiveRegular(&pkt) {
		return true
	}
	select {
	case <-pb.ctx.Done():
		return false
	default:
	}
	if pb.sendUnavailable(context.Background()) != nil {
		return false
	}
	pb.incrementCounter(&pb.dropped)
	pb.reportBufferPressure(false)
	return false
}

// SendBlocking sends a packet to the buffer, blocking until there's space.
// Unlike Send(), this will NOT drop packets due to buffer full conditions.
// Use this for offline PCAP reading where all packets MUST be processed.
// Returns false if capture is paused, inputs are closed, or the buffer context is cancelled.
func (pb *PacketBuffer) SendBlocking(pkt PacketInfo) bool {
	return pb.SendBlockingContext(context.Background(), pkt) == nil
}

// isSIPPacket performs fast SIP detection on a packet.
// Checks for common SIP methods and responses in TCP/UDP payload.
func (pb *PacketBuffer) isSIPPacket(pkt gopacket.Packet) bool {
	return pb.isSIPPacketInfo(PacketInfo{Packet: pkt})
}

func (pb *PacketBuffer) liveObservationTime() time.Time {
	if pb.now != nil {
		return pb.now()
	}
	return time.Now()
}

func (pb *PacketBuffer) isSIPPacketInfo(info PacketInfo) bool {
	pkt := info.Packet
	if pkt == nil {
		return false
	}

	scope := packetSchedulingScope(info)
	var t time.Time
	if info.SourcePath != "" || info.Provenance != nil || scope.InputFile() != "" {
		if info.ObservationTimeKnown {
			t = info.ObservationTime
		} else {
			t = pkt.Metadata().Timestamp
		}
	} else {
		t = pb.liveObservationTime()
	}
	switch trans := pkt.TransportLayer().(type) {
	case *layers.TCP:
		return pb.sipFlows.classifyPacket(info, t)
	case *layers.UDP:
		pb.sipFlows.advanceTime(t)
		return pb.sipFlows.classifyUDP(trans)
	default:
		pb.sipFlows.advanceTime(t)
		return false
	}
}

// isSIPBytes performs fast SIP detection using byte comparison.
// Checks for common SIP methods (INVITE, REGISTER, etc.) and responses (SIP/2.0).
func isSIPBytes(payload []byte) bool {
	return mightBeSIP(payload)
}

func (pb *PacketBuffer) Receive() <-chan PacketInfo {
	pb.consumerMu.Lock()
	pb.consumerClaimed = true
	pb.consumerMu.Unlock()
	return pb.mergedCh
}

// Len returns the current number of buffered packets (all channels including merged output)
func (pb *PacketBuffer) Len() int {
	return pb.Snapshot().TotalLength()
}

// Cap returns the capacity of the packet buffer (main channel only)
func (pb *PacketBuffer) Cap() int {
	return cap(pb.ch)
}

// SIPLen returns the current number of buffered SIP packets
func (pb *PacketBuffer) SIPLen() int {
	return len(pb.sipCh)
}

// SIPCap returns the capacity of the SIP priority buffer
func (pb *PacketBuffer) SIPCap() int {
	return cap(pb.sipCh)
}

// GetSIPDropped returns the cumulative number of final SIP drops.
func (pb *PacketBuffer) GetSIPDropped() int64 {
	return atomic.LoadInt64(&pb.sipDropped)
}

// GetSIPDemoted returns the cumulative number of SIP packets admitted to the
// regular lane after the SIP lane rejected them due to capacity.
func (pb *PacketBuffer) GetSIPDemoted() int64 {
	return atomic.LoadInt64(&pb.sipDemoted)
}

// GetSIPDemotions is an alias using the counter's noun form.
func (pb *PacketBuffer) GetSIPDemotions() int64 {
	return pb.GetSIPDemoted()
}

// GetSIPClassified returns the cumulative number of packets routed to the SIP
// priority path. It includes accepted packets and packets later dropped after
// both the priority and fallback lanes were saturated.
func (pb *PacketBuffer) GetSIPClassified() int64 {
	return atomic.LoadInt64(&pb.sipClassified)
}

// GetDropped returns the number of dropped regular packets
func (pb *PacketBuffer) GetDropped() int64 {
	return atomic.LoadInt64(&pb.dropped)
}

// Snapshot samples all lane gauges and cumulative counters once. Channel
// lengths are approximate under concurrent send/receive operations.
func (pb *PacketBuffer) Snapshot() PacketBufferSnapshot {
	snapshot := PacketBufferSnapshot{
		OwnerEpoch:            pb.ownerEpoch,
		RegularLength:         len(pb.ch),
		RegularCapacity:       cap(pb.ch),
		SIPLength:             len(pb.sipCh),
		SIPCapacity:           cap(pb.sipCh),
		OutputLength:          len(pb.mergedCh),
		OutputCapacity:        cap(pb.mergedCh),
		SIPClassified:         atomic.LoadInt64(&pb.sipClassified),
		SIPDemoted:            atomic.LoadInt64(&pb.sipDemoted),
		SIPOrdered:            atomic.LoadInt64(&pb.sipOrdered),
		RetiredPacketProducts: atomic.LoadInt64(&pb.retired),
		RegularDropped:        atomic.LoadInt64(&pb.dropped),
		SIPDropped:            atomic.LoadInt64(&pb.sipDropped),
		CountersSaturated:     atomic.LoadUint32(&pb.countersSaturated) != 0,
	}
	pb.applyInputPayloadSnapshot(&snapshot)
	return snapshot
}

func (pb *PacketBuffer) reportBufferPressure(final bool) {
	if pb.overflowGate != nil {
		pb.overflowGate.report(pb.Snapshot(), final)
	}
}

// GetSIPFlowClassifierStats returns cumulative classifier telemetry and the
// current bounded flow-state cardinality.
func (pb *PacketBuffer) GetSIPFlowClassifierStats() (SIPFlowClassifierStats, int) {
	return pb.sipFlows.snapshotCurrent()
}

func (pb *PacketBuffer) Close() {
	pb.FenceInputs()
	// Use mutex to ensure no Send() can Add() after we set closed and before Wait()
	pb.sendersMu.Lock()
	alreadyClosed := !atomic.CompareAndSwapInt32(&pb.closed, 0, 1)
	if !alreadyClosed {
		pb.tcpEnqueueGate.stop()
	}
	pb.sendersMu.Unlock()
	if !alreadyClosed {
		// First Close() call - do full cleanup
		pb.cancel()

		// Wait for all active Send() operations to complete
		pb.sendersWg.Wait()
		pb.sipFlows.clear()

		// Close both input channels (order matters: close sipCh first to drain priority packets)
		close(pb.sipCh)
		close(pb.ch)
	} else {
		// CloseInputs intentionally leaves the merger alive for graceful draining.
		// Give an active consumer a brief chance to finish, then force cancellation
		// so a saturated output lane cannot make Close hang indefinitely.
		mergerDone := make(chan struct{})
		go func() {
			pb.mergerWg.Wait()
			close(mergerDone)
		}()
		select {
		case <-mergerDone:
		case <-time.After(100 * time.Millisecond):
			pb.cancel()
		}
	}
	pb.reportBufferPressure(true)

	// Always wait for merger goroutine to finish (it will close mergedCh).
	pb.mergerWg.Wait()
	// CloseInputs preserves this child context for draining. Terminal Close
	// must detach it even when the merger had already completed normally.
	pb.cancel()
	pb.releaseAbandonedInputPayloads()
	pb.tcpOrderMu.Lock()
	clear(pb.tcpRegular)
	pb.tcpOrderMu.Unlock()

	// Log drop statistics (only on first close to avoid duplicate logs)
	if !alreadyClosed {
		dropped := atomic.LoadInt64(&pb.dropped)
		sipDropped := atomic.LoadInt64(&pb.sipDropped)
		demoted := atomic.LoadInt64(&pb.sipDemoted)
		if dropped > 0 || sipDropped > 0 || demoted > 0 {
			logger.Info("Packet buffer closed with pressure",
				"regular_dropped", dropped,
				"sip_demoted", demoted,
				"sip_dropped", sipDropped)
		}
	}
}

func (pb *PacketBuffer) IsClosed() bool {
	return atomic.LoadInt32(&pb.closed) == 1
}

// CloseInputs signals that no more packets will be sent to this buffer.
// Unlike Close(), this does NOT cancel the context, allowing the merger
// to drain remaining packets before closing the output channel.
func (pb *PacketBuffer) CloseInputs() {
	pb.FenceInputs()
	pb.sendersMu.Lock()
	if !atomic.CompareAndSwapInt32(&pb.closed, 0, 1) {
		pb.sendersMu.Unlock()
		return
	}
	pb.tcpEnqueueGate.stop()
	pb.sendersMu.Unlock()

	// Wait for all active Send() operations to complete
	pb.sendersWg.Wait()
	pb.sipFlows.clear()

	// Close input channels - merger will drain and close mergedCh
	close(pb.sipCh)
	close(pb.ch)
	pb.reportBufferPressure(true)
}

// CaptureOptions selects transformations for a capture session. Generic capture
// preserves original fragments so validation and packet sinks see captured bytes.
// Dedicated VoIP capture opts into reassembly for SIP messages exceeding the MTU.
type CaptureOptions struct {
	// LivePredicate requires kernel admission on network sources.
	LivePredicate *bpfutil.Predicate
	filePredicate *bpfutil.OfflinePredicate
	// OfflinePredicate supplies independently authored clauses for managed
	// finite capture. The scalar filter argument must be empty when supplied.
	OfflinePredicate *bpfutil.Predicate

	// OnOfflineFragmentDiagnostics observes one terminal physical read-pass summary.
	// It excludes header preflight and prepared replay; see OfflineFragmentObserver.
	OnOfflineFragmentDiagnostics OfflineFragmentObserver
	OfflineReaderLimits          *OfflineReaderLimits
	// OfflinePace optionally waits for effective timestamp gaps in finite source-order replay.
	// The default is unpaced; it never advances a consumer observation clock.
	OfflinePace bool

	// OnOriginalRecord observes each successfully read, nonnil backend record,
	// before cancellation can discard it, transformations, or queue admission.
	// It excludes startup drains, failed reads, reconstruction, and delivery
	// retries. Calls from different sources may run concurrently; it must be
	// thread-safe, nonblocking, and must not wait for capture shutdown.
	OnOriginalRecord func()
	// OnFragmentDiagnostics observes existing fragment owners after successful
	// activation, periodically and once after readers join, before live owner
	// retirement. It is independent of backend kernel-statistics availability and
	// does not replace the full TelemetryCallback. Calls are serialized; the
	// observer must not block or wait for capture shutdown.
	OnFragmentDiagnostics func(FragmentDiagnostics)
	// OnOfflineObservationComplete records the final finite-pass high-water.
	// It runs on the reader before closing handoff. Consumers must only record
	// this value, then apply it after their accepted input drains, before EOF.
	OnOfflineObservationComplete func(time.Time, bool)

	// OnRuntimeError receives the first genuine failure after readiness, before
	// fault logging or fault-induced generation cancellation. Read failures are
	// reported before reader cleanup; cleanup failures follow the failing cleanup
	// operation. It runs without capture handle locks and must not block or wait
	// for capture shutdown.
	OnRuntimeError func(error)

	// SourceNodeID opts into local physical capture provenance. Empty preserves
	// unscoped capture. Each activation gets a new epoch, not a delivery session.
	SourceNodeID string
	// OnCaptureActivation publishes the capture-owned physical epoch after every
	// source is ready and before any source can enqueue packets. A failure prevents
	// activation. Requires SourceNodeID; callbacks must not wait for packet input.
	OnCaptureActivation func(string) error
	// OnCaptureCompilerReady publishes a generation-bound compiler after every
	// source has prepared successfully, before activation and reader admission.
	// It exposes no handles and must not wait for packets or capture shutdown.
	// Returning an error aborts this startup and revokes the lease.
	OnCaptureCompilerReady func(*CaptureCompilerLease) error
	sourceScope            observationscope.Scope
	sourceIndex            uint32
	// Snaplen requests a byte limit before activation. Zero keeps the source's
	// existing default; immutable sources retain their header.
	Snaplen int
	// Optional typed settings are copied when capture takes ownership. Nil keeps
	// the legacy shared configuration behavior for existing capture callers.
	Promiscuous *bool
	// ReadTimeoutMS is a checked live libpcap millisecond request; nil preserves
	// legacy global resolution and immutable file sources do not apply it.
	ReadTimeoutMS *int
	// KernelBufferBytes is the requested receive buffer for both live backends.
	KernelBufferBytes *int
	ESPConfig         *OfflineESPConfig
	// FilterInstaller opts into coordinated socket-filter preparation. Nil uses classic libpcap filtering.
	FilterInstaller            FilterInstaller
	domainState                *captureDomainState
	RetainFragmentOriginals    bool // Preserve admitted physical fragments for a local output owner.
	RetainLiveUDPConnFragments bool // Keep UDP fragments private to local analysis; packet outputs still see the datagram.
	// RetainLiveTCPOriginals stamps eligible physical TCP observations when all
	// live sources can share Ethernet framing in the local PCAP sinks.
	RetainLiveTCPOriginals bool
	// RetainLiveTCPFragmentOriginals keeps physical backing for outer TCP
	// fragments only. It uses the native live TCP observation publication.
	RetainLiveTCPFragmentOriginals bool
	// RequireLiveTCPOriginals fails preparation if a requested source cannot
	// supply physical Ethernet TCP records. Local tap can keep its fallback.
	RequireLiveTCPOriginals bool
	liveTCPOriginalsReady   *bool // published with startGate after every source prepares
	// PhysicalPolicyGeneration identifies the current live source policy. It must
	// be monotonic and nonblocking. Zero makes an original ineligible for grouping.
	PhysicalPolicyGeneration func() uint64
	fragmentOriginalBudget   *fragmentOriginalBudget
	ReassembleIPFragments    bool
	IPv4Defrag               IPv4DefragConfig
	IPv6Defrag               IPv6DefragConfig
	// ReassembleIPFragmentsWhen overrides the static option for interactive
	// sessions. The callback must be safe for concurrent capture workers.
	ReassembleIPFragmentsWhen func() bool
}

func Init(ifaces []pcaptypes.PcapInterface, filter string, packetProcessor func(ch <-chan PacketInfo, assembler *TCPAssembler), assembler *TCPAssembler, options ...CaptureOptions) {
	InitWithContext(context.Background(), ifaces, filter, packetProcessor, assembler, nil, options...)
}

// InitWithContext starts packet capture with a cancellable context.
// The optional pauseFn parameter, if provided, allows the caller to pause packet capture.
// When pauseFn returns true, packets are dropped at the source to reduce CPU usage.
// Note: Signal handling should be done by the caller. This function only respects context cancellation.
func InitWithContext(ctx context.Context, ifaces []pcaptypes.PcapInterface, filter string, packetProcessor func(ch <-chan PacketInfo, assembler *TCPAssembler), assembler *TCPAssembler, pauseFn func() bool, options ...CaptureOptions) {
	InitWithContextAndTelemetry(ctx, ifaces, filter, packetProcessor, assembler, pauseFn, nil, options...)
}

// InitWithContextAndTelemetry starts packet capture and periodically reports
// cumulative libpcap and PacketBuffer drop statistics.
func InitWithContextAndTelemetry(ctx context.Context, ifaces []pcaptypes.PcapInterface, filter string, packetProcessor func(ch <-chan PacketInfo, assembler *TCPAssembler), assembler *TCPAssembler, pauseFn func() bool, telemetryCallback TelemetryCallback, options ...CaptureOptions) {
	if err := InitWithContextAndTelemetryChecked(ctx, ifaces, filter, packetProcessor, assembler, pauseFn, telemetryCallback, options...); err != nil {
		logger.Error("Packet capture failed", "error", err)
	}
}

// InitWithContextAndTelemetryChecked is the error-returning generic capture
// entry point. It validates configuration and prepares every source and filter
// before admitting packets, returning startup errors to the command owner.
func InitWithContextAndTelemetryChecked(ctx context.Context, ifaces []pcaptypes.PcapInterface, filter string, packetProcessor func(ch <-chan PacketInfo, assembler *TCPAssembler), assembler *TCPAssembler, pauseFn func() bool, telemetryCallback TelemetryCallback, options ...CaptureOptions) error {
	if err := validateTypedCaptureOptions(options); err != nil {
		return err
	}
	options, err := resolveIPv4CaptureOptions(options)
	if err != nil {
		return newStartupError("", "resolve IPv4 defragmentation configuration", err, "invalid reassembly configuration")
	}
	bufferConfig, err := getPacketBufferConfig()
	if err != nil {
		return err
	}
	packetBuffer, err := NewPacketBufferWithConfig(ctx, bufferConfig)
	if err != nil {
		return err
	}
	if pauseFn != nil {
		packetBuffer.SetPauseFn(pauseFn)
	}
	defer packetBuffer.Close()

	return initWithBufferAndTelemetry(ctx, ifaces, filter, packetBuffer, packetProcessor, assembler, telemetryCallback, options...)
}

// InitWithBuffer starts packet capture with an external PacketBuffer
// This allows the caller to own the buffer and read from it directly, avoiding
// double-buffering when the processor would just copy packets to another buffer.
func InitWithBuffer(ctx context.Context, ifaces []pcaptypes.PcapInterface, filter string, buffer *PacketBuffer, packetProcessor func(ch <-chan PacketInfo, assembler *TCPAssembler), assembler *TCPAssembler, options ...CaptureOptions) {
	if err := InitWithBufferChecked(ctx, ifaces, filter, buffer, packetProcessor, assembler, options...); err != nil {
		logger.Error("Packet capture failed", "error", err)
	}
}

// InitWithBufferChecked preserves external buffer ownership while returning
// configuration and all-source startup errors. Successful startup admits packets
// only after every source has opened and installed its filter.
func InitWithBufferChecked(ctx context.Context, ifaces []pcaptypes.PcapInterface, filter string, buffer *PacketBuffer, packetProcessor func(ch <-chan PacketInfo, assembler *TCPAssembler), assembler *TCPAssembler, options ...CaptureOptions) error {
	var err error
	options, err = resolveIPv4CaptureOptions(options)
	if err != nil {
		return newStartupError("", "resolve IPv4 defragmentation configuration", err, "invalid reassembly configuration")
	}
	return initWithBufferAndTelemetry(ctx, ifaces, filter, buffer, packetProcessor, assembler, nil, options...)
}

// InitWithBufferReady reports readiness only after every configured interface has
// opened and installed its filter. No interface admits packets before that gate.
// Failure closes the entire generation before reporting the source and cause;
// filter compiler diagnostics remain redacted to protect selectors. The
// callback runs exactly once and must not block; this function then owns capture
// until cancellation or completion, retaining caller ownership of buffer.
func InitWithBufferReady(ctx context.Context, ifaces []pcaptypes.PcapInterface, filter string, buffer *PacketBuffer, ready func([]layers.LinkType, error), options ...CaptureOptions) {
	if ready == nil {
		return
	}
	if err := InitWithBufferReadyChecked(ctx, ifaces, filter, buffer, ready, options...); err != nil {
		logger.Error("Packet capture failed", "error", err)
	}
}

// InitWithBufferReadyChecked preserves the readiness gate and returns the first
// runtime failure only after all readers and cancellation watchers have joined.
// Post-activation cancellation and clean offline EOF return nil; readiness is
// reported exactly once, and the caller retains ownership of buffer.
func InitWithBufferReadyChecked(ctx context.Context, ifaces []pcaptypes.PcapInterface, filter string, buffer *PacketBuffer, ready func([]layers.LinkType, error), options ...CaptureOptions) error {
	if ready == nil {
		return errors.New("capture readiness callback is required")
	}
	resolved, err := resolveIPv4CaptureOptions(options)
	if err != nil {
		failure := newStartupError("", "resolve IPv4 defragmentation configuration", err, "invalid reassembly configuration")
		ready(nil, failure)
		return failure
	}
	if len(ifaces) == 0 {
		failure := errors.New("capture requires at least one interface")
		ready(nil, failure)
		return failure
	}
	return initWithBufferAndTelemetryReady(ctx, ifaces, filter, buffer, nil, nil, nil, ready, resolved...)
}

func resolveIPv4CaptureOptions(options []CaptureOptions) ([]CaptureOptions, error) {
	options = cloneCaptureOptions(options)
	if len(options) == 0 {
		options = []CaptureOptions{{}}
	}
	last := &options[len(options)-1]
	var err error
	if last.IPv4Defrag != (IPv4DefragConfig{}) {
		last.IPv4Defrag, err = last.IPv4Defrag.Resolve()
	} else {
		last.IPv4Defrag, err = IPv4DefragConfigFromViper()
	}
	if err != nil {
		return nil, fmt.Errorf("IPv4 defragmentation configuration: %w", err)
	}
	if last.IPv6Defrag != (IPv6DefragConfig{}) {
		last.IPv6Defrag, err = last.IPv6Defrag.Resolve()
	} else {
		last.IPv6Defrag, err = IPv6DefragConfigFromViper()
	}
	if err != nil {
		return nil, fmt.Errorf("IPv6 defragmentation configuration: %w", err)
	}
	return options, nil
}

func initWithBufferAndTelemetry(ctx context.Context, ifaces []pcaptypes.PcapInterface, filter string, buffer *PacketBuffer, packetProcessor func(ch <-chan PacketInfo, assembler *TCPAssembler), assembler *TCPAssembler, telemetryCallback TelemetryCallback, options ...CaptureOptions) error {
	return initWithBufferAndTelemetryReady(ctx, ifaces, filter, buffer, packetProcessor, assembler, telemetryCallback, nil, options...)
}

func initWithBufferAndTelemetryReady(ctx context.Context, ifaces []pcaptypes.PcapInterface, filter string, buffer *PacketBuffer, packetProcessor func(ch <-chan PacketInfo, assembler *TCPAssembler), assembler *TCPAssembler, telemetryCallback TelemetryCallback, ready func([]layers.LinkType, error), options ...CaptureOptions) error {
	options = cloneCaptureOptions(options)
	reportReady := func(links []layers.LinkType, err error) error {
		if ready != nil {
			ready(links, err)
		}
		return err
	}
	if err := validateTypedCaptureOptions(options); err != nil {
		return reportReady(nil, err)
	}
	if len(ifaces) == 0 {
		return reportReady(nil, errors.New("capture requires at least one interface"))
	}
	ctx, cancelGeneration := context.WithCancel(ctx)
	defer cancelGeneration()
	var activatedGeneration atomic.Bool
	var runtimeMu sync.Mutex
	var runtimeErr error
	var onRuntimeError func(error)
	if len(options) > 0 {
		onRuntimeError = options[len(options)-1].OnRuntimeError
	}
	reportRuntimeError := func(err error) {
		if err == nil {
			return
		}
		runtimeMu.Lock()
		if runtimeErr != nil {
			runtimeMu.Unlock()
			return
		}
		runtimeErr = err
		runtimeMu.Unlock()
		if onRuntimeError != nil {
			onRuntimeError(err)
		}
		cancelGeneration()
	}
	runtimeResult := func() error { runtimeMu.Lock(); defer runtimeMu.Unlock(); return runtimeErr }
	requestedSnaplen := 0
	if len(options) > 0 {
		requestedSnaplen = options[len(options)-1].Snaplen
	}
	if requestedSnaplen != 0 {
		if err := pcaptypes.ValidateSnaplen(requestedSnaplen); err != nil {
			return reportReady(nil, err)
		}
	}
	sourceNodeID := ""
	if len(options) > 0 {
		sourceNodeID = options[len(options)-1].SourceNodeID
	}
	var onActivation func(string) error
	if len(options) > 0 {
		onActivation = options[len(options)-1].OnCaptureActivation
	}
	if onActivation != nil && sourceNodeID == "" {
		return reportReady(nil, errors.New("capture activation observer requires a source node identity"))
	}
	if len(options) > 0 {
		option := &options[len(options)-1]
		if option.RetainLiveTCPFragmentOriginals && (!option.RetainLiveTCPOriginals || !option.retainsLiveFragmentOriginals()) {
			return reportReady(nil, errors.New("retained live TCP fragments require native TCP observations and IP reassembly"))
		}
		if option.RequireLiveTCPOriginals && (!option.RetainLiveTCPOriginals || option.PhysicalPolicyGeneration == nil || sourceNodeID == "") {
			return reportReady(nil, errors.New("retained live TCP SIP requires capture identity and a physical policy publication"))
		}
		if option.RetainLiveTCPOriginals {
			option.liveTCPOriginalsReady = new(bool)
		}
	}
	if len(options) > 0 && options[len(options)-1].retainsLiveFragmentOriginals() {
		option := &options[len(options)-1]
		for _, source := range ifaces {
			if !offlineCaptureSource(source) {
				if option.PhysicalPolicyGeneration == nil {
					return reportReady(nil, errors.New("retained live fragments require a physical policy generation"))
				}
				option.fragmentOriginalBudget = &fragmentOriginalBudget{limit: maxFragmentOriginalBytes}
				break
			}
		}
	}
	sourceScopes, err := prepareObservationSources(ifaces, sourceNodeID, rand.Reader)
	if err != nil {
		return reportReady(nil, err)
	}
	installer := captureFilterInstaller(options)
	packetBuffer := buffer
	telemetry := newTelemetryCollector(telemetryCallback)
	if len(options) > 0 {
		telemetry.fragmentObserver = options[len(options)-1].OnFragmentDiagnostics
	}
	telemetry.admission = captureAdmissionStatus(options)

	var wg sync.WaitGroup
	var processorWg sync.WaitGroup
	processorWg.Add(1)

	// Track if any capture succeeded (for error handling)
	var captureSuccessCount atomic.Int32

	// Every domain draws from one producer-wide IPv4 budget. Each fragment
	// lookup also carries the physical source and encapsulation namespace.
	defragConfig := IPv4DefragConfig{}
	if len(options) > 0 {
		defragConfig = options[len(options)-1].IPv4Defrag
	}
	sharedDefragmenter, err := NewIPv4DefragmenterWithConfig(defragConfig)
	if err != nil {
		return reportReady(nil, newStartupError("", "initialize IPv4 defragmentation", err, "invalid reassembly configuration"))
	}
	telemetry.ipv4 = sharedDefragmenter
	offlineInput := false
	type startupResult struct {
		link           layers.LinkType
		err            error
		attachment     PreparedFilter
		compilerSource captureCompilerSource
	}
	startup := make(chan startupResult, len(ifaces))
	startGate := make(chan struct{})
	for _, iface := range ifaces {
		if source, ok := iface.(interface{ IsOffline() bool }); ok && source.IsOffline() {
			offlineInput = true
			break
		}
	}

	// Shared IPv6 defragmenter — same rationale. gopacket has no built-in
	// IPv6 reassembly, so without this a fragmented IPv6 SIP INVITE is
	// dropped (transport header stranded behind the Fragment ext header).
	v6Config := IPv6DefragConfig{}
	if len(options) > 0 {
		v6Config = options[len(options)-1].IPv6Defrag
	}
	sharedV6Defragmenter, err := NewIPv6DefragmenterWithConfig(v6Config)
	if err != nil {
		sharedDefragmenter.Close()
		return reportReady(nil, newStartupError("", "initialize IPv6 reassembly", err, "invalid reassembly configuration"))
	}
	telemetry.ipv6 = sharedV6Defragmenter
	domainStates := newCaptureDomainStates(ifaces, installer, sharedDefragmenter, sharedV6Defragmenter, buffer.liveObservationTime)
	defer func() {
		for _, state := range domainStates {
			state.ipv4.Close()
			state.ipv6.Close()
			state.esp.Clear()
			state.fragments.Clear()
		}
	}()

	// Start a single cleanup goroutine for stale fragments (shared across all interfaces)
	cleanupCtx, stopCleanup := context.WithCancel(ctx)
	cleanupDone := make(chan struct{})
	defer func() {
		stopCleanup()
		<-cleanupDone
		if activatedGeneration.Load() {
			telemetry.reportFragments()
		}
	}()
	go func() {
		defer close(cleanupDone)
		ticker := time.NewTicker(sharedDefragmenter.config.SweepInterval)
		defer ticker.Stop()
		lastReport := time.Now()
		for {
			select {
			case <-cleanupCtx.Done():
				return
			case tickTime := <-ticker.C:
				discarded := 0
				if !offlineInput {
					discarded = domainStates[0].sweepFragments(buffer.liveObservationTime())
				}
				if tickTime.Sub(lastReport) >= 30*time.Second {
					lastReport = tickTime
					s := sharedDefragmenter.AggregateSnapshot()
					logger.Info("IPv4 defragmenter heartbeat",
						"ipv4_fragments_observed", s.ObservedFragments,
						"ipv4_datagrams_completed", s.CompletedDatagrams,
						"ipv4_fragments_rejected", s.RejectedFragments,
						"ipv4_rejection_reasons", s.Rejections,
						"ipv4_datagrams_expired", s.ExpiredDatagrams,
						"ipv4_datagrams_capacity_evicted", s.CapacityEvictions,
						"ipv4_datagrams_in_flight", s.InFlightDatagrams,
						"ipv4_fragments_in_flight", s.InFlightFragments,
						"ipv4_payload_bytes_in_flight", s.InFlightPayloadBytes)
					v6 := sharedV6Defragmenter.AggregateSnapshot()
					logger.Info("IPv6 defragmenter heartbeat",
						"ipv6_fragments_observed", v6.ObservedFragments,
						"ipv6_datagrams_completed", v6.CompletedDatagrams,
						"ipv6_atomic_datagrams", v6.AtomicDatagrams,
						"ipv6_fragments_rejected", v6.RejectedFragments,
						"ipv6_rejection_reasons", v6.Rejections,
						"ipv6_datagrams_expired", v6.ExpiredDatagrams,
						"ipv6_retained_datagrams", v6.RetainedDatagrams,
						"ipv6_poisoned_datagrams", v6.PoisonedDatagrams,
						"ipv6_fragments_in_flight", v6.InFlightFragments,
						"ipv6_payload_bytes_in_flight", v6.InFlightPayloadBytes)
				}
				if discarded > 0 {
					logger.Debug("Discarded stale IP fragments", "count", discarded)
				}
				for _, state := range domainStates {
					if n := state.esp.Sweep(); n > 0 {
						logger.Debug("Swept stale ESP SPI cache entries", "count", n)
					}
					if n := state.fragments.Sweep(); n > 0 {
						logger.Debug("Swept stale IPv6 fragment cache entries", "count", n)
					}
				}
			}
		}
	}()

	for sourceIndex, iface := range ifaces {
		wg.Add(1)
		go func(sourceIndex int, pif pcaptypes.PcapInterface) {
			defer wg.Done()

			reportFailure := func(err error) {
				startup <- startupResult{err: err}
				cancelGeneration()
			}
			if pif == nil {
				reportFailure(errors.New("capture interface is unavailable"))
				return
			}
			failSource := func(operation string, err error, safeDetail ...string) {
				failure := newStartupError(pif.Name(), operation, err, safeDetail...)
				logger.Error("Capture source setup failed", "source", pif.Name(), "operation", operation, "error", failure)
				reportFailure(failure)
			}
			domainState := domainStates[captureScope(installer, pif.Name())]
			workerOptions := append([]CaptureOptions(nil), options...)
			if len(workerOptions) == 0 {
				workerOptions = []CaptureOptions{{}}
			}
			if uint64(sourceIndex) > uint64(^uint32(0)) {
				reportFailure(errors.New("capture source argument index exceeds uint32"))
				return
			}
			workerOptions[len(workerOptions)-1].OnRuntimeError = reportRuntimeError
			workerOptions[len(workerOptions)-1].sourceIndex = uint32(sourceIndex)
			workerOptions[len(workerOptions)-1].domainState = domainState
			if sourceScopes != nil {
				workerOptions[len(workerOptions)-1].sourceScope = sourceScopes[sourceIndex]
			}
			logger.Debug("Capture goroutine starting", "interface", pif.Name())
			defer logger.Debug("Capture goroutine exiting", "interface", pif.Name())
			if ctx.Err() != nil {
				reportFailure(newStartupError(pif.Name(), "startup", ctx.Err()))
				return
			}
			if installer != nil {
				if source, ok := pif.(interface{ IsOffline() bool }); ok && source.IsOffline() {
					failSource("configure socket admission", errors.New("socket admission requires live capture"), "socket admission requires live capture")
					return
				}
				if configurable, ok := pif.(interface{ ConfigureSocketAdmission() error }); ok {
					if err := configurable.ConfigureSocketAdmission(); err != nil {
						failSource("configure socket admission", err)
						return
					}
				}
			}
			if requestedSnaplen != 0 {
				configurable, ok := pif.(interface{ ConfigureSnaplen(int) error })
				if !ok {
					failSource("configure snaplen", errors.New("source cannot configure snaplen"), "source does not support requested snaplen")
					return
				}
				if err := configurable.ConfigureSnaplen(requestedSnaplen); err != nil {
					failSource("configure snaplen", err, "source rejected requested snaplen")
					return
				}
			}
			settings := &workerOptions[len(workerOptions)-1]
			offline := false
			if source, ok := pif.(interface{ IsOffline() bool }); ok {
				offline = source.IsOffline()
			}
			if requested := settings.Promiscuous; requested != nil && !offline {
				configurable, ok := pif.(interface{ ConfigurePromiscuous(bool) error })
				if !ok {
					failSource("configure promiscuous mode", errors.New("source cannot configure promiscuous mode"), "source does not support requested promiscuous mode")
					return
				}
				if err := configurable.ConfigurePromiscuous(*requested); err != nil {
					failSource("configure promiscuous mode", err, "source rejected requested promiscuous mode")
					return
				}
			}
			if requested := settings.ReadTimeoutMS; requested != nil && !offline {
				configurable, ok := pif.(interface{ ConfigureReadTimeout(int) error })
				if !ok {
					failSource("configure read timeout", errors.New("source cannot configure read timeout"), "source does not support requested read timeout")
					return
				}
				if err := configurable.ConfigureReadTimeout(*requested); err != nil {
					failSource("configure read timeout", err, "source rejected requested read timeout")
					return
				}
			}
			if requested := settings.KernelBufferBytes; requested != nil && !offline {
				configurable, ok := pif.(interface{ ConfigureKernelBuffer(int) error })
				if !ok {
					failSource("configure kernel buffer", errors.New("source cannot configure kernel buffer"), "source does not support requested kernel buffer")
					return
				}
				if err := configurable.ConfigureKernelBuffer(*requested); err != nil {
					failSource("configure kernel buffer", err, "source rejected requested kernel buffer")
					return
				}
			}
			err := openCaptureSource(pif, workerOptions[len(workerOptions)-1].LivePredicate, installer)
			if err != nil {
				if partial, _ := pif.Handle(); partial != nil {
					partial.Close()
				}
				var mismatch *pcaptypes.SnaplenMismatchError
				if errors.Is(err, pcap.ErrKernelCaptureUnsupported) {
					failSource("open interface", err, pcap.ErrKernelCaptureUnsupported.Error())
				} else if errors.Is(err, ErrKernelPolicyInstallerConflict) {
					failSource("configure capture filter", err, ErrKernelPolicyInstallerConflict.Error())
				} else if errors.As(err, &mismatch) {
					failSource("activate snaplen", err, mismatch.Error())
				} else {
					failSource("open interface", err)
				}
				return
			}
			handle, err := pif.Handle()
			if err != nil || handle == nil {
				if handle != nil {
					handle.Close()
				}
				if err == nil {
					err = errors.New("no handle returned")
				}
				failSource("obtain interface handle", err)
				return
			}
			if requestedSnaplen != 0 && handle.SnapLen() != requestedSnaplen {
				effective := handle.SnapLen()
				handle.Close()
				mismatch := &pcaptypes.SnaplenMismatchError{Requested: requestedSnaplen, Effective: effective}
				failSource("activate snaplen", mismatch, mismatch.Error())
				return
			}
			backend := "libpcap"
			switch {
			case handle.IsKernelCapture():
				backend = "af_packet"
			case handle.IsOffline():
				backend = "offline"
			}
			logger.Info("Capture source snaplen", "source", pif.Name(), "backend", backend, "requested_snaplen", requestedSnaplen, "effective_snaplen", handle.SnapLen())
			// Mark that at least one capture succeeded
			captureSuccessCount.Add(1)
			var handleMu sync.Mutex
			var attachment PreparedFilter
			activated := false
			compilerClosed := &atomic.Bool{}
			compilerJoined := &atomic.Bool{}
			compilerJoinedDone := make(chan struct{})
			// Registered before resource cleanup so this becomes visible only
			// after native close, attachment cleanup and their callbacks finish.
			defer func() { compilerJoined.Store(true); close(compilerJoinedDone) }()
			offlineSource := false
			if source, ok := pif.(interface{ IsOffline() bool }); ok {
				offlineSource = source.IsOffline()
			}
			defer func() {
				compilerClosed.Store(true)
				handleMu.Lock()
				handle.Close()
				var closeErr error
				if attachment != nil {
					closeErr = attachment.Close()
				}
				handleMu.Unlock()
				if closeErr != nil {
					failure := newRuntimeError(pif.Name(), "close socket admission", closeErr)
					if activated || activatedGeneration.Load() {
						reportRuntimeError(failure)
					}
					logger.Error("Close socket admission", "interface", pif.Name(), "error", failure)
				}
			}()
			opt := &workerOptions[len(workerOptions)-1]
			attachment, err = prepareCaptureFilter(ctx, handle, pif.Name(), filter, installer, opt)
			if opt.LivePredicate != nil {
				offlineSource = handle.IsOffline()
			}
			if err != nil {
				// FilterInstaller promises safe diagnostics, while the classic
				// compiler path already removes expressions and compiler text.
				failSource("install capture filter", err, err.Error())
				return
			}
			telemetry.recordStartupDiscards(attachment)
			_, canOpenKernel := pif.(interface{ SetKernelHandle() error })
			startup <- startupResult{link: handle.LinkType(), attachment: attachment, compilerSource: captureCompilerSource{index: uint32(sourceIndex), name: pif.Name(), link: handle.LinkType(), snaplen: handle.SnapLen(), handle: handle, offline: offlineSource, canOpenKernel: canOpenKernel, installer: installer, closed: compilerClosed, joined: compilerJoined, joinedDone: compilerJoinedDone}}
			select {
			case <-startGate:
				activated = true
			case <-ctx.Done():
				return
			}

			// Close handle when context is cancelled to unblock packet reads
			// This ensures captureFromInterface exits promptly on context cancellation
			captureDone := make(chan struct{})
			cancelWatcherDone := make(chan struct{})
			go func() {
				defer close(cancelWatcherDone)
				select {
				case <-captureDone:
					return
				case <-ctx.Done():
				}
				logger.Debug("Context cancelled, closing pcap handle", "interface", pif.Name())
				handleMu.Lock()
				defer handleMu.Unlock()
				if pcapStats, statsErr := handle.Stats(); statsErr == nil {
					telemetry.report(
						pif.Name(),
						int64(pcapStats.PacketsReceived),
						int64(pcapStats.PacketsDropped),
						int64(pcapStats.PacketsIfDropped),
						packetBuffer,
					)
				}
				compilerClosed.Store(true)
				handle.Close() // Unblock the checked reader; cancellation is not a source fault.
			}()

			if err := captureFromPreparedHandle(ctx, pif, handle, packetBuffer, domainState.ipv4, domainState.ipv6, telemetry, &handleMu, workerOptions...); err != nil {
				reportRuntimeError(err)
				logger.Error("Capture source failed", "error", err)
			}
			close(captureDone)
			<-cancelWatcherDone
		}(sourceIndex, iface)
	}
	links := make([]layers.LinkType, 0, len(ifaces))
	attachments := make([]PreparedFilter, 0, len(ifaces))
	compilerSources := make([]captureCompilerSource, 0, len(ifaces))
	var startupErr error
	for range ifaces {
		result := <-startup
		if result.err != nil && startupErr == nil {
			startupErr = result.err
		}
		links = append(links, result.link)
		if result.err == nil {
			compilerSources = append(compilerSources, result.compilerSource)
		}
		if result.attachment != nil {
			attachments = append(attachments, result.attachment)
		}
	}
	if startupErr == nil {
		startupErr = ctx.Err()
	}
	if startupErr == nil && len(options) > 0 {
		option := &options[len(options)-1]
		if option.liveTCPOriginalsReady != nil {
			*option.liveTCPOriginalsReady = option.PhysicalPolicyGeneration != nil && supportsLiveTCPOriginals(compilerSources, sourceScopes)
			if option.RequireLiveTCPOriginals && !*option.liveTCPOriginalsReady {
				const reason = "live TCP SIP originals require native Ethernet capture on every source"
				startupErr = newStartupError("", "prepare physical TCP SIP observations", errors.New(reason), reason)
			}
		}
	}
	if startupErr == nil && len(options) > 0 && options[len(options)-1].OnCaptureCompilerReady != nil {
		lease := newCaptureCompilerLease(ctx, rand.Text(), compilerSources)
		defer lease.revoke()
		if err := options[len(options)-1].OnCaptureCompilerReady(lease); err != nil {
			startupErr = newStartupError("", "publish capture compiler", err)
		}
	}
	if startupErr == nil {
		for _, attachment := range attachments {
			if err := attachment.Activate(); err != nil {
				startupErr = fmt.Errorf("activate socket admission: %w", err)
				break
			}
		}
		if startupErr == nil {
			startupErr = ctx.Err()
		}
	}
	if startupErr != nil {
		cancelGeneration()
		wg.Wait()
		return reportReady(nil, startupErr)
	}
	if onActivation != nil {
		if err := onActivation(sourceScopes[0].CaptureEpoch()); err != nil {
			cancelGeneration()
			wg.Wait()
			return reportReady(nil, newStartupError("", "publish capture activation", err))
		}
	}
	reportReady(links, nil)
	activatedGeneration.Store(true)
	telemetry.reportFragments()
	close(startGate)

	// If packetProcessor is provided, start it in a goroutine
	// If nil, the caller is responsible for reading from buffer.Receive()
	if packetProcessor != nil {
		go func() {
			defer processorWg.Done()
			packetProcessor(packetBuffer.Receive(), assembler)
		}()
	} else {
		// No processor - caller will read directly from buffer
		processorWg.Done()
	}

	// Monitor for capture completion - close inputs when all captures finish
	// This handles both failed starts AND normal completion (PCAP EOF, interface down)
	captureFinishedCh := make(chan struct{})
	go func() {
		wg.Wait()

		// Signal end of input so processor can drain and exit
		if packetProcessor != nil {
			packetBuffer.CloseInputs()
		}

		if captureSuccessCount.Load() == 0 {
			logger.Error("All capture interfaces failed to start - exiting")
		} else {
			logger.Info("All capture interfaces finished",
				"interfaces_started", captureSuccessCount.Load())
		}

		close(captureFinishedCh)
	}()

	if packetProcessor == nil {
		// External consumers own the buffer, but capture lifecycle callers still
		// need completion to mean every reader and handle has stopped. There is
		// no processor to wait for on this path: its WaitGroup is already done.
		<-captureFinishedCh
		return runtimeResult()
	}

	shutdownCh := make(chan struct{})
	go func() {
		<-ctx.Done()
		// Context cancelled, wait for capture goroutines to stop
		wg.Wait()
		// If we own the buffer (packetProcessor != nil), close it
		// Otherwise, the caller owns it and will close it
		if packetProcessor != nil {
			// Close the buffer which will cause the processor to exit
			packetBuffer.Close()
		}
		// Signal that shutdown has started
		close(shutdownCh)
	}()

	// Wait for processor to complete or timeout after shutdown
	done := make(chan struct{})
	go func() {
		processorWg.Wait()
		close(done)
	}()

	// Wait for either completion, shutdown, or capture finish
	select {
	case <-done:
		// A consumer can finish early. Stop and join every source before
		// returning its result or releasing capture-owned state.
		cancelGeneration()
		<-captureFinishedCh
		return runtimeResult()
	case <-captureFinishedCh:
		// All captures finished - wait for processor to drain
		select {
		case <-done:
			return runtimeResult()
		case <-time.After(500 * time.Millisecond):
			// Force exit if processor doesn't finish quickly
			return runtimeResult()
		}
	case <-shutdownCh:
		// Shutdown started, now wait with timeout for processor to finish draining
		select {
		case <-done:
			// Processor finished draining
			return runtimeResult()
		case <-time.After(2 * time.Second):
			// Force exit after timeout
			if packetProcessor != nil {
				logger.Warn("Forcing shutdown after drain timeout", "timeout", "2s")
			}
			return runtimeResult()
		}
	}
}

func captureFromInterface(ctx context.Context, iface pcaptypes.PcapInterface, filter string, buffer *PacketBuffer, defragmenter *IPv4Defragmenter, v6defragmenter *IPv6Defragmenter, telemetry *telemetryCollector, handleMu *sync.Mutex, options ...CaptureOptions) {
	logger.Debug("captureFromInterface starting", "interface", iface.Name())
	defer logger.Debug("captureFromInterface exiting", "interface", iface.Name())

	handle, err := iface.Handle()
	if err != nil || handle == nil {
		logger.Error("Unable to get interface handle",
			"error", err,
			"interface", iface.Name())
		return
	}
	handleMu.Lock()
	if ctx.Err() != nil {
		handleMu.Unlock()
		return
	}
	var opt *CaptureOptions
	if len(options) != 0 {
		opt = &options[len(options)-1]
	}
	attachment, filterErr := prepareCaptureFilter(ctx, handle, iface.Name(), filter, captureFilterInstaller(options), opt)
	if filterErr == nil && attachment != nil {
		filterErr = attachment.Activate()
	}
	handleMu.Unlock()
	if attachment != nil {
		defer func() {
			// The legacy direct helper owns no further reads after return.
			handleMu.Lock()
			defer handleMu.Unlock()
			handle.Close()
			if err := attachment.Close(); err != nil {
				logger.Error("Close socket admission", "interface", iface.Name(), "error", err)
			}
		}()
	}
	telemetry.recordStartupDiscards(attachment)
	if filterErr != nil {
		// Dynamic BPF can contain LI selectors; neither the expanded filter nor
		// a compiler error containing it belongs in diagnostics.
		logger.Error("Error setting BPF filter", "interface", iface.Name())
		return
	}
	if err := captureFromPreparedHandle(ctx, iface, handle, buffer, defragmenter, v6defragmenter, telemetry, handleMu, options...); err != nil {
		logger.Error("Capture source failed", "error", err)
	}
}

func captureFromPreparedHandle(ctx context.Context, iface pcaptypes.PcapInterface, handle *pcap.Handle, buffer *PacketBuffer, defragmenter *IPv4Defragmenter, v6defragmenter *IPv6Defragmenter, telemetry *telemetryCollector, handleMu *sync.Mutex, options ...CaptureOptions) error {
	return captureFromPreparedReader(ctx, iface, handle, buffer, defragmenter, v6defragmenter, telemetry, handleMu, nil, options...)
}

func captureFromPreparedReader(ctx context.Context, iface pcaptypes.PcapInterface, handle *pcap.Handle, buffer *PacketBuffer, defragmenter *IPv4Defragmenter, v6defragmenter *IPv6Defragmenter, telemetry *telemetryCollector, handleMu *sync.Mutex, reader capturePacketReader, options ...CaptureOptions) error {
	// LinkType does not synchronize with pcap.Close. Snapshot it before reading
	// packets, under the same lock as the cancellation watcher, and reuse it
	// after shutdown may have closed the handle.
	handleMu.Lock()
	if ctx.Err() != nil {
		handleMu.Unlock()
		return nil
	}
	sourceLinkType := handle.LinkType()
	handleMu.Unlock()
	sourceScope := observationscope.Scope{}
	var offlineSequence uint64
	var espConfig *OfflineESPConfig
	if len(options) > 0 {
		sourceScope = options[len(options)-1].sourceScope
		espConfig = options[len(options)-1].ESPConfig
	}
	ownedReader := reader == nil
	if reader == nil {
		var dataSource gopacket.PacketDataSource = handle
		if len(options) != 0 && options[len(options)-1].filePredicate != nil {
			dataSource = filteredFileSource{ctx, handle, options[len(options)-1].filePredicate}
		}
		reader = boundedSourceReader{source: dataSource, link: sourceLinkType}
	}
	if len(options) > 0 && options[len(options)-1].OnOriginalRecord != nil {
		reader = originalRecordReader{reader: reader, observed: options[len(options)-1].OnOriginalRecord}
	}
	offlineInput := false
	if source, ok := iface.(interface{ IsOffline() bool }); ok {
		offlineInput = source.IsOffline()
	}
	var physical, tcpPhysical *livePhysicalReader
	if !offlineInput && len(options) > 0 {
		option := options[len(options)-1]
		retainTCP := option.retainsLiveTCPOriginals() && sourceLinkType == layers.LinkTypeEthernet
		retainFragments := option.retainsLiveFragmentOriginals() && (option.RetainFragmentOriginals || option.RetainLiveUDPConnFragments || retainTCP)
		if retainFragments && option.PhysicalPolicyGeneration == nil {
			return errors.New("retained live fragments require a physical policy generation")
		}
		if retainFragments || retainTCP {
			prepared := &livePhysicalReader{reader: reader, current: option.PhysicalPolicyGeneration, link: sourceLinkType, handleIndex: option.sourceIndex, detach: !ownedReader, retainTCP: retainTCP, tcpFragmentsOnly: !option.RetainFragmentOriginals && retainTCP && option.RetainLiveTCPFragmentOriginals, udpFragmentsOnly: !option.RetainFragmentOriginals && option.RetainLiveUDPConnFragments}
			if retainFragments {
				prepared.budget = option.fragmentOriginalBudget
				if prepared.budget == nil {
					// The direct single-reader entry has no shared generation budget.
					prepared.budget = &fragmentOriginalBudget{limit: maxFragmentOriginalBytes}
				}
				physical = prepared
			}
			if retainTCP {
				tcpPhysical = prepared
			}
			reader = prepared
		}
	}
	var scopeESP *ttlCache[espAssociationKey, layers.IPProtocol]
	var scopeFragments *ttlCache[espFragmentKey, ipv6FragInfo]
	var fileClock offlineObservationClock
	var domain *captureDomainState
	if len(options) > 0 {
		domain = options[len(options)-1].domainState
	}
	switch {
	case offlineInput:
		// Each reader owns a capture-time high-water mark, including readers
		// using this shared capture entry point without the ordered file runner.
		budget := newESPContextBudget()
		if domain != nil {
			budget = domain.espBudget
		}
		scopeESP, scopeFragments = newESPCaches(func() time.Time { return fileClock.high }, budget)
		defer scopeESP.Clear()
		defer scopeFragments.Clear()
	case domain != nil:
		scopeESP, scopeFragments = domain.esp, domain.fragments
	default:
		budget := newESPContextBudget()
		scopeESP, scopeFragments = newESPCaches(buffer.liveObservationTime, budget)
	}
	var lastOfflineSweep time.Time

	// Fragment owners share admission limits; exact physical namespaces prevent
	// fragments from unrelated interfaces or encapsulations from combining.

	statsCtx, stopStats := context.WithCancel(ctx)
	statsTicker := time.NewTicker(time.Second)
	defer statsTicker.Stop()
	statsDone := make(chan struct{})
	defer func() {
		stopStats()
		<-statsDone
		handleMu.Lock()
		defer handleMu.Unlock()
		if ctx.Err() == nil {
			pcapStats, statsErr := handle.Stats()
			if statsErr != nil {
				return
			}
			telemetry.report(
				iface.Name(),
				int64(pcapStats.PacketsReceived),
				int64(pcapStats.PacketsDropped),
				int64(pcapStats.PacketsIfDropped),
				buffer,
			)
		}
	}()

	// One atomic owns the cumulative processed-output count. Combining a
	// flushed counter with an in-flight batch can double-count during transfer.
	var packetCount atomic.Int64
	var fragmentsReceived atomic.Int64  // IP fragments received
	var packetsReassembled atomic.Int64 // Successfully reassembled packets

	go func() {
		defer close(statsDone)
		logger.Debug("Stats logging goroutine starting", "interface", iface.Name())
		defer logger.Debug("Stats logging goroutine exiting", "interface", iface.Name())
		for {
			select {
			case <-statsCtx.Done():
				logger.Debug("Stats goroutine received context cancellation", "interface", iface.Name())
				return
			case tickTime := <-statsTicker.C:
				telemetry.reportFragments()
				// Note: stale fragment cleanup is handled by a single shared goroutine
				// in InitWithBuffer to avoid duplicate cleanup across interfaces

				// This counts processed outputs, not original backend records.
				count := packetCount.Load()
				frags := fragmentsReceived.Load()
				reassembled := packetsReassembled.Load()
				handleMu.Lock()
				if statsCtx.Err() != nil {
					handleMu.Unlock()
					return
				}
				pcapStats, statsErr := handle.Stats()
				handleMu.Unlock()
				if statsErr == nil {
					snapshot := telemetry.report(iface.Name(), int64(pcapStats.PacketsReceived), int64(pcapStats.PacketsDropped), int64(pcapStats.PacketsIfDropped), buffer)
					if tickTime.Second()%30 == 0 {
						fields := []any{
							"interface", iface.Name(),
							"packets_processed", count,
							"pcap_packets_received", pcapStats.PacketsReceived,
							"startup_frames_discarded", snapshot.StartupDiscards,
							"pcap_kernel_dropped", pcapStats.PacketsDropped,
							"pcap_interface_dropped", pcapStats.PacketsIfDropped,
							"total_kernel_dropped", snapshot.KernelDrops + snapshot.InterfaceDrops,
							"packet_buffer_dropped", snapshot.PacketBufferDrops,
							"packet_buffer_regular_dropped", snapshot.PacketBufferRegularDrops,
							"packet_buffer_sip_demoted", snapshot.PacketBufferSIPDemotions,
							"packet_buffer_sip_ordered", snapshot.PacketBufferSIPOrdered,
							"packet_buffer_sip_dropped", snapshot.PacketBufferSIPDrops,
							"sip_priority_classified", snapshot.SIPClassified,
							"sip_flow_promotions", snapshot.SIPFlowPromotions,
							"sip_flow_classified_segments", snapshot.SIPFlowClassifiedSegments,
							"sip_flow_idle_expirations", snapshot.SIPFlowIdleExpirations,
							"sip_flow_capacity_evictions", snapshot.SIPFlowCapacityEvictions,
							"sip_flow_connection_closes", snapshot.SIPFlowConnectionCloses,
							"sip_flow_active", snapshot.SIPFlowActive,
							"ip_fragments", frags,
							"reassembled", reassembled,
							"ipv4_fragments_observed_interface", snapshot.FragmentIngress[iface.Name()].IPv4Observed,
							"ipv4_fragments_attempted_interface", snapshot.FragmentIngress[iface.Name()].IPv4Attempted,
							"ipv6_fragments_observed_interface", snapshot.FragmentIngress[iface.Name()].IPv6Observed,
							"ipv6_fragments_attempted_interface", snapshot.FragmentIngress[iface.Name()].IPv6Attempted,
							"buffer_len", snapshot.PacketBufferRegularLength + snapshot.PacketBufferSIPLength + snapshot.PacketBufferOutputLength,
							"buffer_regular_len", snapshot.PacketBufferRegularLength,
							"buffer_regular_cap", snapshot.PacketBufferRegularCap,
							"buffer_sip_len", snapshot.PacketBufferSIPLength,
							"buffer_sip_cap", snapshot.PacketBufferSIPCap,
							"buffer_output_len", snapshot.PacketBufferOutputLength,
							"buffer_output_cap", snapshot.PacketBufferOutputCap,
							"buffer_closed", buffer.IsClosed(),
						}
						fields = append(fields, admissionHeartbeatFields(snapshot.MediaAdmission)...)
						fields = append(fields, defaultSIPIPPairHeartbeatFields()...)
						inputPayload := buffer.Snapshot()
						fields = append(fields, "input_payload_bytes", inputPayload.InputPayloadBytes, "regular_input_payload_bytes", inputPayload.RegularInputPayloadBytes, "input_payload_limit_bytes", inputPayload.InputPayloadByteLimit, "regular_input_payload_limit_bytes", inputPayload.RegularInputPayloadByteLimit, "payload_scope", "retained input only; excludes output and collectors")
						fields = append(fields, buffer.heartbeatFields()...)
						logger.Info("Capture heartbeat", fields...)
					}
				}
			}
		}
	}()

	var observation *fragmentObservation
	defer func() { observation.releaseLiveGroup() }()
	for {
		observation.releaseLiveGroup()
		observation = nil
		packet, readErr := nextCapturePacket(ctx, reader, iface.Name(), offlineInput)
		if readErr != nil {
			if len(options) > 0 && options[len(options)-1].OnRuntimeError != nil {
				options[len(options)-1].OnRuntimeError(readErr)
			}
			return readErr
		}
		if packet == nil {
			return nil
		}
		// A derived view changes only this record's link type. The next
		// packet starts with the capture backend's original representation.
		linkType := sourceLinkType
		observationScope := originalRecordScope(sourceScope, packet)
		StampObservationScope(packet, observationScope)
		var originalLiveIndex uint32
		if !offlineInput {
			originalLiveIndex = cookedInterfaceIndex(packet)
			stampLiveInterfaceIndex(packet, originalLiveIndex)
		}
		if observer, ok := captureFilterInstaller(options).(interface {
			RecordObservedPacket(string, []byte)
		}); ok && packet.Metadata().Length == len(packet.Data()) && packet.Metadata().CaptureLength == packet.Metadata().Length {
			observer.RecordObservedPacket(iface.Name(), packet.Data())
		}
		if offlineInput {
			fileClock.advance(packet.Metadata().Timestamp)
			// Ordinary visible records also advance fragment expiry; sweep
			// cadence must not extend an expired datagram's admission window.
			defragmenter.AdvanceTime(packet.Metadata().Timestamp)
			v6defragmenter.AdvanceTime(packet.Metadata().Timestamp)
			if lastOfflineSweep.IsZero() || packet.Metadata().Timestamp.Sub(lastOfflineSweep) >= defragmenter.config.SweepInterval {
				defragmenter.DiscardOlderThan(packet.Metadata().Timestamp.Add(-defragmenter.config.StaleAge))
				scopeESP.Sweep()
				scopeFragments.Sweep()
				lastOfflineSweep = packet.Metadata().Timestamp
			}
		}
		fragmented := isIPFragment(packet)
		atomicFragment := outerIPv6FragmentLayer(packet)
		atomic := atomicFragment != nil && atomicFragment.FragmentOffset == 0 && !atomicFragment.MoreFragments
		reassemble := false
		if fragmented && len(options) > 0 {
			option := options[len(options)-1]
			reassemble = option.ReassembleIPFragments
			if option.ReassembleIPFragmentsWhen != nil {
				reassemble = option.ReassembleIPFragmentsWhen()
			}
		}
		retainFragment := fragmented && physical.retainsFragment(packet)
		if retainFragment && reassemble && (atomicFragment == nil || atomic || atomicFragment.NextHeader != layers.IPProtocolESP) {
			observation = physical.observation(packet)
		}
		physicalEligible := !retainFragment || physical.generation != 0 || observation != nil && observation.optionalLiveUDP
		if fragmented {
			if packet.Layer(layers.LayerTypeIPv4) != nil {
				telemetry.observeFragment(iface.Name(), true, reassemble && physicalEligible)
			} else if frag, ok := packet.Layer(layers.LayerTypeIPv6Fragment).(*layers.IPv6Fragment); ok {
				telemetry.observeFragment(iface.Name(), false, reassemble && physicalEligible && (atomic || frag.NextHeader != layers.IPProtocolESP))
			}
		}
		fragmentAt := packet.Metadata().Timestamp
		if fragmented && reassemble && !offlineInput {
			fragmentAt = buffer.liveObservationTime()
		}
		if observation != nil && !physicalEligible {
			continue
		}
		if fragmented && !reassemble {
			// Preserve even noninitial fragments: their service ports are unknown.
			// Do not decapsulate them into apparently complete RADIUS messages.
			fragmentsReceived.Add(1)
		} else {
			// Handle IPv4 fragmentation - reassemble fragmented packets
			// This is critical for SIP messages that exceed MTU (>1500 bytes)
			// Without reassembly, the second fragment (containing SDP with media ports)
			// would be dropped, causing RTP-only calls
			if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer != nil {
				ip4 := ipLayer.(*layers.IPv4)
				// Check if this is a fragment (more fragments flag or non-zero offset)
				if ip4.Flags&layers.IPv4MoreFragments != 0 || ip4.FragOffset > 0 {
					fragmentsReceived.Add(1)

					// Feed fragment to defragmenter
					var reassembledIP *layers.IPv4
					var err error
					namespace, namespaceErr := fragmentNamespace(packet, ip4, iface.Name())
					if namespaceErr != nil {
						return namespaceErr
					}
					if observation != nil && !observation.optionalLiveUDP {
						namespace = physical.namespace(namespace)
					}
					reassembledIP, err = defragmenter.defragIPv4(ip4, fragmentAt, namespace, observation)
					if err != nil {
						logger.Debug("IPv4 defragmentation error",
							"error", err,
							"src", ip4.SrcIP,
							"dst", ip4.DstIP,
							"id", ip4.Id)
						continue // Skip this fragment
					}
					if reassembledIP == nil {
						// Still waiting for more fragments - don't forward yet
						continue
					}

					// Successfully reassembled - rebuild the packet
					packetsReassembled.Add(1)
					logger.Debug("IPv4 packet reassembled",
						"src", reassembledIP.SrcIP,
						"dst", reassembledIP.DstIP,
						"payload_len", len(reassembledIP.Payload))

					// Rebuild packet from reassembled IP layer
					rebuilt := rebuildReassembledPacket(packet, reassembledIP, linkType)
					if observation != nil && !observation.optionalLiveUDP && (observation.group == nil || rebuilt == packet) {
						continue
					}
					packet = rebuilt
				}
			}

			// Handle plain IPv6 fragmentation. gopacket has no IPv6 defragmenter,
			// so a fragmented IPv6 datagram (e.g. a large SIP INVITE on an
			// IMS/VXLAN tunnel) arrives with its transport header stranded behind
			// the Fragment extension header and would otherwise be dropped.
			// ESP-encapsulated IPv6 fragments are left to decapsulateIPv6FragmentESP
			// below; only non-ESP fragments are reassembled here.
			if fragLayer := packet.Layer(layers.LayerTypeIPv6Fragment); fragLayer != nil && fragLayer == outerIPv6FragmentLayer(packet) {
				if frag, ok := fragLayer.(*layers.IPv6Fragment); ok && (frag.NextHeader != layers.IPProtocolESP || atomic) {
					if ip6Layer := packet.Layer(layers.LayerTypeIPv6); ip6Layer != nil {
						ip6 := ip6Layer.(*layers.IPv6)
						fragmentsReceived.Add(1)

						var reassembledIP6 *layers.IPv6
						var err error
						namespace, namespaceErr := fragmentNamespace(packet, ip6, iface.Name())
						if namespaceErr != nil {
							return namespaceErr
						}
						if observation != nil && !observation.optionalLiveUDP {
							namespace = physical.namespace(namespace)
						}
						reassembledIP6, err = v6defragmenter.defragIPv6(ip6, frag, fragmentAt, namespace, observation)
						if err != nil {
							logger.Debug("IPv6 defragmentation error",
								"error", err,
								"src", ip6.SrcIP,
								"dst", ip6.DstIP,
								"id", frag.Identification)
							continue // Skip this fragment
						}
						if reassembledIP6 == nil {
							// Still waiting for more fragments - don't forward yet
							continue
						}

						// Successfully reassembled - rebuild the packet
						packetsReassembled.Add(1)
						logger.Debug("IPv6 packet reassembled",
							"src", reassembledIP6.SrcIP,
							"dst", reassembledIP6.DstIP,
							"payload_len", len(reassembledIP6.Payload))

						rebuilt := rebuildReassembledIPv6Packet(packet, reassembledIP6, linkType)
						if observation != nil && !observation.optionalLiveUDP && (observation.group == nil || rebuilt == packet) {
							continue
						}
						packet = rebuilt
					}
				}
			}

		}
		StampObservationScope(packet, observationScope)
		var original *OriginalRecord
		if !fragmented || reassemble {
			normalized, effectiveLink, record, normalizeErr := normalizePacketView(packet, linkType, fragmented, scopeESP, scopeFragments, espConfig)
			if normalizeErr != nil {
				return normalizeErr
			}
			packet, linkType, original = normalized, effectiveLink, record
		}

		var originals *packetview.FragmentOriginals
		if observation != nil {
			if observation.group == nil || physical.current() != observation.liveGeneration {
				if !observation.optionalLiveUDP {
					continue
				}
			} else {
				originals = observation.group
			}
			if originals != nil && !observation.optionalLiveUDP && physical.parserGeneration != 0 {
				StampCapturePolicy(packet, physical.parserGeneration)
			}
		}
		stampLiveInterfaceIndex(packet, originalLiveIndex)
		pktInfo := PacketInfo{
			FragmentOriginals: originals,
			Original:          original,
			ObservationScope:  observationScope,
			LinkType:          linkType,
			Packet:            packet,
			Interface:         filepath.Base(iface.Name()), // Use basename for display (removes path for PCAP files)
		}
		if offlineInput {
			pktInfo.SourcePath = iface.Name()
			pktInfo.SourceSequence = offlineSequence
			offlineSequence++
			if len(options) > 0 {
				pktInfo.SourceIndex = options[len(options)-1].sourceIndex
			}
			if packet.Metadata().InterfaceIndex >= 0 {
				pktInfo.SourceInterfaceID = uint32(packet.Metadata().InterfaceIndex)
			}
		}
		if observationScope.Available() {
			StampObservationScope(packet, observationScope)
		}
		if originals != nil && observation.optionalLiveUDP {
			pktInfo.LiveUDPConnFragments = originals
			pktInfo.FragmentOriginals = nil
		} else if originals != nil {
			if tcpPhysical == nil || !tcpPhysical.stampFragmentTCPOriginal(packet, originals, observationScope) {
				stampFragmentOriginals(packet, originals)
			}
		} else if tcpPhysical != nil {
			tcpPhysical.stampTCPOriginal(packet, original, observationScope)
		}
		observePacket(&pktInfo)
		buffer.Send(pktInfo)

		packetCount.Add(1)
	}
}

// getPacketBufferSize returns the configured packet buffer size
// Default is 10000 packets, but can be overridden via configuration
func getPacketBufferSize() int {
	const defaultBufferSize = DefaultPacketBufferSize

	// Check for configuration via viper (environment variables, config files, etc.)
	if viper.IsSet("packet_buffer_size") {
		size := viper.GetInt("packet_buffer_size")
		if size > 0 {
			return size
		}
	}

	// Fall back to default
	return defaultBufferSize
}

// getPacketBufferConfig resolves generic direct-capture settings. SIP size 0
// selects automatic sizing; a negative value is rejected before capture starts.
func getPacketBufferConfig() (PacketBufferConfig, error) {
	if err := viper.BindEnv("sip_buffer_size", "LIPPYCAT_SIP_BUFFER_SIZE"); err != nil {
		return PacketBufferConfig{}, fmt.Errorf("bind sip_buffer_size environment variable: %w", err)
	}
	sipCapacity, err := cmdutil.GetIntConfigStrict("sip_buffer_size", 0)
	if err != nil {
		return PacketBufferConfig{}, err
	}
	config := PacketBufferConfig{
		RegularCapacity: getPacketBufferSize(),
		SIPCapacity:     sipCapacity,
	}
	if _, err := ResolvePacketBufferConfig(config); err != nil {
		return PacketBufferConfig{}, err
	}
	return config, nil
}

// ValidatePacketBufferConfig checks generic live-capture buffer configuration
// without starting capture goroutines.
func ValidatePacketBufferConfig() error {
	_, err := getPacketBufferConfig()
	return err
}

// GetPcapTimeout returns the configured pcap read timeout
// This timeout allows graceful shutdown while maintaining smooth packet display.
// Default is 200ms, but can be overridden via configuration (pcap_timeout_ms).
// Values: 50-1000ms recommended. Lower = more responsive shutdown, Higher = smoother display
func GetPcapTimeout() time.Duration {
	const defaultTimeout = DefaultPcapTimeout

	// Check for configuration via viper (environment variables, config files, etc.)
	if viper.IsSet("pcap_timeout_ms") {
		timeoutMs := viper.GetInt("pcap_timeout_ms")
		if timeoutMs > 0 {
			return time.Duration(timeoutMs) * time.Millisecond
		}
	}

	// Fall back to default
	return defaultTimeout
}

func isIPFragment(packet gopacket.Packet) bool {
	if ip, ok := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok && (ip.Flags&layers.IPv4MoreFragments != 0 || ip.FragOffset != 0) {
		return true
	}
	return packet.Layer(layers.LayerTypeIPv6Fragment) != nil
}

// rebuildReassembledPacket creates a new gopacket.Packet from a reassembled IPv4 layer.
// This is used after IP defragmentation to produce a complete packet that can be
// decoded with transport layer (UDP/TCP) intact.
//
// The original packet is used to preserve metadata (timestamp, capture info).
// The reassembled IPv4 layer contains the complete payload across all fragments.
func rebuildReassembledPacket(original gopacket.Packet, reassembledIP *layers.IPv4, linkType layers.LinkType) gopacket.Packet {
	return rebuildOuterIPPacket(original, ipv4ReassemblySerializer{reassembledIP}, reassembledIP.Payload, linkType)
}

// decapsulateVXLAN checks if a packet is VXLAN-encapsulated (outer UDP dst port 4789)
// and if so, returns a new packet built from the inner Ethernet frame.
// VXLAN (RFC 7348) always encapsulates an Ethernet frame.
//
// Returns (inner packet, true) on successful decapsulation, or (original, false) if
// the packet is not VXLAN-encapsulated or decapsulation fails.
func decapsulateVXLAN(packet gopacket.Packet) (gopacket.Packet, bool) {
	vxlanLayer := packet.Layer(layers.LayerTypeVXLAN)
	if vxlanLayer == nil {
		return packet, false
	}

	vxlan, ok := vxlanLayer.(*layers.VXLAN)
	if !ok {
		return packet, false
	}

	innerData := vxlan.LayerPayload()
	if len(innerData) == 0 {
		return packet, false
	}

	// Inner VXLAN payload is always an Ethernet frame (RFC 7348)
	prefix, scoped := espPacketEncapsulation(packet, vxlan)
	if !scoped {
		return packet, false
	}
	innerPacket := packetview.DecodeOuter(innerData, layers.LinkTypeEthernet).Packet
	copyESPObservationContext(innerPacket, packet)
	stampESPEncapsulation(innerPacket, prefix)

	// Preserve outer packet metadata (timestamp is critical for ordering)
	if meta := packet.Metadata(); meta != nil {
		innerMeta := innerPacket.Metadata()
		innerMeta.Timestamp = meta.Timestamp
		innerMeta.InterfaceIndex = meta.InterfaceIndex
		innerMeta.CaptureLength = len(innerData)
		innerMeta.Length = len(innerData)
	}

	logger.Debug("VXLAN decapsulation",
		"vni", vxlan.VNI,
		"inner_bytes", len(innerData))

	return innerPacket, true
}

// espCommonICVSizes lists candidate ICV (Integrity Check Value) sizes to try when
// the ICV size is not fixed via --esp-icv-size, in order of likelihood.
// HMAC-SHA1-96 → 12 bytes (most common in IMS/VoLTE).
// HMAC-SHA256-128 → 16 bytes. HMAC-MD5-96 → 8 bytes. NULL auth → 0 bytes.
var espCommonICVSizes = []int{12, 16, 8, 0}

// espTrailerInnerEnd parses the ESP-NULL trailer to find where the inner payload ends.
//
// ESP-NULL trailer layout (RFC 4303 §2), starting after the SPI+Seq header:
//
//	[inner payload][padding: pad_len bytes][pad_len (1B)][next_header (1B)][ICV (icvSize)]
//
// It returns the offset one past the last inner-payload byte (innerEnd), the ESP
// next_header value, and ok=true only when the trailer is plausible: enough bytes
// for the ICV+pad_len+next_header, a positive innerEnd, and the padding bytes form
// the mandated sequential 0x01,0x02,…,pad_len pattern. The sequential-padding check
// is the key discriminator between genuine NULL-cipher transport and random
// encrypted ciphertext, so it doubles as validation. On any implausible trailer it
// returns ok=false so callers can fall back safely rather than emit garbage.
func espTrailerInnerEnd(espPayload []byte, icvSize int) (innerEnd int, nextHdr byte, ok bool) {
	if icvSize < 0 || len(espPayload) < 3 {
		return 0, 0, false
	}
	// Need at least: ICV + 1 byte pad_len + 1 byte next_hdr + ≥1 inner byte.
	if icvSize > len(espPayload)-3 {
		return 0, 0, false
	}

	trailerEnd := len(espPayload) - icvSize
	// next_hdr is the last byte before the ICV.
	nextHdr = espPayload[trailerEnd-1]
	// pad_len is the byte before next_hdr.
	padLen := int(espPayload[trailerEnd-2])

	// The region before pad_len+next_hdr is: [inner data][padding].
	innerEnd = trailerEnd - 2 - padLen
	if innerEnd <= 0 {
		return 0, 0, false
	}

	// Validate padding bytes are sequential: 0x01, 0x02, ..., padLen.
	for i := 0; i < padLen; i++ {
		if espPayload[innerEnd+i] != byte(i+1) {
			return 0, 0, false
		}
	}

	return innerEnd, nextHdr, true
}

// espStripTrailerLen returns the true inner-payload length for an ESP-NULL payload
// whose inner protocol is already known (wantProto), by stripping the ESP trailer
// (padding + pad_len + next_header + ICV). It is used by the content-heuristic and
// SPI-cache detection paths, which otherwise cannot locate the end of a TCP segment
// (TCP has no length field), so they historically used the full espPayload length —
// leaving icvSize+2+pad_len trailer bytes appended and desynchronising TCP sequence
// numbers downstream.
//
// icvSize may be -1 (auto-detect), in which case the common ICV sizes are tried.
// If no candidate yields a plausible trailer whose next_header matches wantProto, it
// falls back to len(espPayload) so a packet is never dropped on trailer-parse doubt.
func espStripTrailerLen(espPayload []byte, icvSize int, wantProto layers.IPProtocol) int {
	sizes := []int{icvSize}
	if icvSize < 0 {
		sizes = espCommonICVSizes
	}
	for _, s := range sizes {
		if innerEnd, nextHdr, ok := espTrailerInnerEnd(espPayload, s); ok && layers.IPProtocol(nextHdr) == wantProto {
			return innerEnd
		}
	}
	return len(espPayload)
}

// tryESPTrailerValidation attempts to identify the inner protocol of an ESP-NULL payload
// by reading the ESP trailer: [pad bytes][pad_len][next_hdr][ICV].
//
// It tries common ICV sizes in order (12, 16, 8, 0 bytes). For each candidate:
//  1. Reads next_hdr and pad_len from the trailer.
//  2. Validates that the pad_len bytes immediately before the trailer are sequential
//     (0x01, 0x02, ..., pad_len) — this discriminates NULL-cipher transport from random
//     encrypted ciphertext, which is critical for avoiding false positives.
//  3. If next_hdr is TCP (6) or UDP (17), validates the inner header and returns
//     (proto, innerLen, true).
//
// Returns (0, 0, false) if no candidate matches.
func tryESPTrailerValidation(espPayload []byte, fixedICVSize int) (layers.IPProtocol, int, bool) {
	var icvSizes []int
	if fixedICVSize >= 0 {
		icvSizes = []int{fixedICVSize}
	} else {
		icvSizes = espCommonICVSizes
	}

	for _, icvSize := range icvSizes {
		innerEnd, nextHdr, ok := espTrailerInnerEnd(espPayload, icvSize)
		if !ok {
			continue
		}

		inner := espPayload[:innerEnd]

		switch nextHdr {
		case 6: // TCP
			if len(inner) < 20 {
				continue
			}
			tcpDataOff := int(inner[12] >> 4)
			if tcpDataOff < 5 || tcpDataOff > 15 {
				continue
			}
			tcpHeaderLen := tcpDataOff * 4
			if tcpHeaderLen > len(inner) {
				continue
			}
			return layers.IPProtocolTCP, innerEnd, true

		case 17: // UDP
			if len(inner) < 8 {
				continue
			}
			udpLen := int(binary.BigEndian.Uint16(inner[4:6]))
			if udpLen < 8 || udpLen > len(inner) {
				continue
			}
			return layers.IPProtocolUDP, udpLen, true
		}
	}

	return 0, 0, false
}

// decapsulateESPNull checks if a packet uses ESP with NULL cipher (RFC 3686 / RFC 4835),
// where the ESP payload is unencrypted. This is common in IMS/VoLTE networks where
// ESP transport mode provides integrity protection without encryption.
//
// The heuristic parses the ESP payload as a UDP header, validates the length field, and
// checks that the inner UDP payload looks like SIP or RTP. This avoids false positives
// with genuinely encrypted ESP traffic.
//
// Returns (rebuilt packet, true) on success, or (original, false) if the packet is not
// ESP-NULL-encapsulated, decapsulation fails, or the inner payload is not SIP/RTP.
func decapsulateESPNull(packet gopacket.Packet) (gopacket.Packet, bool) {
	return decapsulateESPNullWithCache(packet, espNullSPICache)
}

// decapsulateESPNullWithCache permits isolated offline source state.
func decapsulateESPNullWithCache(packet gopacket.Packet, espNullSPICache *ttlCache[espAssociationKey, layers.IPProtocol], configs ...*OfflineESPConfig) (gopacket.Packet, bool) {
	if len(configs) > 0 && configs[0] != nil {
		config := *configs[0]
		if !config.Enabled {
			return packet, false
		}
		return decapsulateESPNullWithCacheConfig(packet, espNullSPICache, config.Explicit, config.ICVSize)
	}
	espNull, icvSize := getESPNullConfig()
	return decapsulateESPNullWithCacheConfig(packet, espNullSPICache, espNull, icvSize)
}

func decapsulateESPNullWithCacheConfig(packet gopacket.Packet, espNullSPICache *ttlCache[espAssociationKey, layers.IPProtocol], espNull bool, icvSize int) (gopacket.Packet, bool) {
	espLayer := packet.Layer(layers.LayerTypeIPSecESP)
	if espLayer == nil {
		return packet, false
	}

	esp, ok := espLayer.(*layers.IPSecESP)
	if !ok {
		return packet, false
	}

	// gopacket puts all ESP bytes into LayerContents() and leaves LayerPayload() empty,
	// because it cannot determine where the encrypted/NULLed payload ends without an SA.
	// Layout: [SPI(4)][Seq(4)][inner data / NULL-cipher payload][pad][pad_len][next_hdr][ICV]
	espContent := esp.LayerContents()
	// Need the 8-byte SPI+Seq header plus ≥2 bytes for the ESP trailer.
	if len(espContent) < 10 {
		return packet, false
	}

	// The actual (potentially unencrypted) payload starts after the 8-byte SPI+Seq header.
	espPayload := espContent[8:]

	// Read the SPI (Security Parameter Index) from the first 4 bytes of the ESP header.
	// SPIs are per-direction security association identifiers. We use them to remember
	// which SPIs we have confirmed are NULL-encrypted (via successful SIP/RTP content match),
	// so that subsequent packets — including TCP continuation segments that do not start with
	// SIP text — can also be decapsulated.
	spi := binary.BigEndian.Uint32(espContent[0:4])
	association, scoped := espPacketAssociation(packet, esp, spi)
	if !scoped {
		return packet, false
	}

	// Determine the inner protocol and the number of bytes to splice into the rebuilt packet.
	var innerProto layers.IPProtocol
	var innerLen int

	// Check if explicit ESP-NULL mode is enabled (--esp-null flag).

	if !espNull {
		// Default heuristic path: try content detection first.

		// Try UDP first: bytes 4-5 of the UDP header carry the total UDP length.
		if len(espPayload) >= 10 {
			udpLen := int(binary.BigEndian.Uint16(espPayload[4:6]))
			// UDP length must include the 8-byte header and fit within the ESP payload,
			// leaving at least 2 bytes for the ESP trailer (pad_len + next_header).
			if udpLen >= 8 && udpLen <= len(espPayload)-2 {
				udpPayload := espPayload[8:udpLen]
				if mightBeSIPorRTP(udpPayload) {
					innerProto = layers.IPProtocolUDP
					innerLen = udpLen
				}
			}
		}

		// Try TCP if UDP did not match.
		// The TCP data offset nibble (high 4 bits of byte 12) gives the TCP header length
		// in 32-bit words; valid range is 5..15 (20..60 bytes).
		if innerProto == 0 && len(espPayload) >= 20 {
			tcpDataOff := int(espPayload[12] >> 4)
			if tcpDataOff >= 5 && tcpDataOff <= 15 {
				tcpHeaderLen := tcpDataOff * 4
				if tcpHeaderLen <= len(espPayload) {
					tcpPayload := espPayload[tcpHeaderLen:]
					if mightBeSIP(tcpPayload) {
						innerProto = layers.IPProtocolTCP
						// Strip the ESP trailer (padding + pad_len + next_header + ICV) to
						// get the true TCP segment length. Leaving the trailer bytes on the
						// segment inflates its length and desyncs downstream TCP sequence
						// numbers, breaking reassembly of the request half-connection.
						innerLen = espStripTrailerLen(espPayload, icvSize, layers.IPProtocolTCP)
					}
				}
			}
		}
	}

	// If content heuristics did not match (or were skipped in explicit mode),
	// check the SPI cache. A previously confirmed NULL SPI means this is a
	// continuation segment (e.g., TCP SDP body without SIP header).
	// A single SA can carry both UDP and TCP flows, so when the cached protocol fails we
	// also try the alternative protocol before giving up.
	fromSPICache := false
	if innerProto == 0 {
		if cached, ok := espNullSPICache.Load(association); ok {
			fromSPICache = true
			proto := cached
			// tryProto attempts to identify innerProto/innerLen for the given protocol.
			tryProto := func(p layers.IPProtocol) {
				switch p {
				case layers.IPProtocolUDP:
					if len(espPayload) >= 10 {
						udpLen := int(binary.BigEndian.Uint16(espPayload[4:6]))
						if udpLen >= 8 && udpLen <= len(espPayload) {
							innerProto = layers.IPProtocolUDP
							innerLen = udpLen
						}
					}
				case layers.IPProtocolTCP:
					if len(espPayload) >= 20 {
						tcpDataOff := int(espPayload[12] >> 4)
						if tcpDataOff >= 5 && tcpDataOff <= 15 {
							innerProto = layers.IPProtocolTCP
							// Strip the ESP trailer to recover the true TCP segment
							// length. This is the hot path in explicit --esp-null mode:
							// once a SPI is confirmed, every TCP continuation segment
							// arrives here, and appending the trailer bytes desyncs TCP
							// sequence numbers so the request half never reassembles.
							innerLen = espStripTrailerLen(espPayload, icvSize, layers.IPProtocolTCP)
						}
					}
				}
			}
			// Try the cached protocol first, then the alternative.
			tryProto(proto)
			if innerProto == 0 {
				if proto == layers.IPProtocolUDP {
					tryProto(layers.IPProtocolTCP)
				} else {
					tryProto(layers.IPProtocolUDP)
				}
			}
		}
	}

	// Trailer validation: use the ESP trailer (pad bytes, pad_len, next_hdr) to identify
	// the inner protocol. In explicit mode (--esp-null), this is the primary detection path.
	// In heuristic mode, this handles TCP handshake packets (SYN/SYN-ACK/ACK) that
	// carry no SIP/RTP payload, so the content heuristics above always fail.
	if innerProto == 0 {
		fromSPICache = false
		if proto, length, ok := tryESPTrailerValidation(espPayload, icvSize); ok {
			innerProto = proto
			innerLen = length
		}
	}

	if innerProto == 0 {
		return packet, false
	}

	rawData := packet.Data()
	if len(rawData) == 0 {
		return packet, false
	}

	// Calculate the byte offset of the ESP header within rawData.
	// rawData = [pre-ESP bytes][ESP content (SPI+Seq+payload)]
	espOffset := len(rawData) - len(espContent)
	if espOffset <= 0 {
		return packet, false
	}

	// Build new raw packet: [IP headers up to (not including) ESP][inner transport data]
	newRaw := make([]byte, espOffset+innerLen)
	copy(newRaw[:espOffset], rawData[:espOffset])
	copy(newRaw[espOffset:], espPayload[:innerLen])

	// Patch the IP Next Header / Protocol field to the inner protocol and fix the
	// IP payload-length field so gopacket parses the new packet correctly.
	switch ipLayer := packet.NetworkLayer().(type) {
	case *layers.IPv6:
		// Only handle direct IPv6/ESP (no extension headers between IPv6 and ESP).
		if ipLayer.NextHeader != layers.IPProtocolESP {
			return packet, false
		}
		ipv6Contents := ipLayer.LayerContents()
		// IPv6 header offset: rawData = [eth][ipv6][esp][...]
		ipv6Off := len(rawData) - len(ipv6Contents) - len(ipLayer.LayerPayload())
		if ipv6Off < 0 || ipv6Off+8 > len(newRaw) {
			return packet, false
		}
		newRaw[ipv6Off+6] = byte(innerProto) // Next Header
		binary.BigEndian.PutUint16(newRaw[ipv6Off+4:], uint16(innerLen))

	case *layers.IPv4:
		if ipLayer.Protocol != layers.IPProtocolESP {
			return packet, false
		}
		ipv4Contents := ipLayer.LayerContents()
		ipv4Off := len(rawData) - len(ipv4Contents) - len(ipLayer.LayerPayload())
		if ipv4Off < 0 || ipv4Off+20 > len(newRaw) {
			return packet, false
		}
		newRaw[ipv4Off+9] = byte(innerProto) // Protocol
		binary.BigEndian.PutUint16(newRaw[ipv4Off+2:], uint16(len(newRaw)-ipv4Off))
		// Zero the checksum — gopacket accepts unchecked checksums.
		newRaw[ipv4Off+10] = 0
		newRaw[ipv4Off+11] = 0

	default:
		return packet, false
	}

	// Determine link type for re-parsing.
	linkType := layers.LinkTypeEthernet
	if packet.Layer(layers.LayerTypeEthernet) == nil {
		if packet.Layer(layers.LayerTypeLinuxSLL) != nil {
			linkType = layers.LinkTypeLinuxSLL
		} else if packet.Layer(layers.LayerTypeLinuxSLL2) != nil {
			linkType = layers.LinkTypeLinuxSLL2
		} else {
			return packet, false
		}
	}

	if linkType == layers.LinkTypeLinuxSLL || linkType == layers.LinkTypeLinuxSLL2 {
		if _, ok := outerIPPrefix(packet, linkType); !ok {
			return packet, false
		}
	}
	innerPacket := packetview.DecodeOuter(newRaw, linkType).Packet
	copyESPObservationContext(innerPacket, packet)
	prefix, representable := espAssociationEncapsulation(association)
	if !representable {
		return packet, false
	}
	stampESPEncapsulation(innerPacket, prefix, espRetainedVLANs(packet))

	// Verify the expected transport layer is present in the rebuilt packet.
	switch innerProto {
	case layers.IPProtocolUDP:
		if innerPacket.Layer(layers.LayerTypeUDP) == nil {
			return packet, false
		}
	case layers.IPProtocolTCP:
		if innerPacket.Layer(layers.LayerTypeTCP) == nil {
			return packet, false
		}
	default:
		return packet, false
	}

	// Preserve capture metadata (timestamp is critical for ordering).
	if meta := packet.Metadata(); meta != nil {
		innerMeta := innerPacket.Metadata()
		innerMeta.Timestamp = meta.Timestamp
		innerMeta.InterfaceIndex = meta.InterfaceIndex
		innerMeta.CaptureLength = len(newRaw)
		innerMeta.Length = len(newRaw)
	}

	// Record this SPI as NULL-encrypted on first confirmed detection, so later
	// continuation segments bypass content checks. Only content- or trailer-
	// validated detections refresh the entry: the cache path itself validates
	// almost nothing, so refreshing from it would let a single false positive
	// pin an encrypted SA into "inner TCP" mode for as long as it carries traffic.
	if !fromSPICache {
		espNullSPICache.Store(association, innerProto)
	}

	logger.Debug("ESP-NULL decapsulation",
		"proto", innerProto,
		"inner_len", innerLen)

	return innerPacket, true
}

// decapsulateIPv6FragmentESP handles IPv6 packets where a Fragment extension header
// precedes an ESP-NULL-encrypted transport segment. This occurs in IMS/VoLTE when a
// large SIP message is fragmented at the IPv6 layer before ESP encapsulation.
//
// For the first fragment (offset == 0), the fragment payload begins with the ESP header
// (SPI+Seq) followed by the inner transport header (UDP/TCP) and the start of the SIP
// body. We rebuild the packet as a plain IPv6/UDP or IPv6/TCP packet so downstream
// protocol detectors see the SIP content.
//
// Non-first fragments supply neither an ESP header nor a transport header.
// Only the exact first-fragment context permits the existing continuation view;
// continuation bytes never supply a fabricated SPI.
func decapsulateIPv6FragmentESP(packet gopacket.Packet) (gopacket.Packet, bool) {
	return decapsulateIPv6FragmentESPWithCaches(packet, espNullSPICache, ipv6FragIDCache)
}

// decapsulateIPv6FragmentESPWithCaches permits isolated offline source state.
func decapsulateIPv6FragmentESPWithCaches(packet gopacket.Packet, espNullSPICache *ttlCache[espAssociationKey, layers.IPProtocol], ipv6FragIDCache *ttlCache[espFragmentKey, ipv6FragInfo], configs ...*OfflineESPConfig) (gopacket.Packet, bool) {
	if len(configs) > 0 && configs[0] != nil {
		config := *configs[0]
		if !config.Enabled {
			return packet, false
		}
		return decapsulateIPv6FragmentESPWithCachesConfig(packet, espNullSPICache, ipv6FragIDCache, config.Explicit, config.ICVSize)
	}
	espNull, icvSize := getESPNullConfig()
	return decapsulateIPv6FragmentESPWithCachesConfig(packet, espNullSPICache, ipv6FragIDCache, espNull, icvSize)
}

func decapsulateIPv6FragmentESPWithCachesConfig(packet gopacket.Packet, espNullSPICache *ttlCache[espAssociationKey, layers.IPProtocol], ipv6FragIDCache *ttlCache[espFragmentKey, ipv6FragInfo], espNull bool, icvSize int) (gopacket.Packet, bool) {
	fragLayer := packet.Layer(layers.LayerTypeIPv6Fragment)
	if fragLayer == nil {
		return packet, false
	}
	frag, ok := fragLayer.(*layers.IPv6Fragment)
	if !ok {
		return packet, false
	}
	// Only handle the ESP protocol inside the fragment.
	if frag.NextHeader != layers.IPProtocolESP {
		return packet, false
	}

	fragPayload := frag.LayerPayload()
	namespace, scoped := espPacketNamespace(packet, frag)
	if !scoped {
		return packet, false
	}
	fragmentKey := espFragmentKey{namespace: namespace, identifier: frag.Identification}
	if frag.FragmentOffset == 0 {
		// A new initial fragment replaces this identifier's old incarnation.
		// Invalidate before validation so malformed replacements cannot leave
		// stale headers available to later fragments, which carry no SPI.
		ipv6FragIDCache.Delete(fragmentKey)
	}
	if len(fragPayload) == 0 {
		return packet, false
	}
	var spi uint32
	espInner := fragPayload
	if frag.FragmentOffset == 0 {
		// Only the initial fragment supplies an ESP SPI and sequence header.
		if len(fragPayload) < 10 {
			return packet, false
		}
		spi = binary.BigEndian.Uint32(fragPayload[:4])
		espInner = fragPayload[8:]
	}
	association := espAssociationKey{namespace: namespace, spi: spi}

	var innerProto layers.IPProtocol
	var innerLen int
	var fragmentInfo *ipv6FragInfo
	// syntheticTransport is non-nil when we build a fake transport header for a non-first
	// fragment so that the gopacket decoder can parse the resulting packet correctly.
	var syntheticTransport []byte

	// Check if explicit ESP-NULL mode is enabled (--esp-null flag).

	if frag.FragmentOffset == 0 {
		if !espNull {
			// Default heuristic path: try content detection first.

			// First fragment: the inner transport header is present.
			// Try UDP. The UDP length field may exceed the fragment size when
			// the payload spans multiple IPv6 fragments, so we cap at espInner length.
			if len(espInner) >= 10 {
				udpLen := int(binary.BigEndian.Uint16(espInner[4:6]))
				// Cap: use whatever bytes are available in this fragment.
				actualLen := min(udpLen, len(espInner))
				if udpLen >= 8 && actualLen >= 8 {
					udpPayload := espInner[8:actualLen]
					if mightBeSIPorRTP(udpPayload) {
						innerProto = layers.IPProtocolUDP
						innerLen = actualLen
						// Store transport port info for non-first fragment reconstruction.
						fragmentInfo = &ipv6FragInfo{
							spi:        spi,
							innerProto: innerProto,
							srcPort:    binary.BigEndian.Uint16(espInner[0:2]),
							dstPort:    binary.BigEndian.Uint16(espInner[2:4]),
						}
					}
				}
			}
			// Try TCP if UDP did not match.
			if innerProto == 0 && len(espInner) >= 20 {
				tcpDataOff := int(espInner[12] >> 4)
				if tcpDataOff >= 5 && tcpDataOff <= 15 {
					tcpHeaderLen := tcpDataOff * 4
					if tcpHeaderLen <= len(espInner) {
						tcpPayload := espInner[tcpHeaderLen:]
						if mightBeSIPorRTP(tcpPayload) {
							innerProto = layers.IPProtocolTCP
							innerLen = len(espInner)
							fragmentInfo = &ipv6FragInfo{
								spi:        spi,
								innerProto: innerProto,
								srcPort:    binary.BigEndian.Uint16(espInner[0:2]),
								dstPort:    binary.BigEndian.Uint16(espInner[2:4]),
							}
						}
					}
				}
			}
		}

		// Trailer validation: primary path in explicit mode, fallback in heuristic mode.
		if innerProto == 0 {
			if proto, length, ok := tryESPTrailerValidation(espInner, icvSize); ok {
				innerProto = proto
				innerLen = length
				// Store transport port info for non-first fragment reconstruction.
				if len(espInner) >= 4 {
					fragmentInfo = &ipv6FragInfo{
						spi:        spi,
						innerProto: innerProto,
						srcPort:    binary.BigEndian.Uint16(espInner[0:2]),
						dstPort:    binary.BigEndian.Uint16(espInner[2:4]),
					}
				}
			}
		}

	}

	// A continuation can only use the exact initial fragment's namespace and ID.
	// It carries no SPI: interpreting its first payload bytes as one would let
	// unrelated data borrow association confirmation and would discard bytes.
	if innerProto == 0 && frag.FragmentOffset != 0 {
		if info, ok := ipv6FragIDCache.Load(fragmentKey); ok {
			association.spi = info.spi
			innerProto = info.innerProto
			// Build a synthetic transport header so gopacket can parse the packet
			// and downstream flow caches can match it by port.
			if innerProto == layers.IPProtocolUDP {
				if len(espInner) > IPv6MaximumPayloadSize-8 {
					return packet, false
				}
				syntheticTransport = make([]byte, 8+len(espInner))
				binary.BigEndian.PutUint16(syntheticTransport[0:2], info.srcPort)
				binary.BigEndian.PutUint16(syntheticTransport[2:4], info.dstPort)
				binary.BigEndian.PutUint16(syntheticTransport[4:6], uint16(8+len(espInner)))
				// checksum left at 0 (unchecked)
				copy(syntheticTransport[8:], espInner)
				innerLen = len(syntheticTransport)
			} else {
				innerLen = len(espInner)
			}
		}
	}
	if innerProto == 0 {
		return packet, false
	}

	if innerLen > IPv6MaximumPayloadSize {
		return packet, false
	}

	// Build a new raw packet: [Ethernet][IPv6 without Fragment ext hdr][inner transport]
	// The IPv6 header immediately precedes the Fragment extension header in rawData.
	rawData := packet.Data()
	if len(rawData) == 0 {
		return packet, false
	}

	ipv6Layer, isIPv6 := packet.NetworkLayer().(*layers.IPv6)
	if !isIPv6 {
		return packet, false
	}

	// Locate the IPv6 header in rawData.
	ipv6Contents := ipv6Layer.LayerContents()
	ipv6Off := len(rawData) - len(ipv6Contents) - len(ipv6Layer.LayerPayload())
	if ipv6Off < 0 {
		return packet, false
	}

	// The Fragment extension header (8 bytes, RFC 2460) sits between the IPv6 header
	// and the ESP data; its start in rawData is derived from fragPayload's position.
	espStartInRaw := len(rawData) - len(fragPayload)
	if espStartInRaw < ipv6Off+len(ipv6Contents) {
		return packet, false
	}

	// New raw packet layout: pre-IPv6 + IPv6(40) + inner transport data
	// We splice out the Fragment extension header and ESP header, keeping only the inner.
	preIPv6Len := ipv6Off
	newRaw := make([]byte, preIPv6Len+len(ipv6Contents)+innerLen)
	copy(newRaw[:preIPv6Len], rawData[:preIPv6Len])
	copy(newRaw[preIPv6Len:preIPv6Len+len(ipv6Contents)], ipv6Contents)
	if syntheticTransport != nil {
		copy(newRaw[preIPv6Len+len(ipv6Contents):], syntheticTransport)
	} else {
		copy(newRaw[preIPv6Len+len(ipv6Contents):], espInner[:innerLen])
	}

	// Patch the IPv6 header: clear the Fragment extension header by setting
	// Next Header directly to the inner protocol, and fix the payload length.
	ipv6HdrOff := preIPv6Len
	newRaw[ipv6HdrOff+6] = byte(innerProto)
	binary.BigEndian.PutUint16(newRaw[ipv6HdrOff+4:], uint16(innerLen))

	linkType := layers.LinkTypeEthernet
	if packet.Layer(layers.LayerTypeEthernet) == nil {
		if packet.Layer(layers.LayerTypeLinuxSLL) != nil {
			linkType = layers.LinkTypeLinuxSLL
		} else if packet.Layer(layers.LayerTypeLinuxSLL2) != nil {
			linkType = layers.LinkTypeLinuxSLL2
		} else {
			return packet, false
		}
	}

	if linkType == layers.LinkTypeLinuxSLL || linkType == layers.LinkTypeLinuxSLL2 {
		if _, ok := outerIPPrefix(packet, linkType); !ok {
			return packet, false
		}
	}
	innerPacket := packetview.DecodeOuter(newRaw, linkType).Packet
	copyESPObservationContext(innerPacket, packet)
	prefix, representable := espAssociationEncapsulation(association)
	if !representable {
		return packet, false
	}
	stampESPEncapsulation(innerPacket, prefix, espRetainedVLANs(packet))

	// Verify the expected transport layer is present.
	switch innerProto {
	case layers.IPProtocolUDP:
		if innerPacket.Layer(layers.LayerTypeUDP) == nil {
			return packet, false
		}
	case layers.IPProtocolTCP:
		if innerPacket.Layer(layers.LayerTypeTCP) == nil {
			return packet, false
		}
	default:
		return packet, false
	}

	if meta := packet.Metadata(); meta != nil {
		innerMeta := innerPacket.Metadata()
		innerMeta.Timestamp = meta.Timestamp
		innerMeta.InterfaceIndex = meta.InterfaceIndex
		innerMeta.CaptureLength = len(newRaw)
		innerMeta.Length = len(newRaw)
	}

	if fragmentInfo != nil {
		ipv6FragIDCache.Store(fragmentKey, *fragmentInfo)
		espNullSPICache.Store(association, innerProto)
	}

	logger.Debug("IPv6-fragment ESP-NULL decapsulation",
		"spi", spi,
		"frag_offset", frag.FragmentOffset,
		"proto", innerProto,
		"inner_len", innerLen)

	return innerPacket, true
}

// mightBeSIPorRTP is a heuristic that returns true when a payload byte slice looks like
// cleartext SIP or RTP content. Used to guard ESP-NULL decapsulation from false-positives
// on genuinely encrypted ESP traffic, whose payload bytes appear random.
func mightBeSIPorRTP(payload []byte) bool {
	if mightBeSIP(payload) {
		return true
	}

	// RTP (RFC 3550): version field occupies the top 2 bits of the first byte
	// and must be 2. Minimum RTP header is 12 bytes.
	return len(payload) >= 12 && (payload[0]>>6) == 2
}

// mightBeSIP reports whether the payload starts a SIP message. Unlike
// mightBeSIPorRTP this has no RTP branch, which matches on 25% of random bytes
// and is meaningless for a TCP segment (SIP-over-TCP never carries RTP).
func mightBeSIP(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}

	line := payload
	if nl := bytes.IndexByte(line, '\n'); nl >= 0 {
		line = line[:nl]
	}
	return sharedsip.IsStartLine(string(line))
}

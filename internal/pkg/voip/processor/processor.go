// Package processor provides a reusable VoIP packet processor that can be used
// by both hunter nodes and tap nodes for SIP/RTP detection and call tracking.
//
// The processor extracts VoIP metadata from packets and associates RTP streams
// with their corresponding SIP calls via SDP port extraction.
package processor

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sip/dialog"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/endorses/lippycat/internal/pkg/voip/sipusers"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// VoIPProcessor processes packets for VoIP (SIP/RTP) detection and call tracking.
// It is designed to be reusable across hunter, tap, and processor nodes.
type VoIPProcessor interface {
	// Process analyzes a packet and returns VoIP metadata if applicable.
	// Returns nil if the packet is not a VoIP packet or doesn't match filters.
	Process(packet gopacket.Packet) *ProcessResult

	// ActiveCalls returns information about currently tracked calls.
	ActiveCalls() []CallInfo

	// Close releases any resources held by the processor.
	Close()
}

// ProcessResult contains the result of processing a single packet.
type ProcessResult struct {
	// LocalSIPSelected freezes local qualification for this accepted observation.
	LocalSIPSelected  bool
	retention         *sipflow.RetainedResult
	afterProcess      func()
	callRejected      bool
	callRetired       bool
	callSignalingOnly bool

	// IsVoIP indicates whether the packet is a VoIP packet (SIP or RTP).
	IsVoIP bool

	// PacketType indicates whether this is a SIP or RTP packet.
	PacketType PacketType

	// CallID is the SIP Call-ID associated with this packet.
	// For SIP packets, this is extracted from headers.
	// For RTP packets, this is populated only after authoritative exact-endpoint
	// resolution succeeds.
	CallID         string
	CorrelationKey string
	CallLifetime   callregistry.Lifetime

	// CallIDs contains the Call-IDs associated with this packet. For RTP it is
	// either empty or contains the single authoritatively resolved Call-ID;
	// ambiguous ownership is never exposed as an ordered candidate list.
	CallIDs []string

	// MediaResolution carries the authoritative exact-endpoint attribution for
	// RTP. Consumers must not infer resolution from CallID or CallIDs.
	MediaResolution callregistry.MediaResolution

	// Metadata contains protobuf metadata for forwarding to processors.
	Metadata *data.PacketMetadata

	// CallMetadata contains extracted SIP header information (for SIP packets only).
	CallMetadata *CallMetadata

	// FilterEvaluated reports that the application filter was already applied here;
	// callers can reuse the verdict instead of matching the same packet again.
	FilterEvaluated bool

	// FilterMatched is the verdict, valid only when FilterEvaluated is true.
	FilterMatched bool

	// FilterIDs holds the matched filter IDs, populated only when NeedFilterIDs is set.
	FilterIDs []string
}

// PacketType indicates the type of VoIP packet.
type PacketType int

const (
	PacketTypeUnknown PacketType = iota
	PacketTypeSIP
	PacketTypeRTP
)

func (r *ProcessResult) RetentionOwner() *sipretention.Owner {
	if r == nil || r.retention == nil {
		return nil
	}
	return r.retention.Owner()
}

// Release ends the caller's ownership of parsed SIP result storage.
func (r *ProcessResult) Release() {
	if r != nil {
		r.retention.Release()
	}
}

// CallInfo contains information about an active call.
type CallInfo = callregistry.Call

// CallMetadata contains extracted SIP header information.
type CallMetadata struct {
	CallID            string
	From              string
	To                string
	FromTag           string
	ToTag             string
	PAssertedIdentity string
	Method            string
	CSeqMethod        string // CSeq header method token (recovers a response's transaction method)
	CSeqNumber        uint64
	ViaBranch         string
	MediaPorts        []uint32
	ResponseCode      uint32
	SDPBody           string
	ContentType       string // Content-Type header
	Body              string // Message body (for MESSAGE method, size-limited)

	// 3GPP IMS network information (P-Access-Network-Info, P-Visited-Network-ID)
	AccessType       string            // Access technology (e.g., "IEEE-802.11", "3GPP-E-UTRAN")
	BSSID            string            // WiFi AP MAC address (from i-wlan-node-id)
	CellID           string            // Cellular cell ID (from cgi-3gpp, ecgi, ncgi, etc.)
	LocalIP          string            // UE local IP address
	AccessParams     map[string]string // Additional P-Access-Network-Info parameters
	VisitedNetworkID string            // P-Visited-Network-ID header value
}

// ApplicationFilter is an optional filter interface for VoIP call filtering.
// When set, only SIP packets matching the filter will create call tracking entries.
// RTP packets are only tracked for calls that passed the filter.
type ApplicationFilter interface {
	// MatchPacket returns true if the packet matches any active filter.
	MatchPacket(packet gopacket.Packet) bool

	// MatchPacketWithIDs also returns the IDs of the filters that matched.
	MatchPacketWithIDs(packet gopacket.Packet) (bool, []string)
}

// Config contains configuration for the VoIPProcessor.
type Config struct {
	// LocalSIPSelector is an immutable mandatory local qualification, independent of managed selection.
	LocalSIPSelector *sipusers.Selector
	// FileCorrelationIsolation isolates native file records within shared configured budgets.
	FileCorrelationIsolation bool
	// CheckedFileCorrelationIsolation bounds ordinary tap selection and media
	// to the checked packet path within a physical file.
	CheckedFileCorrelationIsolation bool `json:"-" yaml:"-" mapstructure:"-"`
	// LiveCorrelationIsolation isolates supplied local live capture generations.
	LiveCorrelationIsolation bool
	// ObservationClock is a startup-bound retention owner. Nil keeps live
	// behavior; replay callers advance it only after prior callbacks drain.
	// It never replaces physical packet or decoded protocol timestamps.
	ObservationClock    *observationclock.Clock `json:"-" yaml:"-" mapstructure:"-"`
	SIPRetention        *sipretention.Owner     `json:"-" yaml:"-" mapstructure:"-"`
	OnSIPRetentionError func(error)             `json:"-" yaml:"-" mapstructure:"-"`

	// DeferSDPAssociations leaves endpoint publication to the configured metadata
	// observer's validated offer/answer path. The default preserves local behavior.
	DeferSDPAssociations bool
	// ExternalDialogLifecycle leaves SIP transitions to an authenticated owner.
	ExternalDialogLifecycle bool `json:"-" yaml:"-" mapstructure:"-"`
	// CompletionGrace covers trailing media, terminal ACKs, and default diversion.
	CompletionGrace time.Duration `json:"-" yaml:"-" mapstructure:"-"`
	// SIPRetryWindow covers a new attempt after a retryable INVITE failure.
	SIPRetryWindow time.Duration `json:"-" yaml:"-" mapstructure:"-"`
	// SIPDiversionWindow defaults to CompletionGrace when unset.
	SIPDiversionWindow time.Duration `json:"-" yaml:"-" mapstructure:"-"`
	// MaxCalls is the maximum number of calls to track concurrently.
	// Older calls are evicted when this limit is reached.
	MaxCalls int

	// MaxEndpointsPerCall bounds SDP-derived media endpoints retained for one call.
	MaxEndpointsPerCall int

	// MaxEndpointAssociations bounds all call-to-endpoint associations.
	MaxEndpointAssociations int

	// CallTimeout is the duration after which inactive calls are expired.
	CallTimeout time.Duration

	// MaxBufferAge is the maximum time to buffer packets before filter decision.
	MaxBufferAge time.Duration

	// MaxBufferSize is the maximum number of packets to buffer per call.
	MaxBufferSize int

	// ApplicationFilter is an optional filter for call selection.
	// When set, only SIP packets matching the filter will be tracked.
	ApplicationFilter ApplicationFilter

	// SelectionPolicy controls direct-match and in-dialog selection inheritance.
	SelectionPolicy callregistry.SelectionPolicy

	// NeedFilterIDs makes the processor collect matched filter IDs (required for
	// LI correlation). Without it the cheaper boolean match is used, which can
	// also take the GPU path.
	NeedFilterIDs bool

	// LifecycleObservers receive ordered notifications after registry mutations.
	LifecycleObservers []callregistry.LifecycleObserver
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() Config {
	return Config{
		MaxCalls:                10000,
		MaxEndpointsPerCall:     32,
		MaxEndpointAssociations: 40000,
		CallTimeout:             30 * time.Minute,
		SIPRetryWindow:          2 * time.Minute,
		MaxBufferAge:            30 * time.Second,
		MaxBufferSize:           1000,
	}
}

// Processor implements VoIPProcessor for SIP/RTP packet processing.
type Processor struct {
	fileCorrelationDomain      uint32
	fileCorrelationDomainKnown bool
	sdpParseCounters           sharedsip.SDPParseCounters
	sdpReporter                *sharedsip.SDPDiagnosticReporter
	config                     Config

	// Call tracking
	calls          map[string]*callState
	retiredOrigins map[[32]byte]*nativeInviteOrigin
	registry       *callregistry.Core // calls retains processor-only metadata
	mu             sync.RWMutex
	eventMu        sync.Mutex
	janitorWG      sync.WaitGroup
	// completionHandler transfers terminal decisions to an external lifecycle
	// coordinator. While installed, completed calls retain their endpoint state
	// until FinalizeCallCleanup is invoked by that coordinator.
	completionHandler       func(callregistry.Call, callregistry.EndReason)
	nativeCompletionHandler func(callregistry.Call, callregistry.EndReason)
	pendingCompletion       map[string]callregistry.EndReason

	// Optional application filter for call selection
	appFilter       ApplicationFilter
	needFilterIDs   bool
	selectionPolicy callregistry.SelectionPolicy
	sipFlow         *sipflow.Orchestrator

	// Janitor for cleanup
	janitorCtx    chan struct{}
	closeDone     chan struct{}
	janitorClosed bool
}

// callState holds internal state for a tracked call.
type callState struct {
	completion               *scopedCompletion
	dialog                   dialog.State
	dialogRetention          *sipretention.Lease
	origin                   *nativeInviteOrigin
	earlyOffers              []nativeEarlyOffer
	earlyOfferRetention      *sipretention.Lease
	inviteConflicts          []nativeInviteConflict
	inviteConflictsRetention *sipretention.Lease
	localSIPQualified        bool
	localSelectionClosed     bool
	keyRetention             *sipretention.Lease

	retention *sipretention.Lease

	selectionProof capturepolicy.FilterSelectionProof
	info           CallInfo
	metadata       *CallMetadata
	lastUpdated    time.Time
}

func (s *callState) release() {
	if s != nil {
		if s.completion != nil && s.completion.wakeup != nil {
			s.completion.wakeup.Stop()
		}
		s.retention.Release()
		s.dialogRetention.Release()
		s.earlyOfferRetention.Release()
		s.inviteConflictsRetention.Release()
		if s.origin != nil {
			s.origin.retention.Release()
		}
		s.keyRetention.Release()
	}
}

// New creates a new VoIPProcessor with the given configuration.
func New(cfg Config) *Processor {
	if cfg.ObservationClock == nil {
		cfg.ObservationClock = observationclock.NewLive(nil)
	}
	if cfg.SIPRetention == nil {
		cfg.SIPRetention = sipretention.New(0, 0)
	}
	if cfg.MaxCalls <= 0 {
		cfg.MaxCalls = 10000
	}
	if cfg.MaxEndpointsPerCall <= 0 {
		cfg.MaxEndpointsPerCall = 32
	}
	if cfg.MaxEndpointAssociations <= 0 {
		cfg.MaxEndpointAssociations = cfg.MaxCalls * 4
	}
	if cfg.CallTimeout == 0 {
		cfg.CallTimeout = 30 * time.Minute
	}
	if cfg.SIPRetryWindow == 0 {
		cfg.SIPRetryWindow = DefaultConfig().SIPRetryWindow
	}
	if cfg.SelectionPolicy == nil {
		cfg.SelectionPolicy = callregistry.StickySelectionPolicy{}
	}

	p := &Processor{
		config:            cfg,
		calls:             make(map[string]*callState),
		pendingCompletion: make(map[string]callregistry.EndReason),
		registry: callregistry.New(callregistry.Config{
			// The processor owns capacity termination so an external lifecycle
			// coordinator can retain attribution through its grace period. The
			// registry's independent eviction would cross that boundary early.
			MaxCalls: int(^uint(0) >> 1), MaxEndpointsPerCall: cfg.MaxEndpointsPerCall,
			MaxEndpointAssociations: cfg.MaxEndpointAssociations,
			Observers:               cfg.LifecycleObservers,
		}),
		appFilter:       cfg.ApplicationFilter,
		needFilterIDs:   cfg.NeedFilterIDs,
		selectionPolicy: cfg.SelectionPolicy,
		janitorCtx:      make(chan struct{}),
		closeDone:       make(chan struct{}),
	}
	p.sipFlow = newProcessorSIPFlow(p)
	p.sdpReporter = sharedsip.NewSDPDiagnosticReporter(&p.sdpParseCounters, sharedsip.SDPLocalProcessorPath)

	// Start janitor goroutine for cleanup
	if !cfg.ObservationClock.Replay() {
		p.janitorWG.Add(1)
		go p.janitorLoop()
	}

	return p
}

// AddLifecycleObserver subscribes an observer to future call lifecycle events.
// It is safe to call after construction, before packet processing starts.
func (p *Processor) AddLifecycleObserver(observer callregistry.LifecycleObserver) {
	if p == nil || observer == nil {
		return
	}
	p.registry.AddObserver(observer)
}

// SetCompletionHandler delegates terminal-call cleanup to an external lifecycle
// coordinator. It must be configured before packet processing starts.
func (p *Processor) SetCompletionHandler(handler func(callregistry.Call, callregistry.EndReason)) {
	if p == nil {
		return
	}
	p.eventMu.Lock()
	p.completionHandler = handler
	p.eventMu.Unlock()
}

// Process analyzes a packet and returns VoIP metadata if applicable.
func (p *Processor) Process(packet gopacket.Packet) *ProcessResult {
	p.cleanupExpiredCalls()
	// Try UDP first (most common for VoIP)
	if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
		udp := udpLayer.(*layers.UDP)
		return p.processUDP(packet, udp)
	}

	// TCP SIP: handles packets decapsulated from ESP-NULL transport mode (IMS/VoLTE).
	if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		tcp := tcpLayer.(*layers.TCP)
		return p.processTCP(packet, tcp)
	}

	return nil
}

// ProcessReassembledSIP routes a complete synthesized TCP SIP message through
// the same registry and selection path as UDP SIP. Terminal completion is
// deliberately deferred to the injection callback so the final packet enters
// the downstream pipeline before lifecycle observers close session output.
func (p *Processor) ProcessReassembledSIP(packet gopacket.Packet) *data.PacketMetadata {
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer == nil {
		return nil
	}
	result := p.detectSIPWithCompletion(packet, nil, tcpLayer.(*layers.TCP).Payload, false)
	if result == nil {
		return nil
	}
	return result.Metadata
}

// ProcessReassembledSIPResult records an already parsed, reassembled TCP SIP
// message in the processor registry. Tap's TCP framer has already run the
// shared SIP parser and selection policy, so routing that result through
// detectSIPWithCompletion would parse and select the same message a second
// time.
func (p *Processor) ProcessReassembledSIPResult(result pipeline.SIPResult) (*data.PacketMetadata, error) {
	metadata, _, err := p.ProcessReassembledSIPResultWithLifetime(result)
	return metadata, err
}
func (p *Processor) ProcessReassembledSIPResultWithLifetime(result pipeline.SIPResult) (*data.PacketMetadata, callregistry.Lifetime, error) {
	observed, err := p.PrepareReassembledSIPResult(result, sipflow.RegistryLeases{})
	if observed.AfterProcess != nil {
		observed.AfterProcess()
	}
	return observed.Metadata, observed.Lifetime, err
}

// ReassembledSIPObservation transfers an exact, ordered native transition to
// the TCP injection sink. The sink settles AfterProcess after handoff or drop.
type ReassembledSIPObservation struct {
	Metadata          *data.PacketMetadata
	Lifetime          callregistry.Lifetime
	AfterProcess      func()
	SkipMetadata      bool
	CallRejected      bool
	CallRetired       bool
	CallSignalingOnly bool
}

func (p *Processor) PrepareReassembledSIPResult(result pipeline.SIPResult, leases sipflow.RegistryLeases) (ReassembledSIPObservation, error) {
	p.cleanupExpiredCalls()
	var proof capturepolicy.FilterSelectionProof
	directPermission := p.appFilter == nil
	if matcher, ok := p.appFilter.(capturepolicy.SelectionProofMatcher); ok && result.Packet != nil {
		direct, _, captured := matcher.MatchPacketWithSelectionProof(result.Packet.Packet())
		directPermission = direct
		key, keyErr := p.selectionKey(result)
		if keyErr != nil {
			return ReassembledSIPObservation{}, keyErr
		}
		if !direct && !(processorSelectionStore{processor: p}).Selected(key) {
			return ReassembledSIPObservation{}, fmt.Errorf("reassembled SIP selection is no longer current")
		}
		if direct {
			proof = captured
		}
	}

	if p.appFilter != nil {
		if _, ok := p.appFilter.(capturepolicy.SelectionProofMatcher); !ok && result.Packet != nil {
			directPermission = p.appFilter.MatchPacket(result.Packet.Packet())
		}
	}

	observation, err := (processorSIPRegistry{processor: p}).observe(result, leases)
	if err != nil {
		return ReassembledSIPObservation{}, fmt.Errorf("observe reassembled SIP result: %w", err)
	}
	if observation.Stateless && !directPermission {
		return ReassembledSIPObservation{}, fmt.Errorf("stateless SIP requires direct current selection")
	}

	attachment, ok := observation.Attachment.(processorSIPAttachment)
	if !ok {
		return ReassembledSIPObservation{}, fmt.Errorf("observe reassembled SIP result: unexpected attachment type %T", observation.Attachment)
	}
	if proof != nil && attachment.stateUpdated && attachment.lifetime != (callregistry.Lifetime{}) {
		p.mu.Lock()
		key, _ := p.selectionKey(result)
		if state := p.calls[key]; state != nil {
			current, ok := p.registry.Call(key)
			if ok && current.Lifetime == attachment.lifetime {
				state.selectionProof = capturepolicy.MergeCurrentProofs(p.appFilter.(capturepolicy.SelectionProofMatcher), state.selectionProof, proof)
			}
		}
		p.mu.Unlock()
	}
	return ReassembledSIPObservation{Metadata: attachment.pbMetadata, Lifetime: attachment.lifetime,
		AfterProcess: attachment.afterProcess, SkipMetadata: observation.SkipMetadataObserver,
		CallRejected: attachment.rejected, CallRetired: attachment.retired, CallSignalingOnly: attachment.signalingOnly}, nil
}

// processUDP processes a UDP packet for SIP/RTP content.
func (p *Processor) processUDP(packet gopacket.Packet, udp *layers.UDP) *ProcessResult {
	payload := udp.Payload

	// Check tracked media endpoints first. A valid RTP header cannot be a SIP
	// start line, and recognizing associated media here keeps binary media out
	// of the SIP application-filter and parser paths.
	if result := p.detectRTP(packet, udp); result != nil {
		return result
	}

	// Fall back to SIP detection for signaling and unassociated UDP traffic.
	if result := p.detectSIP(packet, udp, payload); result != nil {
		return result
	}

	return nil
}

// processTCP processes a TCP packet for SIP content.
// TCP SIP is used in IMS/VoLTE networks where SIP runs over TCP inside ESP-NULL tunnels.
func (p *Processor) processTCP(packet gopacket.Packet, tcp *layers.TCP) *ProcessResult {
	return p.detectSIP(packet, nil, tcp.Payload)
}

// ActiveCalls returns information about currently tracked calls.
func (p *Processor) ActiveCalls() []CallInfo {
	p.mu.RLock()
	defer p.mu.RUnlock()

	calls := make([]CallInfo, 0, len(p.calls))
	for _, state := range p.calls {
		calls = append(calls, state.info)
	}
	return calls
}

// ActiveCallCount returns the number of calls without copying their metadata.
func (p *Processor) ActiveCallCount() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.calls)
}

// EndpointAssociationCount returns the number of media endpoint-to-call
// associations currently tracked by the processor.
func (p *Processor) EndpointAssociationCount() int {
	return p.registry.EndpointAssociationCount()
}

// Close releases resources held by the processor.
func (p *Processor) Close() {
	if p.sipFlow != nil {
		p.sipFlow.Close()
	}
	p.eventMu.Lock()
	p.mu.Lock()
	if p.janitorClosed {
		p.mu.Unlock()
		p.eventMu.Unlock()
		<-p.closeDone
		return
	}
	close(p.janitorCtx)
	p.janitorClosed = true
	// Release every association on shutdown. The processor is the sole owner of
	// these maps, so retaining them after Close only prolongs endpoint/call data.
	for _, state := range p.calls {
		state.release()
	}
	clear(p.calls)
	for _, head := range p.retiredOrigins {
		for origin := head; origin != nil; origin = origin.next {
			origin.retention.Release()
		}
	}
	clear(p.retiredOrigins)
	p.mu.Unlock()
	p.registry.Close()
	p.eventMu.Unlock()
	p.janitorWG.Wait()
	p.sdpReporter.Flush()
	close(p.closeDone)
}

// RegisterSDP associates RTP endpoints advertised by a reassembled TCP SIP
// message with this processor's call tracker. UDP SIP reaches the same logic via
// detectSIP; tap's TCP handler calls this method because injected messages bypass
// packet processing after reassembly.
func (p *Processor) RegisterSDP(callID, sdp string) {
	if callID == "" || sdp == "" {
		return
	}
	_ = p.getOrCreateCall(callID)
	for _, endpoint := range p.parseSDPEndpointKeys(sdp) {
		p.registerRTPPort(p.callKey(callID, ""), p.endpointKey(endpoint, ""))
	}
}

// janitorLoop periodically cleans up expired calls.
func (p *Processor) janitorLoop() {
	defer p.janitorWG.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-p.janitorCtx:
			return
		case <-ticker.C:
			p.cleanupExpiredCalls()
			p.sdpReporter.Report(time.Now())
		}
	}
}

// cleanupExpiredCalls removes calls that have exceeded the timeout.
func (p *Processor) cleanupExpiredCalls() { p.cleanupExpiredCallsAt(p.config.ObservationClock.Now()) }

// AdvanceObservation applies ordered source progress before later packet lookup.
// The capture owner drains earlier parser/sink work before invoking it.
func (p *Processor) AdvanceObservation(at time.Time) {
	p.cleanupExpiredCallsAt(p.config.ObservationClock.Advance(at))
}
func (p *Processor) cleanupExpiredCallsAt(now time.Time) {
	p.eventMu.Lock()
	p.mu.Lock()

	if p.janitorClosed {
		p.mu.Unlock()
		p.eventMu.Unlock()
		return
	}
	p.expireNativeOriginsLocked(now)
	type pendingNotification struct {
		call    callregistry.Call
		handler func(callregistry.Call, callregistry.EndReason)
	}
	var notifications []pendingNotification
	for callID, state := range p.calls {
		reason := callregistry.EndTimeout
		if state.completionDue(now) {
			reason = state.completion.reason
		} else {
			if now.Before(state.lastUpdated.Add(p.config.CallTimeout)) {
				continue
			}
			if p.completionHandler != nil {
				if _, pending := p.pendingCompletion[callID]; pending {
					continue
				}
				state.cancelCompletion()
				p.pendingCompletion[callID] = reason
				state.localSelectionClosed = true
				notifications = append(notifications, pendingNotification{call: state.info, handler: p.completionHandler})
				continue
			}
		}
		p.retireNativeOriginLocked(state, now)
		state.release()
		delete(p.pendingCompletion, callID)
		delete(p.calls, callID)
		p.mu.Unlock()
		p.registry.Remove(callID, reason)
		p.mu.Lock()
	}
	p.mu.Unlock()
	p.eventMu.Unlock()

	for _, notification := range notifications {
		notification.handler(notification.call, callregistry.EndTimeout)
	}
}

// getOrCreateCall gets or creates a call state for the given CallID.
func (p *Processor) getOrCreateCall(callID string) *callState {
	state, err := p.getOrCreateCallChecked(callID)
	if err != nil {
		if p.config.OnSIPRetentionError != nil {
			p.config.OnSIPRetentionError(err)
		} else {
			logger.Warn("VoIP call admission refused", "error", err)
		}
	}
	return state
}

func (p *Processor) getOrCreateCallChecked(callID string, physical ...time.Time) (*callState, error) {
	return p.getOrCreateScopedCallChecked(callID, "", physical...)
}

func (p *Processor) getOrCreateScopedCallChecked(rawID, scope string, physical ...time.Time) (*callState, error) {
	callID := p.callKey(rawID, scope)
	p.cleanupExpiredCalls()
	p.eventMu.Lock()
	p.mu.Lock()

	state, exists := p.calls[callID]
	if !exists {
		if p.janitorClosed {
			p.mu.Unlock()
			p.eventMu.Unlock()
			return nil, fmt.Errorf("VoIP processor is closed")
		}
		keyBytes, keyErr := p.callKeyRetentionBytes(rawID, scope, callID)
		if keyErr != nil {
			p.mu.Unlock()
			p.eventMu.Unlock()
			return nil, keyErr
		}
		keyClaim, keyErr := p.config.SIPRetention.TryReserve(0, keyBytes)
		if keyErr != nil {
			p.mu.Unlock()
			p.eventMu.Unlock()
			return nil, keyErr
		}
		callID = strings.Clone(callID)
		now := p.config.ObservationClock.Now()
		captured := now
		if len(physical) > 0 {
			captured = physical[0]
		}
		state = &callState{
			keyRetention: keyClaim,
			info: CallInfo{
				CallID:         strings.Clone(rawID),
				CorrelationKey: strings.Clone(scope),
				State:          "NEW",
				Created:        captured,
				LastUpdated:    captured,
			},
			lastUpdated: now,
		}
		p.calls[callID] = state
		// Evict oldest call if at capacity
		var evicted CallInfo
		var notifyEviction bool
		if len(p.calls) > p.config.MaxCalls {
			evicted, notifyEviction = p.evictOldestCallLocked(callID)
		}
		p.registry.UpsertKey(callID, state.info)
		if observed, ok := p.registry.Call(callID); ok {
			state.info = observed
		}
		p.mu.Unlock()
		handler := p.completionHandler
		p.eventMu.Unlock()
		if notifyEviction && handler != nil {
			handler(evicted, callregistry.EndEvicted)
		}
		return state, nil
	}
	p.mu.Unlock()
	p.eventMu.Unlock()
	return state, nil
}

// evictOldestCallLocked removes the oldest call (must hold mu lock).
func (p *Processor) evictOldestCallLocked(excludeCallID string) (CallInfo, bool) {
	var oldestID string
	var oldestTime time.Time

	for id, state := range p.calls {
		if id == excludeCallID {
			continue
		}
		if _, pending := p.pendingCompletion[id]; pending {
			continue
		}
		if oldestID == "" || state.lastUpdated.Before(oldestTime) {
			oldestID = id
			oldestTime = state.lastUpdated
		}
	}

	if oldestID != "" {
		state := p.calls[oldestID]
		if p.completionHandler != nil {
			p.pendingCompletion[oldestID] = callregistry.EndEvicted
			state.localSelectionClosed = true
			return state.info, true
		}
		p.retireNativeOriginLocked(state, p.config.ObservationClock.Now())
		state.release()
		delete(p.calls, oldestID)
		p.registry.Remove(oldestID, callregistry.EndEvicted)
		return state.info, true
	}
	return CallInfo{}, false
}

// registerRTPPort associates an RTP port with a call (multi-value for B2BUA).
func (p *Processor) registerRTPPort(callID, port string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, exists := p.calls[callID]
	if p.janitorClosed || !exists {
		return
	}

	p.registry.TryAssociateEndpoint(callID, port)
}

// getAllCallIDsForPort returns all CallIDs associated with an RTP port.
// This diagnostic API is unsuitable for filtering, output attribution, or LI
// correlation; use ResolveMediaEndpoints for authoritative ownership.
func (p *Processor) getAllCallIDsForPort(port string) []string {
	return p.registry.CallIDsForEndpoint(port)
}

// Call returns a copy of the tracked call.
func (p *Processor) Call(callID string) (callregistry.Call, bool) { return p.CallScope(callID, "") }

func (p *Processor) callKeySnapshot(callID string) (callregistry.Call, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	state, ok := p.calls[callID]
	if !ok || state.completionExpired(p.config.ObservationClock) {
		return callregistry.Call{}, false
	}
	return state.info, true
}

// CallIDsForEndpoint returns a copy of all calls associated with endpoint.
func (p *Processor) CallIDsForEndpoint(endpoint string) []string {
	return p.getAllCallIDsForPort(p.endpointKey(endpoint, ""))
}

// ResolveMediaEndpoints returns the registry's atomic exact-endpoint result.
func (p *Processor) ResolveMediaEndpoints(sourceEndpoint, destinationEndpoint string) callregistry.MediaResolution {
	p.cleanupExpiredCalls()
	return p.resolveCaptureMedia(sourceEndpoint, destinationEndpoint, "")
}

func (p *Processor) resolveCaptureMedia(sourceEndpoint, destinationEndpoint, scope string) callregistry.MediaResolution {
	p.eventMu.Lock()
	defer p.eventMu.Unlock()
	return p.registry.ResolveMediaEndpointsForCapture(p.endpointKey(sourceEndpoint, scope), p.endpointKey(destinationEndpoint, scope), p.pendingCompletion)
}

// AssociateEndpoint associates a media endpoint with an existing call.
func (p *Processor) AssociateEndpoint(callID, endpoint string) {
	if callID == "" || endpoint == "" || p.getOrCreateCall(callID) == nil {
		return
	}
	p.registerRTPPort(p.callKey(callID, ""), p.endpointKey(endpoint, ""))
}

// CleanupCallPorts removes all port-to-callID mappings for a given callID.
// This should be called when a call ends to prevent port collisions with new calls.
func (p *Processor) CleanupCallPorts(callID string) {
	callID = p.callKey(callID, "")
	p.mu.Lock()
	defer p.mu.Unlock()

	_, exists := p.calls[callID]
	if !exists {
		return
	}

	p.registry.DissociateEndpoints(callID)
}

// CompleteCall reports that SIP confirmed a terminal dialog. Standalone
// processors remove attribution immediately; processors with an external
// completion handler retain it through that coordinator's trailing-media grace
// period.
func (p *Processor) CompleteCall(callID string) {
	p.completeCall(p.callKey(callID, ""), callregistry.Lifetime{})
}
func (p *Processor) CompleteCallLifetime(callID string, lifetime callregistry.Lifetime) {
	p.completeCall(p.callKey(callID, ""), lifetime)
}
func (p *Processor) completeCall(callID string, expected callregistry.Lifetime) {
	p.completeObservedLegacyCall(callID, expected, nil)
}

func (p *Processor) completeObservedLegacyCall(callID string, expected callregistry.Lifetime, observation *CallMetadata) {
	p.eventMu.Lock()
	if observation != nil {
		p.mu.RLock()
		state := p.calls[callID]
		current := state != nil && state.metadata == observation && !state.dialog.Known()
		p.mu.RUnlock()
		if !current {
			p.eventMu.Unlock()
			return
		}
	}
	current, exists := p.registry.Call(callID)
	if !exists || (expected.Session != 0 && current.Lifetime != expected) {
		p.eventMu.Unlock()
		return
	}
	if p.completionHandler != nil {
		if _, pending := p.pendingCompletion[callID]; pending {
			p.eventMu.Unlock()
			return
		}
		call, exists := p.registry.Call(callID)
		if !exists {
			p.eventMu.Unlock()
			return
		}
		p.pendingCompletion[callID] = callregistry.EndCompleted
		p.mu.Lock()
		if state := p.calls[callID]; state != nil {
			state.cancelCompletion()
			state.localSelectionClosed = true
		}
		p.mu.Unlock()
		handler := p.completionHandler
		p.eventMu.Unlock()
		handler(call, callregistry.EndCompleted)
		return
	}
	p.finalizeCallKeyLifetimeLocked(callID, current.Lifetime)
	p.eventMu.Unlock()
}

// FinalizeCallCleanup removes a call after an external lifecycle coordinator
// has crossed its atomic finalization boundary.
func (p *Processor) FinalizeCallCleanup(callID string) {
	callID = p.callKey(callID, "")
	p.eventMu.Lock()
	reason := p.pendingCompletion[callID]
	p.eventMu.Unlock()
	if reason == "" {
		reason = callregistry.EndCompleted
	}
	p.removeCall(callID, reason)
}

func (p *Processor) removeCall(callID string, reason callregistry.EndReason) {
	p.eventMu.Lock()
	defer p.eventMu.Unlock()
	p.mu.Lock()
	_, exists := p.calls[callID]
	if exists {
		if state := p.calls[callID]; state != nil {
			if reason != callregistry.EndShutdown {
				p.retireNativeOriginLocked(state, p.config.ObservationClock.Now())
			}
			state.release()
		}
		delete(p.calls, callID)
		delete(p.pendingCompletion, callID)
	}
	p.mu.Unlock()
	if exists {
		p.registry.Remove(callID, reason)
	}
}

// touchCalls refreshes activity for valid RTP belonging to tracked calls.
func (p *Processor) touchCalls(callIDs []string, physical ...time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.config.ObservationClock.Now()
	captured := now
	if len(physical) > 0 {
		captured = physical[0]
	}
	for _, callID := range callIDs {
		if state, ok := p.calls[callID]; ok {
			state.lastUpdated = now
			state.info.LastUpdated = captured
			p.registry.Touch(callID, captured)
		}
	}
}

// updateCallState updates the state and metadata for a call.
func (p *Processor) updateCallState(callID, state string, metadata *CallMetadata) {
	if err := p.updateCallStateRetained(callID, state, metadata, nil); err != nil {
		panic(err)
	}
}

// updateCallStateRetained transfers a reference to the precharged metadata
// allocation into this exact call lifetime. The registry observation serializes
// lifetime replacement with eventMu before calling this helper.
func (p *Processor) updateCallStateRetained(callID, state string, metadata *CallMetadata, lease *sipretention.Lease) error {
	var retained *sipretention.Lease
	var err error
	if lease != nil {
		retained, err = lease.Retain()
		if err != nil {
			return err
		}
	}
	p.updateCallStateOwned(callID, state, metadata, retained)
	return nil
}

// updateCallStateOwned consumes an already reserved handle without allocating.
func (p *Processor) updateCallStateOwned(callID, state string, metadata *CallMetadata, retained *sipretention.Lease, physical ...time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var old *sipretention.Lease
	if callState, exists := p.calls[callID]; exists {
		callState.info.State = state
		now := p.config.ObservationClock.Now()
		captured := now
		if len(physical) > 0 {
			captured = physical[0]
		}
		callState.info.LastUpdated = captured
		callState.lastUpdated = now
		if metadata != nil {
			old = callState.retention
			callState.metadata, callState.retention = metadata, retained
			retained = nil
			callState.info.From, callState.info.To = metadata.From, metadata.To
		}
		p.registry.UpsertKey(callID, callState.info)
	}
	old.Release()
	retained.Release()
}

// Ensure Processor implements VoIPProcessor.
var _ VoIPProcessor = (*Processor)(nil)
var _ callregistry.Registry = (*Processor)(nil)

// ProcessPacketInfo preserves capture provenance for local-only admission and
// observation domains. Process remains available for callers without provenance.
func (p *Processor) ProcessPacketInfo(info capture.PacketInfo) *ProcessResult {
	return p.processPacketInfo(info, true)
}

func (p *Processor) processPacketInfo(info capture.PacketInfo, completeTerminal bool) *ProcessResult {
	p.cleanupExpiredCalls()
	packet := info.Packet
	if packet == nil {
		return nil
	}
	kind := pipeline.SourceLiveCapture
	if capture.ExpiryClockDomain(info) == clockdomain.Replay {
		kind = pipeline.SourcePCAPReplay
	}
	envelope := captureadapter.FromPacketInfo(info, kind)
	if kind == pipeline.SourcePCAPReplay && p.config.FileCorrelationIsolation || kind == pipeline.SourceLiveCapture && p.config.LiveCorrelationIsolation {
		envelope.Source.NativeCallDomain = p.fileCorrelationDomain
		envelope.Source.NativeCallDomainKnown = p.fileCorrelationDomainKnown
	}
	if layer := packet.Layer(layers.LayerTypeUDP); layer != nil {
		udp := layer.(*layers.UDP)
		if result := p.detectRTPInEnvelope(packet, udp, envelope, kind == pipeline.SourcePCAPReplay); result != nil {
			return result
		}
		return p.detectSIPWithEnvelope(packet, udp, udp.Payload, completeTerminal, envelope)
	}
	if layer := packet.Layer(layers.LayerTypeTCP); layer != nil {
		return p.detectSIPWithEnvelope(packet, nil, layer.(*layers.TCP).Payload, completeTerminal, envelope)
	}
	return nil
}

// CallRegistry exposes the instance-owned authoritative association registry to
// local composition. Remote processor analysis must never install local admission.
func (p *Processor) CallRegistry() *callregistry.Core { return p.registry }

// SetMetadataObserver must be wired before this instance starts processing packets.
func (p *Processor) SetMetadataObserver(observer sipflow.MetadataObserver) error {
	return p.sipFlow.SetMetadataObserver(observer)
}

// FinalizeCallLifetime retires only the immutable local lifetime captured by a
// domain completion timer. A delayed callback cannot remove reused Call-ID state.
func (p *Processor) FinalizeCallLifetime(callID string, lifetime callregistry.Lifetime) {
	p.FinalizeCallScopeLifetime(callID, "", lifetime)
}

func (p *Processor) finalizeCallKeyLifetime(callID string, lifetime callregistry.Lifetime) {
	p.eventMu.Lock()
	defer p.eventMu.Unlock()
	p.finalizeCallKeyLifetimeLocked(callID, lifetime)
}

func (p *Processor) finalizeCallKeyLifetimeLocked(callID string, lifetime callregistry.Lifetime) {
	p.mu.Lock()
	call, exists := p.registry.Call(callID)
	if !exists || call.Lifetime != lifetime {
		p.mu.Unlock()
		return
	}
	reason := p.pendingCompletion[callID]
	if reason == "" {
		reason = callregistry.EndCompleted
	}
	if state := p.calls[callID]; state != nil {
		if reason != callregistry.EndShutdown {
			p.retireNativeOriginLocked(state, p.config.ObservationClock.Now())
		}
		state.release()
	}
	delete(p.calls, callID)
	delete(p.pendingCompletion, callID)
	p.mu.Unlock()
	p.registry.Remove(callID, reason)
}

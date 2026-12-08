// Package source - LocalSource Implementation
//
// LocalSource implements the PacketSource interface for capturing packets
// from local network interfaces. It is used for standalone "tap" mode where
// the processor captures packets directly without remote hunters.
//
// Architecture:
//
//	Interface → gopacket → LocalSource.captureLoop() → batching → Batches() channel → Processor
//
// The source reuses the capture package for packet capture and optionally
// supports application-layer filtering via ApplicationFilter (GPU/CPU).
package source

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/fragmenttelemetry"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/endorses/lippycat/internal/pkg/sysmetrics"
	"github.com/endorses/lippycat/internal/pkg/tcpsipcount"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/spf13/viper"
)

// ApplicationFilter provides application-layer packet filtering.
// This interface is satisfied by hunter.ApplicationFilter.
type ApplicationFilter interface {
	// MatchPacket checks if a packet matches any filter.
	MatchPacket(packet gopacket.Packet) bool

	// MatchPacketWithIDs checks if a packet matches any filters and returns the matched filter IDs.
	// Used for LI correlation to map matched filters back to intercept task XIDs.
	MatchPacketWithIDs(packet gopacket.Packet) (matched bool, filterIDs []string)
	MatchPacketLevelWithIDs(packet gopacket.Packet) (matched bool, filterIDs []string)
}

// VoIPProcessor is an alias for voipprocessor.SourceAdapter.
// It provides VoIP packet processing for SIP/RTP detection.
type VoIPProcessor = *voipprocessor.SourceAdapter

// InjectedPacket represents a packet with pre-attached metadata
// for injection into the batch processing pipeline.
// Used by TCP SIP handlers to inject reassembled packets with metadata.
type InjectedPacket struct {
	LocalSIPSelected bool
	// LocalSignalling records the original live default-policy parser decision.
	LocalSignalling  *LocalSignallingSelection
	injectionBarrier *tcpInjectionBarrier

	// A native SIP producer records its remote lookup even when it found no
	// rule. The queued injection cannot acquire later dialog attribution.
	RemoteSignallingEvaluated bool
	RemoteSignalling          *capturepolicy.RemoteCallAssociation
	// DirectSignallingProof records only predicates matched by the native
	// parser on this SIP message. It shares the injected result's lifetime.
	DirectSignallingProof capturepolicy.FilterSelectionProof
	// TCPOriginalsGeneration belongs to the physical live contributors. Zero
	// identifies a finite replay group or an injection without originals.
	TCPOriginalsGeneration uint64
	// NativeLiveTCPProvenance attests exact nonfragmented originals for events.
	NativeLiveTCPProvenance packetview.LiveTCPProvenance

	// ReleaseSIPResult ends buffer ownership on delivery or retirement without
	// completing a call. AfterProcess is reserved for processed lifecycle work.
	ReleaseSIPResult func()

	SIPRetentionOwner *sipretention.Owner

	CallLifetime callregistry.Lifetime
	// These native decisions may only be supplied by the local SIP registry.
	CallLifecycleRejected      bool
	CallLifecycleRetired       bool
	CallLifecycleSignalingOnly bool
	PacketInfo                 capture.PacketInfo
	Metadata                   *data.PacketMetadata
	// AfterProcess runs after the packet's batch has traversed the processor
	// pipeline. It is used for lifecycle transitions that must follow the final
	// packet's processing and synchronous output writes.
	AfterProcess func()
}

// LocalSignallingSelection holds only the predicates observed on a default live
// TCP message and its original call. The native SIP lease owns these maps.
type LocalSignallingSelection struct {
	Unfiltered        bool
	Direct, Inherited capturepolicy.FilterSelectionProof
}

// TCPAssembler handles TCP packets for stream reassembly.
// This interface decouples LocalSource from specific TCP reassembly implementations.
type TCPAssembler interface {
	// AssemblePacket processes a TCP packet for stream reconstruction.
	// Returns true if the packet was handled (don't process further).
	AssemblePacket(pktInfo capture.PacketInfo) bool
}

// cachedFilterIDsForCall returns filter IDs inherited from exactly one call.
// Call attribution must be resolved before this helper is called; accepting a
// candidate slice here would make it too easy to reintroduce cross-call unions.
func (s *LocalSource) cachedFilterIDsForCall(callID string) []string {
	if callID == "" {
		return nil
	}
	cached, ok := s.callFilterCache.Load(callID)
	if !ok {
		return nil
	}
	if matcher, ok := s.appFilter.(capturepolicy.SelectionProofMatcher); ok {
		_, ids := matcher.CurrentSelection(cached.proof)
		return ids
	}
	return composeFilterIDs(cached.filterIDs, nil)
}

// composeFilterIDs returns the stable, deduplicated union of direct packet
// matches followed by IDs inherited from one authoritatively selected call.
func composeFilterIDs(direct, inherited []string) []string {
	filterIDs := make([]string, 0, len(direct)+len(inherited))
	seen := make(map[string]struct{}, len(direct)+len(inherited))
	for _, ids := range [][]string{direct, inherited} {
		for _, id := range ids {
			if id == "" {
				continue
			}
			if _, exists := seen[id]; exists {
				continue
			}
			seen[id] = struct{}{}
			filterIDs = append(filterIDs, id)
		}
	}
	return filterIDs
}

const credibleSIPStartLineLimit = 256

const ambiguousOwnershipWarningInterval = time.Minute

func mediaFlowHash(packet gopacket.Packet) string {
	if packet == nil || packet.NetworkLayer() == nil || packet.TransportLayer() == nil {
		return "unavailable"
	}
	endpoints := []string{
		packet.NetworkLayer().NetworkFlow().Src().String() + ":" + packet.TransportLayer().TransportFlow().Src().String(),
		packet.NetworkLayer().NetworkFlow().Dst().String() + ":" + packet.TransportLayer().TransportFlow().Dst().String(),
	}
	sort.Strings(endpoints)
	sum := sha256.Sum256([]byte(endpoints[0] + "\x00" + endpoints[1]))
	return hex.EncodeToString(sum[:8])
}

func (s *LocalSource) warnAmbiguousOwnership(packet gopacket.Packet) {
	now := time.Now().UnixNano()
	last := s.lastAmbiguousOwnershipWarning.Load()
	if last != 0 && now-last < ambiguousOwnershipWarningInterval.Nanoseconds() {
		return
	}
	if !s.lastAmbiguousOwnershipWarning.CompareAndSwap(last, now) {
		return
	}
	logger.Warn("RTP ownership is ambiguous; suppressing identity inheritance",
		"resolution", "ambiguous",
		"flow_hash", mediaFlowHash(packet))
}

// hasCredibleSIPStartLine conservatively recognizes a bounded SIP request or
// response start line without converting packet data to strings or allocating.
func hasCredibleSIPStartLine(packet gopacket.Packet) bool {
	if packet == nil || packet.TransportLayer() == nil {
		return false
	}
	payload := packet.TransportLayer().LayerPayload()
	if len(payload) == 0 {
		return false
	}
	if len(payload) > credibleSIPStartLineLimit {
		payload = payload[:credibleSIPStartLineLimit]
	}
	lineEnd := bytes.IndexByte(payload, '\n')
	if lineEnd < 0 {
		return false
	}
	line := payload[:lineEnd]
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	if bytes.HasPrefix(line, []byte("SIP/2.0 ")) {
		status := line[len("SIP/2.0 "):]
		return len(status) >= 3 && status[0] >= '1' && status[0] <= '6' &&
			status[1] >= '0' && status[1] <= '9' && status[2] >= '0' && status[2] <= '9' &&
			(len(status) == 3 || status[3] == ' ')
	}

	space := bytes.IndexByte(line, ' ')
	if space <= 0 || !credibleSIPMethod(line[:space]) {
		return false
	}
	rest := line[space+1:]
	version := bytes.LastIndex(rest, []byte(" SIP/2.0"))
	return version > 0 && version+len(" SIP/2.0") == len(rest) &&
		bytes.IndexByte(rest[:version], ' ') < 0
}

func credibleSIPMethod(method []byte) bool {
	for _, known := range [...][]byte{
		[]byte("ACK"), []byte("BYE"), []byte("CANCEL"), []byte("INFO"),
		[]byte("INVITE"), []byte("MESSAGE"), []byte("NOTIFY"), []byte("OPTIONS"),
		[]byte("PRACK"), []byte("PUBLISH"), []byte("REFER"), []byte("REGISTER"),
		[]byte("SUBSCRIBE"), []byte("UPDATE"),
	} {
		if bytes.Equal(method, known) {
			return true
		}
	}
	return false
}

// LocalSource captures packets from local network interfaces.
// It implements the PacketSource interface for standalone capture mode.
type LocalSource struct {
	retainFragmentOriginals atomic.Bool
	fragmentPolicy          fragmentPolicy

	holdingRegistry *packetqueuetelemetry.HoldingRegistry
	stagingHolding  *packetqueuetelemetry.HoldingToken
	sipRetention    *sipretention.Owner

	sipRetentionErrorOnce sync.Once

	smsMu                           sync.Mutex
	smsConfig                       smsflow.Config
	smsFiltering                    bool
	smsFlow                         *smsflow.Controller
	smsGeneration                   atomic.Uint64
	smsPolicyOwner                  *byte // replaced with each selection owner under mu
	smsBoundaryTime                 atomic.Int64
	learnedPolicySnapshot           func() ([]byte, error)
	policyBatchMu                   sync.Mutex
	currentBatchSignedCapturePolicy []byte
	learnedRuntime                  *core.Runtime
	learnedBaseUnrestricted         bool
	validateLearnedProof            func(*pipeline.PacketEnvelope) bool
	observationDomains              atomic.Pointer[map[string]mediaadmission.DomainID]
	radiusProcessor                 *radius.CaptureProcessor
	// Configuration
	config                LocalSourceConfig
	configError           error
	forwardingPayloadPool *payloadbudget.Pool
	observationClock      atomic.Pointer[observationclock.Clock]
	smsObservationClock   *observationclock.Clock
	observationClockFixed bool
	finalObservation      time.Time
	finalObservationKnown bool
	finitePayload         *finiteRawPayloadGate
	finitePayloadFailed   atomic.Bool
	replayPassBoundaries  bool
	replayPassRearm       func(context.Context, uint32) error
	captureEpoch          atomic.Pointer[string]
	firstCaptureEpoch     atomic.Pointer[string]
	currentReplayPass     atomic.Uint32
	pendingReplayPass     atomic.Uint32
	fragmentOwner         atomic.Pointer[sourceFragmentOwner]

	// Capture state (packetBuffer is atomic: Stats() reads it concurrently with Start())
	packetBuffer atomic.Pointer[capture.PacketBuffer]
	initialLanes *capture.PreparedPacketLanes // boundaryMu, before first activation
	// captureTelemetryMu makes retiring one buffer and publishing its replacement
	// atomic to Stats()/batch snapshots. PacketBuffer counters are per-buffer;
	// retired totals preserve the longer-lived PacketSource counter contract.
	captureTelemetryMu sync.RWMutex
	captureObserved    *capture.PacketBuffer
	captureLast        capture.BufferObservation
	captureCtx         context.Context
	captureCancel      context.CancelFunc
	captureDone        chan struct{}
	retiredLiveCapture chan struct{}
	liveBoundary       clockdomain.CaptureBoundary
	liveBoundaryNow    func() time.Time // Wall time for unstamped compatibility inputs.
	batchingDone       chan struct{}
	boundaryMu         sync.Mutex
	captureLinks       []layers.LinkType // Confirmed live link types, protected by mu.
	captureError       chan error
	capturePredicate   *bpfutil.Predicate
	offlineErrorMu     sync.Mutex
	offlineError       error
	offlineCleanupMu   sync.Mutex

	// Batching
	publicationMu sync.Mutex // Finite batch sequence/publication order, never held during completion callbacks.
	batchMu       sync.Mutex
	currentBatch  []*pipeline.PacketEnvelope
	// currentBatchAfterProcess is protected by batchMu and moves atomically
	// with currentBatch into the emitted PacketBatch.
	currentBatchAfterProcess []func()
	currentBatchPolicyChecks map[*pipeline.PacketEnvelope]queuedPolicyCheck
	batchSeq                 uint64

	// Packet batch channel for processing
	batches         chan *PacketBatch
	batchQueueEpoch string

	// Optional filtering
	appFilter       ApplicationFilter
	selectionPolicy callregistry.SelectionPolicy
	// packetDemand reports whether a configured output needs captured packets.
	// The callback is read under mu and invoked without holding the source lock.
	packetDemand func() bool

	// Optional VoIP processing for SIP/RTP metadata extraction
	voipProcessor             VoIPProcessor
	localSIPSelectionRequired bool
	voipPolicies              capturepolicy.CapturePolicies
	remoteMediaResolver       capturepolicy.RemoteMediaResolver

	// Optional DNS processing for DNS parsing and tunneling detection
	dnsProcessor DNSProcessor

	// Optional TCP packet injection channel for TCP SIP reassembly
	// When set, TCP SIP packets with metadata are received from this channel
	tcpInjectionChan <-chan InjectedPacket

	// Optional TCP assembler for TCP stream reassembly (e.g., TCP SIP)
	// When set, TCP packets are routed to the assembler instead of direct processing
	tcpAssembler TCPAssembler

	nativePacketProcessor NativePacketProcessor
	nativePacketFinished  bool

	// Optional bounded TCP SIP telemetry supplied by the VoIP composition root.
	tcpStreamTelemetryProvider func() TCPStreamTelemetry
	tcpDiagnostics             *tcpsipcount.Owner

	// Stats tracking
	stats *AtomicStats
	// lastAmbiguousOwnershipWarning rate-limits a single bounded warning stream;
	// endpoint values are represented only by a short one-way flow hash.
	lastAmbiguousOwnershipWarning atomic.Int64

	// LI: CallID → filterIDs cache for RTP packets
	// SIP packets that match LI filters store their CallID→filterIDs mapping,
	// so RTP packets for the same call can inherit the filter IDs.
	callFilterCache *callFilterCache

	// Lifecycle
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// State
	started             bool
	stopped             bool
	initialCaptureReady chan struct{}
	confirmedCapture    atomic.Pointer[confirmedCapture]
	// Resolved by Start before any owner goroutine; policy restarts reuse it.
	detectionWorkers int
	mu               sync.Mutex
}

// LocalSourceConfig contains configuration for LocalSource.
type LocalSourceConfig struct {
	// OfflineFiles selects one finite argument-order pass; it excludes live sources.
	OfflineFiles []string
	// OfflinePasses is a positive finite count; nil selects one pass.
	OfflinePasses       *uint32
	OfflineReaderLimits *capture.OfflineReaderLimits
	OfflinePace         bool
	ESPConfig           *capture.OfflineESPConfig
	IPv4Defrag          capture.IPv4DefragConfig
	IPv6Defrag          capture.IPv6DefragConfig

	// FilterInstaller installs an optional composed filter on every capture generation.
	FilterInstaller capture.FilterInstaller
	AdmissionStatus mediaadmission.StatusProvider
	// CaptureInterfaces optionally supplies fresh, owned interfaces for each
	// capture generation. Embedders can provide virtual or deterministic sources;
	// nil opens the configured live Interfaces. Set before constructing the source.
	CaptureInterfaces func() []pcaptypes.PcapInterface
	// RetainFileConnFragments retains file fragment contributors for native connection logs.
	RetainFileConnFragments bool
	// RetainLiveConnFragments requests local connection accounting for directly selected VoIP UDP.
	RetainLiveConnFragments bool
	// RetainLiveTCPOriginals enables local physical output for eligible live TCP SIP.
	RetainLiveTCPOriginals bool
	RADIUSPorts            []uint16
	RADIUSScope            radius.CaptureScope
	RADIUSCorrelation      radius.CorrelatorConfig
	RADIUSMatcher          radius.ObservationMatcher
	// Interfaces to capture from (e.g., "eth0", "eth0,eth1")
	Interfaces []string

	// BPFFilter is the initial BPF filter expression
	BPFFilter string

	// Snaplen requests captured bytes per packet; zero selects the live backend default.
	Snaplen int

	// KernelBufferBytes pins the live receive buffer across capture generations.
	// Nil leaves the backend in control; nonpositive values select its default.
	KernelBufferBytes *int

	// BatchSize is the number of packets per batch (default: 100)
	BatchSize int

	// BatchTimeout is the maximum time to wait before sending a partial batch
	BatchTimeout time.Duration

	// BufferSize is the packet buffer size (default: 10000)
	BufferSize int

	// CapturePayloadBytes bounds retained capture INPUT payload, shared across sources.
	CapturePayloadBytes uint64
	// ForwardingPayloadBytes bounds queue-owned raw packet backing arrays. Typed zero selects the default.
	ForwardingPayloadBytes uint64

	// SIPBufferSize is the SIP priority buffer size. Zero matches BufferSize.
	SIPBufferSize int

	// SIPPriority configures scheduling hints; it never grants output authority.
	SIPPriority capture.SIPPriorityConfig

	// BatchBuffer is the channel buffer size for batches (default: 1000)
	BatchBuffer int

	// ProcessorID is the processor's ID, used for virtual hunter ID generation.
	// When set, SourceID() returns "{ProcessorID}-local" instead of "local".
	ProcessorID string

	// ProtocolMode indicates the capture protocol mode (e.g., "generic", "voip", "dns", "email", "http", "tls").
	// Used for TUI display and filter validation.
	ProtocolMode string

	// IncludeHTTPHeaders controls whether protocol enrichment retains complete
	// HTTP header maps. Resolve this once during command composition; packet
	// processing must not perform configuration lookups on the hot path.
	IncludeHTTPHeaders bool

	// CallFilterCacheSize bounds retained selected-call filter attribution.
	CallFilterCacheSize int
}

// DefaultLocalSourceConfig returns a LocalSourceConfig with sensible defaults.
func DefaultLocalSourceConfig() LocalSourceConfig {
	return LocalSourceConfig{
		BatchSize:           100,
		BatchTimeout:        100 * time.Millisecond,
		BufferSize:          10000,
		CapturePayloadBytes: capture.DefaultInputPayloadBytes,
		SIPBufferSize:       0,
		BatchBuffer:         1000,
		CallFilterCacheSize: defaultCallFilterCacheSize,
	}
}

// NewLocalSource creates a new LocalSource for local packet capture.
func NewLocalSource(cfg LocalSourceConfig) *LocalSource {
	s, err := NewLocalSourceChecked(cfg)
	if err == nil {
		return s
	}
	// Compatibility callers still receive an owner, but invalid resources never
	// reach allocation or capture startup. Its consumer is already terminal.
	batches := make(chan *PacketBatch)
	close(batches)
	return &LocalSource{config: cfg, configError: err, batches: batches, stats: newLocalAtomicStats(), callFilterCache: newCallFilterCache(defaultCallFilterCacheSize)}
}

// NewLocalSourceChecked rejects invalid resource configuration before allocating
// packet queues, protocol state, or capture owners.
func NewLocalSourceChecked(cfg LocalSourceConfig) (*LocalSource, error) {
	var err error
	cfg, err = NormalizeLocalSourceConfig(cfg)
	if err != nil {
		return nil, err
	}
	currentBatch, batches, err := prepareLocalBatchStorage(cfg.BatchSize, cfg.BatchBuffer)
	if err != nil {
		return nil, err
	}
	initialLanes, err := capture.PreparePacketLanes(capture.PacketBufferConfig{RegularCapacity: cfg.BufferSize, SIPCapacity: cfg.SIPBufferSize})
	if err != nil {
		return nil, err
	}
	cfg.SIPPriority = cfg.SIPPriority.Clone()
	cfg.OfflineFiles = append([]string(nil), cfg.OfflineFiles...)
	if cfg.OfflinePasses != nil {
		passes := *cfg.OfflinePasses
		cfg.OfflinePasses = &passes
	}
	if cfg.OfflineReaderLimits != nil {
		value := *cfg.OfflineReaderLimits
		cfg.OfflineReaderLimits = &value
	}
	cfg.Interfaces = append([]string(nil), cfg.Interfaces...)
	if cfg.ESPConfig != nil {
		value := *cfg.ESPConfig
		cfg.ESPConfig = &value
	}
	scope := cfg.RADIUSScope
	if scope.OriginNodeID == "" {
		scope.OriginNodeID = "local"
		if cfg.ProcessorID != "" {
			scope.OriginNodeID = cfg.ProcessorID + "-local"
		}
	}
	clock := observationclock.NewLive(nil)
	if len(cfg.OfflineFiles) > 0 {
		clock = observationclock.NewReplay()
	}
	smsClock := clock
	if clock.Replay() {
		smsClock = observationclock.NewReplay()
	}
	s := &LocalSource{
		liveBoundaryNow:         time.Now,
		learnedBaseUnrestricted: cfg.BPFFilter == "",
		config:                  cfg,
		smsObservationClock:     smsClock,
		selectionPolicy:         callregistry.StickySelectionPolicy{},
		captureError:            make(chan error, 1),
		initialCaptureReady:     make(chan struct{}),
		initialLanes:            initialLanes,
		currentBatch:            currentBatch,
		batches:                 batches,
	}
	s.observationClock.Store(clock)
	radiusConfig := cfg.RADIUSCorrelation
	if radiusConfig.Now == nil {
		radiusConfig.Now = s.radiusLiveNow
	}
	s.radiusProcessor, err = radius.NewLiveCaptureProcessor(scope, radiusConfig, cfg.RADIUSPorts...)
	if err != nil {
		return nil, fmt.Errorf("initialize RADIUS capture: %w", err)
	}
	s.forwardingPayloadPool = payloadbudget.New(cfg.ForwardingPayloadBytes)
	s.holdingRegistry = packetqueuetelemetry.NewHoldingRegistry()
	s.batchQueueEpoch = rand.Text()
	s.stats = newLocalAtomicStats()
	s.callFilterCache = newCallFilterCacheWithClock(cfg.CallFilterCacheSize, clock)
	s.initializeHoldings()
	s.finitePayload = newFiniteRawPayloadGate(s.forwardingPayloadPool, s.sendBatch)
	if len(cfg.OfflineFiles) != 0 {
		s.currentReplayPass.Store(1)
		s.pendingReplayPass.Store(1)
	}
	return s, nil
}

// SetPacketDemand sets a dynamic output-demand callback before Start. A nil
// callback preserves unconditional processing for standalone source consumers.
// Packets received while demand is false still contribute to capture statistics,
// but bypass analysis, filtering, normalization, and batching. Already admitted
// batches retain their normal processing and lifecycle completion semantics.
func (s *LocalSource) SetPacketDemand(demand func() bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.packetDemand = demand
}

func (s *LocalSource) hasPacketDemand() bool {
	s.mu.Lock()
	demand := s.packetDemand
	s.mu.Unlock()
	return demand == nil || demand()
}

// SetApplicationFilter sets an optional application-layer filter.
// Packets not matching the filter will be dropped before batching.
// Pass nil to disable filtering (all packets pass through).
func (s *LocalSource) SetApplicationFilter(filter ApplicationFilter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appFilter = filter
	s.smsPolicyOwner = new(byte)
	if s.started {
		if err := s.bindLiveFragmentPolicyLocked(); err != nil {
			s.reportCaptureFault(err)
		}
	}
}

// SetSelectionPolicy sets the topology's call-selection inheritance policy.
func (s *LocalSource) SetSelectionPolicy(policy callregistry.SelectionPolicy) {
	if policy == nil {
		policy = callregistry.StickySelectionPolicy{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.selectionPolicy = policy
	s.smsPolicyOwner = new(byte)
}

// SetVoIPProcessor sets an optional VoIP processor for SIP/RTP detection.
// When set, packets are processed for VoIP metadata which is attached to
// the CapturedPacket.Metadata field for downstream per-call PCAP writing.
// Pass nil to disable VoIP processing.
func (s *LocalSource) SetVoIPProcessor(processor VoIPProcessor) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.voipProcessor = processor
	s.smsPolicyOwner = new(byte)
	if processor != nil {
		processor.AddSelectionLifecycleObserver(s)
	}
}

// OnCallStarted implements callregistry.LifecycleObserver. A reused Call-ID
// must earn a fresh selection decision rather than inheriting stale filter IDs.
func (s *LocalSource) OnCallStarted(call callregistry.Call) {
	s.callFilterCache.Delete(call.CallID)
}

// OnCallEnded removes selection attribution at every registry end boundary.
func (s *LocalSource) OnCallEnded(call callregistry.Call, _ callregistry.EndReason) {
	s.callFilterCache.Delete(call.CallID)
}

// CleanupCallPorts clears all call-scoped attribution owned by the local
// capture path at the processor's shared finalization boundary.
func (s *LocalSource) CleanupCallPorts(callID string) {
	s.mu.Lock()
	processor := s.voipProcessor
	s.mu.Unlock()
	if processor != nil {
		processor.CleanupCallPorts(callID)
		return
	}
	s.callFilterCache.Delete(callID)
}

// GetVoIPProcessor returns the VoIP processor if set.
// Returns nil if no VoIP processor is configured.
func (s *LocalSource) GetVoIPProcessor() VoIPProcessor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.voipProcessor
}

// SetDNSProcessor sets an optional DNS processor for DNS parsing and tunneling detection.
// When set, DNS packets are parsed and metadata is attached to the CapturedPacket.
// Pass nil to disable DNS processing.
func (s *LocalSource) SetDNSProcessor(processor DNSProcessor) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dnsProcessor = processor
	advanceDNSCaptureBoundary(processor, s.liveBoundary)
}

// GetDNSProcessor returns the DNS processor if set.
// Returns nil if no DNS processor is configured.
func (s *LocalSource) GetDNSProcessor() DNSProcessor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dnsProcessor
}

// SetTCPInjectionChannel sets a channel for receiving TCP packets with pre-attached metadata.
// This is used for TCP SIP reassembly where complete SIP messages spanning multiple TCP
// segments need to be processed and injected into the batch with proper metadata.
// The channel should send InjectedPacket structs with PacketInfo and Metadata already set.
func (s *LocalSource) SetTCPInjectionChannel(ch <-chan InjectedPacket) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tcpInjectionChan = ch
}

// SetTCPAssembler sets a TCP assembler for TCP stream reassembly.
// When set, TCP packets are routed to the assembler instead of direct processing.
// This is used for TCP SIP reassembly where SIP messages span multiple TCP segments.
// The assembler should buffer packets and call back with complete messages.
func (s *LocalSource) SetTCPAssembler(assembler TCPAssembler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tcpAssembler = assembler
}

// EnsureTCPDiagnostics creates the source runtime's TCP diagnostic lifetime at
// protocol composition. Joined pass/domain/shard replacements share this owner.
func (s *LocalSource) EnsureTCPDiagnostics() *tcpsipcount.Owner {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tcpDiagnostics == nil {
		s.tcpDiagnostics = tcpsipcount.New()
		owner := s.tcpDiagnostics
		s.tcpStreamTelemetryProvider = func() TCPStreamTelemetry {
			snapshot := owner.Snapshot()
			return TCPStreamTelemetry{
				CounterEpoch: snapshot.CounterEpoch, CountersSaturated: snapshot.CountersSaturated,
				EstablishedIdleRetentions: snapshot.EstablishedIdleRetentions,
				PreRearmDiscardedChunks:   snapshot.PreRearmDiscardedChunks,
				RearmRejectedChunks:       snapshot.RearmRejectedChunks,
				RearmKeepaliveChunks:      snapshot.RearmKeepaliveChunks,
				OrphanControls:            snapshot.OrphanControls,
				AcceptRejectedControls:    snapshot.AcceptRejectedControls,
				ReplacementDroppedBytes:   snapshot.ReplacementDroppedBytes,
			}
		}
	}
	return s.tcpDiagnostics
}

// SetTCPStreamTelemetryProvider exposes bounded TCP SIP recovery counters
// without importing the VoIP package into the generic source layer.
func (s *LocalSource) SetTCPStreamTelemetryProvider(provider func() TCPStreamTelemetry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tcpStreamTelemetryProvider = provider
}

func (s *LocalSource) tcpStreamTelemetry() TCPStreamTelemetry {
	s.mu.Lock()
	provider := s.tcpStreamTelemetryProvider
	s.mu.Unlock()
	if provider == nil {
		return TCPStreamTelemetry{}
	}
	return provider()
}

func (s *LocalSource) captureHeartbeatFields() []any {
	telemetry := s.tcpStreamTelemetry()
	return []any{
		"tcp_established_idle_retentions", telemetry.EstablishedIdleRetentions,
		"tcp_pre_rearm_discarded_chunks", telemetry.PreRearmDiscardedChunks,
		"tcp_rearm_rejected_chunks", telemetry.RearmRejectedChunks,
		"tcp_rearm_keepalive_chunks", telemetry.RearmKeepaliveChunks,
		"tcp_orphan_controls", telemetry.OrphanControls,
		"tcp_accept_rejected_controls", telemetry.AcceptRejectedControls,
		"tcp_replacement_dropped_bytes", telemetry.ReplacementDroppedBytes,
	}
}

func (s *LocalSource) newPacketBuffer() (*capture.PacketBuffer, error) {
	var liveNow func() time.Time
	if clock := s.ObservationClock(); clock != nil && !clock.Replay() {
		liveNow = clock.Now
	}
	prepared := s.initialLanes
	s.initialLanes = nil
	packetBuffer, err := capture.NewPacketBufferWithConfig(s.ctx, capture.PacketBufferConfig{
		PreparedLanes:         prepared,
		RegularCapacity:       s.config.BufferSize,
		LiveObservationNow:    liveNow,
		InputPayloadBytes:     s.config.CapturePayloadBytes,
		ForwardingPayloadPool: s.forwardingPayloadPool,
		SIPCapacity:           s.config.SIPBufferSize,
		SIPPriority:           s.config.SIPPriority,
	})
	if err != nil {
		return nil, fmt.Errorf("sip_buffer_size: %w", err)
	}
	packetBuffer.SetHeartbeatFieldsProvider(s.captureHeartbeatFields)
	return packetBuffer, nil
}

// Start owns live capture until cancellation, or the configured finite passes through
// EOF/error and accepted-prefix batch drain. Every owner exit closes Batches.
func (s *LocalSource) Start(ctx context.Context) (result error) {
	if s.configError != nil {
		return s.configError
	}
	s.boundaryMu.Lock()
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		s.boundaryMu.Unlock()
		return errors.New("local capture source is closed")
	}
	if s.started {
		s.mu.Unlock()
		s.boundaryMu.Unlock()
		return nil
	}
	s.started = true
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.mu.Unlock()
	// Every owner exit closes Batches, including an initial handle/filter failure.
	// The processor waits for that consumer before completing shutdown.
	startupLocked := true
	defer func() {
		if startupLocked {
			s.boundaryMu.Unlock()
		}
		s.boundaryMu.Lock()
		s.initialLanes = nil
		retiring := s.ctx.Err() != nil && !s.finitePayloadFailed.Load()
		s.mu.Lock()
		s.stopped = true
		s.started = false
		s.cancel()
		if s.captureCancel != nil {
			s.captureCancel()
		}
		owner, hasOwner := s.tcpAssembler.(TCPPolicyOwner)
		s.mu.Unlock()
		if hasOwner {
			owner.AbortCapture()
		}
		if pb := s.packetBuffer.Load(); pb != nil {
			pb.Close()
		}
		s.wg.Wait()
		result = errors.Join(result, s.finishNativeCapture())
		s.sendBatch()
		s.retryOfflineCleanup()
		s.closeForwardingPayloads(retiring)
		// Every capture generation and early fault callback has joined. Keep
		// the first genuine cause ahead of its induced cancellation, including
		// an error reported during final attachment cleanup.
		select {
		case failure := <-s.captureError:
			result = failure
		default:
		}
		if len(s.config.OfflineFiles) > 0 {
			s.offlineErrorMu.Lock()
			result = errors.Join(result, s.offlineError)
			s.offlineErrorMu.Unlock()
		}
		s.retireSMS(len(s.config.OfflineFiles) > 0 && result == nil)
		s.callFilterCache.Clear()
		s.radiusProcessor.Close()
		s.stagingHolding.Close()
		close(s.batches)
		s.boundaryMu.Unlock()
	}()

	s.mu.Lock()
	var nativeConfigError error
	if s.nativePacketProcessor != nil {
		nativeConfigError = s.validateNativePacketProcessorLocked()
	}
	s.mu.Unlock()
	if nativeConfigError != nil {
		return nativeConfigError
	}
	if err := s.validateOfflineConfig(); err != nil {
		return err
	}
	if len(s.config.OfflineFiles) > 0 {
		if err := s.freezeOfflineConfig(); err != nil {
			return err
		}
	} else if err := capture.ValidateIPDefragConfig(); err != nil {
		return fmt.Errorf("local capture fragment configuration: %w", err)
	}
	limits, err := detector.ResolveLimits(viper.GetViper())
	if err != nil {
		return fmt.Errorf("local capture detector configuration: %w", err)
	}
	if err := detector.CheckDefaultLimits(limits); err != nil {
		return fmt.Errorf("local capture detector configuration: %w", err)
	}

	workers := 1
	if len(s.config.OfflineFiles) == 0 {
		workers = getDetectionWorkerCount()
	}
	s.mu.Lock()
	if s.nativePacketProcessor != nil {
		workers = 1
	}
	s.detectionWorkers = workers
	s.mu.Unlock()

	packetBuffer, err := s.newPacketBuffer()
	if err != nil {
		s.mu.Lock()
		s.started = false
		s.cancel()
		s.mu.Unlock()
		return fmt.Errorf("start local capture: %w", err)
	}
	s.replacePacketBuffer(nil, packetBuffer)

	logger.Info("LocalSource starting",
		"interfaces", s.config.Interfaces,
		"batch_size", s.config.BatchSize)

	// Start system metrics collection (CPU/RAM monitoring)
	metricsCollector := sysmetrics.New()
	metricsCollector.Start(s.ctx)

	// Periodically update stats with system metrics
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer metricsCollector.Stop()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				s.stats.SetSystemMetrics(metricsCollector.Get())
			}
		}
	}()

	// Replay state ages only when its capture owner advances. Live cleanup is
	// periodic housekeeping; every lookup also enforces the exact deadline.
	if !s.ObservationClock().Replay() {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-s.ctx.Done():
					return
				case <-ticker.C:
					s.callFilterCache.Expire()
				}
			}
		}()
	}

	// All interface handles and filters must be ready before startup succeeds.
	s.mu.Lock()
	err = s.startCaptureLocked(s.config.BPFFilter, s.capturePredicate)
	s.mu.Unlock()
	if err != nil {
		return err
	}

	// Start batching goroutine
	s.batchingDone = make(chan struct{})
	s.wg.Add(1)
	go func() {
		defer close(s.batchingDone)
		s.batchingLoopWithWorkers(s.detectionWorkers)
	}()
	close(s.initialCaptureReady)
	s.boundaryMu.Unlock()
	startupLocked = false

	if len(s.config.OfflineFiles) > 0 {
		result = s.runOfflinePasses()
	} else {
		<-s.ctx.Done()
	}
	logger.Info("LocalSource stopped",
		"packets_captured", s.stats.packetsCaptured.Load(),
		"packets_forwarded", s.stats.packetsForwarded.Load(),
		"packets_dropped", s.droppedTotal())

	return result
}

// capturePackets starts the gopacket capture loop.
func (s *LocalSource) capturePackets(ctx context.Context, filter string, predicate *bpfutil.Predicate, done chan<- struct{}, ready chan<- captureStartResult) {
	defer s.wg.Done()
	defer close(done)
	if len(s.config.OfflineFiles) > 0 {
		s.captureOfflinePackets(ctx, filter, ready)
		return
	}

	// Build interface list
	var devices []pcaptypes.PcapInterface
	for _, iface := range s.config.Interfaces {
		for _, device := range strings.Split(iface, ",") {
			device = strings.TrimSpace(device)
			if device != "" {
				devices = append(devices, pcaptypes.CreateLiveInterface(device))
			}
		}
	}

	if s.config.CaptureInterfaces != nil {
		devices = s.config.CaptureInterfaces()
	}

	retainFragments := s.retainFragmentOriginals.Load() && s.config.ProtocolMode == "voip"
	started := false
	var fragments *sourceFragmentOwner
	var liveEpoch string
	var compiler *capture.CaptureCompilerLease
	err := capture.InitWithBufferReadyChecked(ctx, devices, filter, s.packetBuffer.Load(), func(links []layers.LinkType, err error) {
		started = err == nil
		ready <- captureStartResult{links: links, epoch: liveEpoch, compiler: compiler, err: err}
	}, capture.CaptureOptions{LivePredicate: livePredicate(filter, predicate), SourceNodeID: s.SourceID(), Snaplen: s.config.Snaplen, KernelBufferBytes: s.config.KernelBufferBytes, ReassembleIPFragments: s.config.ProtocolMode == "voip", FilterInstaller: s.config.FilterInstaller, RetainFragmentOriginals: retainFragments, RetainLiveUDPConnFragments: s.config.RetainLiveConnFragments && !retainFragments, RetainLiveTCPOriginals: s.config.RetainLiveTCPOriginals && s.config.ProtocolMode == "voip", PhysicalPolicyGeneration: s.fragmentPolicy.current, OnRuntimeError: s.reportCaptureFault, OnOriginalRecord: s.stats.AddCaptured,
		OnCaptureCompilerReady: func(lease *capture.CaptureCompilerLease) error {
			compiler = lease
			return nil
		},
		OnCaptureActivation: func(epoch string) error {
			fragments = s.beginFragmentDiagnostics(epoch, fragmenttelemetry.ModeLive)
			liveEpoch = epoch
			return nil
		},
		OnFragmentDiagnostics: func(snapshot capture.FragmentDiagnostics) { s.recordFragmentDiagnostics(fragments, snapshot) },
	})
	if !started {
		return
	} // Startup owner receives the checked, redacted cause.
	if err != nil {
		s.reportCaptureFault(err)
		return
	}
	if ctx.Err() != nil {
		return
	} // Intentional stop or joined old generation.
	allOffline := len(devices) > 0
	for _, device := range devices {
		offline, ok := device.(interface{ IsOffline() bool })
		if !ok || !offline.IsOffline() {
			allOffline = false
			break
		}
	}
	if allOffline {
		// Clean EOF ends this reader generation, not its external buffer owner.
		// Keep queued packets available for batching and policy replacement
		// until the caller stops the source.
		return
	}
	s.reportCaptureFault(errors.New("local capture stopped unexpectedly"))
}

// Can be called while a source lifecycle operation is waiting for its reader.
func (s *LocalSource) reportCaptureFault(err error) {
	if err == nil {
		return
	}
	select {
	case s.captureError <- err:
	default:
	}
	if s.cancel != nil {
		s.cancel()
	}
}

type captureStartResult struct {
	compiler *capture.CaptureCompilerLease
	links    []layers.LinkType
	epoch    string
	err      error
}

// startCaptureLocked requires mu and boundaryMu. Readiness includes every
// configured interface; a failed replacement never starts a partial generation.
func (s *LocalSource) startCaptureLocked(filter string, predicate *bpfutil.Predicate) error {
	if s.ctx == nil || s.ctx.Err() != nil {
		return errors.New("local capture is stopping")
	}
	if !s.IsFiniteReplay() {
		// A drained policy replacement also comes through this entry point.
		if err := s.retireLiveCaptureLocked(); err != nil {
			return err
		}
	}
	if err := s.bindLiveFragmentPolicyLocked(); err != nil {
		return err
	}
	s.captureCtx, s.captureCancel = context.WithCancel(s.ctx)
	s.captureDone = make(chan struct{})
	ready := make(chan captureStartResult, 1)
	s.wg.Add(1)
	go s.capturePackets(s.captureCtx, filter, predicate.Clone(), s.captureDone, ready)
	result := <-ready
	if result.err == nil && result.epoch != "" && s.liveBoundary.Generation != 0 {
		s.liveBoundary.Epoch = result.epoch
		result.err = s.advanceLiveBoundaryLocked()
	}
	if result.err != nil {
		s.captureCancel()
		<-s.captureDone
		// Failed setup admitted no replacement. A retry still belongs to
		// the gap established when the last active handles joined.
		if !s.IsFiniteReplay() {
			s.retiredLiveCapture = s.captureDone
		}
		return fmt.Errorf("local capture could not install the requested policy: %w", result.err)
	}
	s.captureLinks = append([]layers.LinkType(nil), result.links...)
	s.config.BPFFilter = filter
	s.capturePredicate = predicate.Clone()
	s.confirmedCapture.Store(&confirmedCapture{ctx: s.captureCtx, done: s.captureDone, compiler: result.compiler})
	return nil
}

// batchingLoop reads from packet buffer, applies filtering, and creates batches.
// detectionWorkerChanBuffer is the per-worker routed-packet channel depth.
const detectionWorkerChanBuffer = 4096

// batchingLoop drains the capture buffer and dispatches packets to detection
// workers, lifting the single-goroutine ceiling that otherwise caps packet
// processing to one CPU core — the bottleneck under a high-rate mirror.
//
// Packets are routed to a worker by a direction-independent flow hash, so every
// packet of a flow (and thus a call leg) is handled by the same worker. This
// keeps per-flow detector state (ctx.Flow: LastSeen/Protocols/State) single-
// goroutine, which is required because that state is not internally locked. The
// cross-flow shared state IS thread-safe (DetectionCache/FlowTracker RWMutex,
// SIPSignature.knownSIPIPPairs sync.Map), so distinct flows parallelise safely.
//
// The dispatcher only hashes per packet (cheap); the expensive detection and
// filtering run in the workers. Worker count is processor.detection_workers
// (default NumCPU-2); a value of 1 keeps the original single-goroutine path.
func (s *LocalSource) batchingLoop() {
	// Legacy direct-call tests resolve synchronously at invocation. Production
	// Start/replacement always supplies the previously owned startup snapshot.
	s.batchingLoopWithWorkers(getDetectionWorkerCount())
}

func (s *LocalSource) batchingLoopWithWorkers(numWorkers int) {
	defer s.wg.Done()

	packetBuffer := s.packetBuffer.Load()
	if len(s.config.OfflineFiles) > 0 {
		s.batchingOfflineLoop(packetBuffer)
		return
	}

	if numWorkers <= 1 {
		s.batchingWorker(packetBuffer.Receive())
		return
	}

	logger.Info("LocalSource starting detection workers", "workers", numWorkers)
	workerChans := make([]chan capture.PacketInfo, numWorkers)
	var wg sync.WaitGroup
	for i := range workerChans {
		workerChans[i] = make(chan capture.PacketInfo, detectionWorkerChanBuffer)
		wg.Add(1)
		go func(in <-chan capture.PacketInfo, receiveTCPInjection bool) {
			defer wg.Done()
			s.batchingWorkerWithInjection(in, receiveTCPInjection)
		}(workerChans[i], i == 0)
	}

	closeWorkers := func() {
		for _, ch := range workerChans {
			close(ch)
		}
		wg.Wait()
		for _, ch := range workerChans {
			for pkt := range ch {
				s.retireCaptureQueuePacket(pkt)
			}
		}
	}

	for pktInfo := range packetBuffer.Receive() {
		if !s.hasPacketDemand() {
			pktInfo.ReleaseForwardingPayload()
			continue
		}
		idx := 0
		if pkt := pktInfo.Packet; pkt != nil {
			netLayer := pkt.NetworkLayer()
			transLayer := pkt.TransportLayer()
			if netLayer != nil && transLayer != nil {
				idx = pipeline.FlowShard(netLayer.NetworkFlow(), transLayer.TransportFlow(), numWorkers)
			}
		}
		select {
		case workerChans[idx] <- pktInfo:
		case <-s.ctx.Done():
			s.retireCaptureQueuePacket(pktInfo)
			closeWorkers()
			return
		}
	}

	// Capture buffer closed: close worker channels so workers drain and exit.
	closeWorkers()
}

// getDetectionWorkerCount returns the number of concurrent detection/batching
// workers. Configurable via voip processor.detection_workers; defaults to
// NumCPU-2 (leaving headroom for the capture goroutine and downstream stages),
// minimum 1.
func getDetectionWorkerCount() int {
	if viper.IsSet("processor.detection_workers") {
		if n := viper.GetInt("processor.detection_workers"); n >= 1 {
			return n
		}
	}
	n := runtime.NumCPU() - 2
	if n < 1 {
		n = 1
	}
	return n
}

// batchingWorker runs one detection/batching loop, consuming packets pre-routed
// to it by flow (see batchingLoop). Because every packet of a flow arrives on the
// same worker, per-flow detector state stays single-goroutine and in order.
// Cross-worker shared state is concurrency-safe: the detector's cache/flow-tracker
// (RWMutex) and SIP IP-pair map (sync.Map), callFilterCache (owned mutex),
// currentBatch (batchMu), and stats (atomic). TCP assembler concurrency is
// handled by the reassembly engine's flow shards.
func (s *LocalSource) batchingWorker(input <-chan capture.PacketInfo) {
	s.batchingWorkerWithInjection(input, true)
}

// batchingWorkerWithInjection processes one flow-routed ingress queue. Exactly
// one worker receives reassembled TCP injections: multiple consumers would
// preserve channel receive order but could finish filtering and append to the
// shared batch out of order for consecutive messages on the same TCP flow.
func (s *LocalSource) batchingWorkerWithInjection(input <-chan capture.PacketInfo, receiveTCPInjection bool) {
	s.batchingWorkerLoop(input, receiveTCPInjection, false)
}

// processTCPInjection is also used by policy replacement after old producers
// join, so queued injections cross the old processor barrier exactly once.
func (s *LocalSource) processTCPInjection(injectedPkt InjectedPacket) {
	if RunInjectionBarrier(injectedPkt) {
		return
	}

	releaseTransferred := false
	defer func() {
		if !releaseTransferred && injectedPkt.ReleaseSIPResult != nil {
			injectedPkt.ReleaseSIPResult()
		}
	}()

	defer injectedPkt.PacketInfo.ReleaseForwardingPayload()
	// TCP SIP packet injected from TCP reassembly handler
	// These packets already have metadata attached, so skip VoIP/DNS processing
	if !s.hasPacketDemand() {
		if injectedPkt.AfterProcess != nil {
			injectedPkt.AfterProcess()
		}
		return
	}

	s.mu.Lock()
	localRequired := s.localSIPSelectionRequired
	s.mu.Unlock()
	if localRequired && !injectedPkt.LocalSIPSelected {
		if injectedPkt.AfterProcess != nil {
			injectedPkt.AfterProcess()
		}
		return
	}
	s.checkInjectedTCPOriginals(&injectedPkt)
	if handled, packet := s.policyPacket(injectedPkt.PacketInfo, &injectedPkt); handled {
		if packet != nil {
			packet.releaseSIPResult = injectedPkt.ReleaseSIPResult
			packet.check = s.withTCPOriginalsCheck(injectedPkt, packet.check)
			releaseTransferred = true
		}
		s.appendPolicyPacket(packet, injectedPkt.AfterProcess)

		return
	}

	// Convert to protobuf format
	pbPkt, convertErr := convertPacketInfoChecked(injectedPkt.PacketInfo)
	if convertErr != nil {
		logger.Error("Convert injected packet original representation", "error", convertErr)
		s.recordNormalizationFailure(convertErr, true)
		if injectedPkt.AfterProcess != nil {
			injectedPkt.AfterProcess()
		}
		return
	}

	// Attach the pre-computed metadata from TCP handler
	pbPkt.Metadata = injectedPkt.Metadata

	// Apply filter to TCP SIP packets (same rules as UDP VoIP)
	s.mu.Lock()
	tcpFilter := s.appFilter
	selectionPolicy := s.selectionPolicy
	s.mu.Unlock()

	if injectedPkt.LocalSignalling == nil && tcpFilter != nil {
		matched, directIDs := tcpFilter.MatchPacketWithIDs(injectedPkt.PacketInfo.Packet)
		callID := ""
		if pbPkt.Metadata != nil && pbPkt.Metadata.Sip != nil {
			callID = pbPkt.Metadata.Sip.CallId
		}
		cacheKey := s.filterCacheKeyForPacket(callID, injectedPkt.PacketInfo, injectedPkt.CallLifetime)
		inheritedIDs := s.cachedFilterIDsForCall(cacheKey)
		selected := selectionPolicy.Select(callregistry.SelectionInput{
			FilterConfigured:   true,
			DirectMatch:        matched,
			PreviouslySelected: len(inheritedIDs) > 0,
		})
		if !selected {
			if injectedPkt.AfterProcess != nil {
				injectedPkt.AfterProcess()
			}
			return
		}
		filterIDs := composeFilterIDs(directIDs, inheritedIDs)
		if matched && len(directIDs) > 0 && !injectedPkt.CallLifecycleRejected {
			// Cache SIP CallID → filterIDs for RTP correlation
			if pbPkt.Metadata != nil && pbPkt.Metadata.Sip != nil && pbPkt.Metadata.Rtp == nil {
				callID := pbPkt.Metadata.Sip.CallId
				if callID != "" {
					cacheKey := s.filterCacheKeyForPacket(callID, injectedPkt.PacketInfo, injectedPkt.CallLifetime)
					if cacheKey != "" {
						cachedCallIDs := s.cachedFilterIDsForCall(cacheKey)
						s.storeCallSelection(cacheKey, composeFilterIDs(cachedCallIDs, directIDs), injectedPkt.PacketInfo.Packet)
					}
				}
			}
		}
		if !matched && len(filterIDs) == 0 {
			if injectedPkt.AfterProcess != nil {
				injectedPkt.AfterProcess()
			}
			return
		}
		pbPkt.MatchedFilterIds = filterIDs
		pbPkt.DirectMatchedFilterIds = composeFilterIDs(directIDs, nil)
		pbPkt.InheritedMatchedFilterIds = composeFilterIDs(inheritedIDs, nil)
	}

	owner := injectedPkt.SIPRetentionOwner
	if owner == nil {
		owner = s.sipRetention
	}
	metadataClaim, reserveErr := s.reserveSIPMetadata(owner, pbPkt.Metadata, false)
	if reserveErr != nil {
		s.ReportSIPRetentionError(reserveErr)
		if injectedPkt.AfterProcess != nil {
			injectedPkt.AfterProcess()
		}
		return
	}
	// Add to batch
	envelope, err := s.normalizeObservedLocalPacket(pbPkt, injectedPkt.PacketInfo)
	if err != nil {
		s.recordNormalizationFailure(err, true)
		metadataClaim.Release()
		logger.Error("Failed to normalize injected local packet", "error", err)
		if injectedPkt.AfterProcess != nil {
			injectedPkt.AfterProcess()
		}
		return
	}
	envelope.SIPRetention = metadataClaim
	envelope.ReleaseSIPResult = injectedPkt.ReleaseSIPResult
	envelope.CallLifecycleRejected, envelope.CallLifecycleRetired = injectedPkt.CallLifecycleRejected, injectedPkt.CallLifecycleRetired
	envelope.CallLifecycleSignalingOnly = injectedPkt.CallLifecycleSignalingOnly
	releaseTransferred = true
	if original := injectedPkt.LocalSignalling; original != nil {
		callID := pbPkt.GetMetadata().GetSip().GetCallId()
		apply := s.liveTCPSelection(callID, injectedPkt.PacketInfo, injectedPkt.CallLifetime, original)
		if !apply(envelope, !injectedPkt.CallLifecycleRejected) {
			envelope.ReleaseForwardingPayload()
			if injectedPkt.AfterProcess != nil {
				injectedPkt.AfterProcess()
			}
			return
		}
		// The SMS controller also invokes this same original proof check before
		// releasing a retained message. It keeps its existing independent gates.
		proof := func(owner *sipretention.Owner) (func() bool, *sipretention.Lease, error) {
			return freezeSMSProof(owner, original.Direct, original.Inherited, func(d, i capturepolicy.FilterSelectionProof) func() bool {
				frozen := &LocalSignallingSelection{Unfiltered: original.Unfiltered, Direct: d, Inherited: i}
				evaluate := s.liveTCPSelection(callID, injectedPkt.PacketInfo, injectedPkt.CallLifetime, frozen)
				return func() bool { return evaluate(&pipeline.PacketEnvelope{}, false) }
			})
		}
		s.appendEnvelopeWithMultipartProof(envelope, nil, injectedPkt.AfterProcess, s.withTCPOriginalsCheck(injectedPkt,
			func(packet *pipeline.PacketEnvelope) bool { return apply(packet, false) }), proof)
	} else {
		check, proof := s.smsSelectionChecks(injectedPkt.PacketInfo, injectedPkt.CallLifetime)
		s.appendEnvelopeWithMultipartProof(envelope, nil, injectedPkt.AfterProcess, s.withTCPOriginalsCheck(injectedPkt, check), proof)
	}
}

func (s *LocalSource) batchingWorkerLoop(input <-chan capture.PacketInfo, receiveTCPInjection, drainInjection bool) {
	ticker := time.NewTicker(s.config.BatchTimeout)
	defer ticker.Stop()

	// Get TCP injection channel and assembler (may be nil - nil channels block forever in select)
	s.mu.Lock()
	tcpChan := s.tcpInjectionChan
	tcpAssembler := s.tcpAssembler
	s.mu.Unlock()
	if !receiveTCPInjection {
		tcpChan = nil
	}

	workerDone := s.ctx.Done()
	if drainInjection {
		workerDone = nil
	}
	for {
		select {
		case <-workerDone:
			// Send remaining batch before shutdown
			s.sendBatch()
			return

		case injectedPkt, ok := <-tcpChan:
			if !ok {
				tcpChan = nil
				if drainInjection {
					s.sendBatch()
					return
				}
				continue
			}
			s.processTCPInjection(injectedPkt)

		case pktInfo, ok := <-input:
			if !ok {
				// Channel closed
				s.sendBatch()
				return
			}

			if !drainInjection && s.ctx.Err() != nil {
				s.retireCaptureQueuePacket(pktInfo)
				s.sendBatch()
				return
			}
			s.processCapturedPacket(pktInfo, tcpAssembler)

		case <-ticker.C:
			if !s.IsFiniteReplay() {
				if err := s.advanceNativeObservation(capture.PacketInfo{}); err != nil {
					logger.Error("Advance native capture observation", "error", err)
					if s.cancel != nil {
						s.cancel()
					}
				}
			}
			s.expireSMSCurrent()
			// Send batch on timeout
			s.sendBatch()
		}
	}
}

// A failed observation ends this dequeued input before selection. Its caller
// still releases the capture and finite forwarding reservations.
func (s *LocalSource) failCapturedObservation(pkt capture.PacketInfo, err error) {
	if !pkt.IsDrainBarrier() {
		s.stats.add(&s.stats.captureQueueRetired, 1)
	}
	s.recordOfflineError(err)
	if s.cancel != nil {
		s.cancel()
	}
}

// processCapturedPacket owns one capture queue reference through synchronous processing.
func (s *LocalSource) processCapturedPacket(pktInfo capture.PacketInfo, tcpAssembler TCPAssembler) {
	if group := pktInfo.FragmentOriginals; group != nil && !s.IsFiniteReplay() && !s.fragmentPolicy.allows(group.PhysicalPolicyGeneration()) {
		s.retireCaptureQueuePacket(pktInfo)
		return
	}
	defer pktInfo.ReleaseForwardingPayload()
	if s.IsFiniteReplay() {
		defer s.finitePayload.release()
	}
	if err := s.advanceSMSReplayObservation(pktInfo); err != nil {
		s.failCapturedObservation(pktInfo, fmt.Errorf("advance ordered SMS observation: %w", err))
		return
	}
	s.advancePacketObservation(pktInfo)
	if err := s.advanceNativeObservation(pktInfo); err != nil {
		s.failCapturedObservation(pktInfo, fmt.Errorf("advance native observation: %w", err))
		return
	}

	if !s.hasPacketDemand() {
		return
	}

	s.mu.Lock()
	native := s.nativePacketProcessor
	s.mu.Unlock()
	if native != nil && !native.ProcessPacket(pktInfo) {
		return
	}

	s.mu.Lock()
	localRequired := s.localSIPSelectionRequired
	s.mu.Unlock()
	if !localRequired {
		if learned, err := s.learnedPacket(pktInfo); err != nil {
			s.recordNormalizationFailure(err, true)
			logger.Debug("Local learned packet selection rejected", "error", err)
			return
		} else if learned != nil {
			s.appendPolicyPacket(learned, nil)
			return
		}

	}

	// Route TCP packets to assembler if set (for TCP SIP reassembly)
	// TCP packets will come back via tcpInjectionChan when SIP messages are complete
	if tcpAssembler != nil && pktInfo.Packet != nil && pktInfo.Packet.TransportLayer() != nil {
		if _, isTCP := pktInfo.Packet.TransportLayer().(*layers.TCP); isTCP {
			handled := tcpAssembler.AssemblePacket(pktInfo)
			if handled {
				// TCP packet handled by assembler, don't process further
				return
			}
		}
	}

	if handled, packet := s.policyPacket(pktInfo, nil); handled {
		s.appendPolicyPacket(packet, nil)
		return
	}

	s.mu.Lock()
	filter := s.appFilter
	voipProc := s.voipProcessor
	dnsProc := s.dnsProcessor
	selectionPolicy := s.selectionPolicy
	s.mu.Unlock()
	filterConfigured := filter != nil
	radiusMatcher, _ := filter.(radius.ObservationMatcher)
	radiusMatcher = radius.CombineMatchers(radiusMatcher, s.config.RADIUSMatcher)
	radiusDomain := capture.ExpiryClockDomain(pktInfo)
	if s.IsFiniteReplay() {
		radiusDomain = clockdomain.Replay
	}
	var radiusObservation *radius.Observation
	if pktInfo.Provenance != nil && pktInfo.Provenance.Context.TimestampMissing {
		radiusObservation = s.radiusProcessor.ProcessUnclockedDomain(radiusDomain, pktInfo.Packet, pktInfo.LinkType, pktInfo.Interface, radiusMatcher, capture.RADIUSAssociationNamespace(pktInfo))
	} else if radiusDomain == clockdomain.Live {
		scope := pktInfo.ObservationScope
		if !scope.Available() {
			scope = capture.PacketObservationScope(pktInfo.Packet)
		}
		explicit := !pktInfo.Packet.Metadata().Timestamp.IsZero() || pktInfo.ObservationTimeKnown
		radiusObservation = s.radiusProcessor.ProcessLiveCapture(pktInfo.Packet, pktInfo.LinkType, pktInfo.Interface, radiusMatcher, scope.CaptureEpoch(), explicit, capture.RADIUSAssociationNamespace(pktInfo))
	} else {
		radiusObservation = s.radiusProcessor.ProcessDomain(radiusDomain, pktInfo.Packet, pktInfo.LinkType, pktInfo.Interface, radiusMatcher, capture.RADIUSAssociationNamespace(pktInfo))
	}
	if s.config.ProtocolMode == "radius" && radiusObservation == nil {
		return
	}
	radiusSelected := radiusObservation != nil && (len(radiusObservation.Direct) > 0 || len(radiusObservation.Inherited) > 0)
	if s.config.RADIUSMatcher != nil && !radiusSelected {
		return
	}

	// Convert to protobuf format first
	pbPkt, convertErr := convertPacketInfoChecked(pktInfo)
	if convertErr != nil {
		logger.Error("Convert captured packet original representation", "error", convertErr)
		s.recordNormalizationFailure(convertErr, true)
		return
	}
	pbPkt.Metadata = protocolmeta.Enrich(pktInfo.Packet, pbPkt.Metadata, s.config.IncludeHTTPHeaders)

	// Apply VoIP processing BEFORE filtering
	// This ensures RTP packets associated with calls are detected
	// before the application filter can drop them
	// The VoIP processor already evaluates the application filter while
	// detecting SIP, so reuse its verdict rather than matching again.
	var isVoIPPacket bool
	var voipCallID string
	var voipCorrelationKey string
	var voipLifetime callregistry.Lifetime
	var mediaResolution callregistry.MediaResolution
	var callRejected, callRetired, callSignalingOnly bool
	var reuseVerdict, reuseMatched bool
	var reuseIDs []string
	var retainedVoIP *voipprocessor.SourceProcessResult
	defer func() {
		if retainedVoIP != nil {
			retainedVoIP.Release()
		}
	}()
	if voipProc != nil {
		if result := voipProc.ProcessPacketInfoForOutput(pktInfo); result != nil {
			retainedVoIP = result
			voipCallID = result.GetCallID()
			voipCorrelationKey = result.GetCorrelationKey()
			voipLifetime = result.GetCallLifetime()
			mediaResolution = result.GetMediaResolution()
			callRejected, callRetired = result.CallLifecycleVerdict()
			callSignalingOnly = result.CallLifecycleSignalingOnly()
			reuseVerdict, reuseMatched, reuseIDs = result.FilterVerdict()
			if result.IsVoIPPacket() {
				pbPkt.Metadata = result.GetMetadata()
				isVoIPPacket = true
			}
		}
	}
	if localRequired && (retainedVoIP == nil || !retainedVoIP.LocalSIPSelected()) {
		return
	}
	if isVoIPPacket && pbPkt.Metadata != nil && pbPkt.Metadata.Rtp != nil && mediaResolution.Status != callregistry.MediaResolved {
		s.stats.AddRTPResolution(mediaResolution.Status)
		if mediaResolution.Status == callregistry.MediaAmbiguous {
			s.warnAmbiguousOwnership(pktInfo.Packet)
		}
	}
	// Apply DNS processing if enabled and not a VoIP packet
	// DNS packets are not VoIP, so skip if already identified as VoIP
	if dnsProc != nil && !isVoIPPacket {
		if dnsMetadata := dnsProc.ProcessPacket(pktInfo.Packet); dnsMetadata != nil {
			// Create metadata if nil, then set DNS field
			if pbPkt.Metadata == nil {
				pbPkt.Metadata = &data.PacketMetadata{}
			}
			pbPkt.Metadata.Dns = grpcadapter.DNSMetadataToProto(dnsMetadata)
		}
	}

	// Apply application filter if set
	// Both VoIP and non-VoIP packets are subject to filter drop decisions.
	// Special case: RTP packets that don't directly match can pass if their
	// CallID is in the callFilterCache (associated with a matched SIP call).
	var matchedFilterIDs []string
	var directMatchedFilterIDs []string
	var inheritedMatchedFilterIDs []string
	ordinaryMatch := !filterConfigured
	if filterConfigured && !isVoIPPacket {
		// Non-VoIP: filter decides pass/drop
		matched, filterIDs := reuseMatched, reuseIDs
		if !reuseVerdict {
			matched, filterIDs = filter.MatchPacketWithIDs(pktInfo.Packet)
		}
		ordinaryMatch = matched
		rejected := !matched && !radiusSelected
		s.stats.recordApplicationFilterVerdict(rejected)
		if rejected {
			return
		}
		matchedFilterIDs = filterIDs
		directMatchedFilterIDs = composeFilterIDs(filterIDs, nil)
	} else if filterConfigured && isVoIPPacket {
		// Classified media is restricted to packet-level filters. SIP can
		// reuse the processor verdict; conservative start-line recognition
		// handles VoIP results lacking protocol metadata.
		var matched bool
		var directFilterIDs []string
		switch {
		case pbPkt.Metadata != nil && pbPkt.Metadata.Rtp != nil:
			matched, directFilterIDs = filter.MatchPacketLevelWithIDs(pktInfo.Packet)
		case pbPkt.Metadata != nil && pbPkt.Metadata.Sip != nil && reuseVerdict:
			matched, directFilterIDs = reuseMatched, reuseIDs
		case pbPkt.Metadata != nil && pbPkt.Metadata.Sip != nil:
			matched, directFilterIDs = filter.MatchPacketWithIDs(pktInfo.Packet)
		case hasCredibleSIPStartLine(pktInfo.Packet):
			matched, directFilterIDs = filter.MatchPacketWithIDs(pktInfo.Packet)
		default:
			matched, directFilterIDs = filter.MatchPacketLevelWithIDs(pktInfo.Packet)
		}

		ordinaryMatch = matched
		isMedia := pbPkt.Metadata != nil && pbPkt.Metadata.Rtp != nil
		if isMedia {
			// RTP may inherit identity selection only after exact-endpoint
			// resolution proves one authoritative owner. In particular, do
			// not reconstruct ownership from metadata or candidate lists.
			if mediaResolution.Status == callregistry.MediaResolved {
				voipCallID = mediaResolution.CallID
			} else {
				voipCallID = ""
				s.stats.AddIdentityInheritanceSuppressed()
			}
		} else if pbPkt.Metadata != nil && pbPkt.Metadata.Sip != nil && voipCallID == "" {
			voipCallID = pbPkt.Metadata.Sip.CallId
		}
		inheritedFilterIDs := s.cachedFilterIDsForCall(s.filterCacheKeyForScope(voipCallID, pktInfo.Interface, voipCorrelationKey, voipLifetime))
		selected := selectionPolicy.Select(callregistry.SelectionInput{
			FilterConfigured:   filterConfigured,
			DirectMatch:        matched,
			PreviouslySelected: len(inheritedFilterIDs) > 0,
		})
		if !selected {
			return
		}
		matchedFilterIDs = composeFilterIDs(directFilterIDs, inheritedFilterIDs)
		directMatchedFilterIDs = composeFilterIDs(directFilterIDs, nil)
		inheritedMatchedFilterIDs = composeFilterIDs(inheritedFilterIDs, nil)
		if matched {

			// For SIP packets that match, cache CallID → filterIDs
			// so RTP packets (same CallID) can inherit the filter IDs
			if len(directFilterIDs) > 0 && pbPkt.Metadata != nil && pbPkt.Metadata.Sip != nil && pbPkt.Metadata.Rtp == nil &&
				!callRejected {
				callID := pbPkt.Metadata.Sip.CallId
				if callID != "" {
					cacheKey := s.filterCacheKeyForScope(callID, pktInfo.Interface, voipCorrelationKey, voipLifetime)
					if cacheKey != "" {
						cachedCallIDs := s.cachedFilterIDsForCall(cacheKey)
						s.storeCallSelection(cacheKey, composeFilterIDs(cachedCallIDs, directFilterIDs), pktInfo.Packet)
					}
				}
			}
		} else {
			// No direct filter match. Allow packets belonging to an
			// already-matched call through by inheriting the filter IDs
			// cached when the call's INVITE matched. This covers:
			//   - trailing RTP for the call (media never matches a SIP filter)
			//   - in-dialog SIP (BYE, ACK, re-INVITE, ...) that does not
			//     re-carry the matched identity. In IMS the matched identity
			//     (e.g. P-Asserted-Identity) often appears only in the INVITE,
			//     so a BYE would otherwise be dropped here and the call would
			//     never be reported as ended downstream — it stays "Active"
			//     forever in the TUI.
			// Mirrors the hunter's IsCallMatched() termination forwarding.
			// If still no filter IDs, drop the packet
			if len(matchedFilterIDs) == 0 {
				return
			}
		}
	}

	// Set matched filter IDs for LI correlation
	if len(matchedFilterIDs) > 0 {
		pbPkt.MatchedFilterIds = matchedFilterIDs
		pbPkt.DirectMatchedFilterIds = directMatchedFilterIDs
		pbPkt.InheritedMatchedFilterIds = inheritedMatchedFilterIDs
	}

	// Preflight the encoded metadata while the parsed result remains owned.
	var metadataClaim *sipretention.Lease
	if retainedVoIP != nil {
		var reserveErr error
		metadataClaim, reserveErr = s.reserveSIPMetadata(retainedVoIP.RetentionOwner(), pbPkt.Metadata, true)
		if reserveErr != nil {
			s.ReportSIPRetentionError(reserveErr)
			return
		}
	}
	// Add to batch
	envelope, err := s.normalizeObservedLocalPacket(pbPkt, pktInfo)
	if err != nil {
		s.recordNormalizationFailure(err, true)
		logger.Error("Failed to normalize local packet", "error", err)
		metadataClaim.Release()
		return
	}
	envelope.SIPRetention = metadataClaim
	var afterProcess func()
	if retainedVoIP != nil {
		envelope.CallLifecycleRejected, envelope.CallLifecycleRetired = callRejected, callRetired
		envelope.CallLifecycleSignalingOnly = callSignalingOnly
		afterProcess = retainedVoIP.TakeAfterProcess()
		envelope.ReleaseSIPResult = retainedVoIP.Release
		retainedVoIP = nil
	}
	envelope.RADIUS = radiusObservation
	if radiusObservation != nil && bytes.Equal(radiusObservation.Packet, envelope.Data) {
		// The capture processor returns a private observation. Its immutable full
		// packet view can share the already owned native array; transaction/parser
		// retention remains independently cloned and bounded.
		envelope.RADIUS.Packet = envelope.Data
	}
	if _, udp := pktInfo.Packet.TransportLayer().(*layers.UDP); udp && s.config.RetainLiveConnFragments && ordinaryMatch && envelope.Original == nil && envelope.Source.Kind == pipeline.SourceLiveCapture {
		envelope.NativeLiveUDPOriginals = pktInfo.LiveUDPConnFragments
		if envelope.NativeLiveUDPOriginals == nil {
			envelope.NativeLiveUDPOriginals = envelope.FragmentOriginals
		}
	}
	if voipProc != nil && mediaResolution.Status == callregistry.MediaResolved && pbPkt.Metadata != nil && pbPkt.Metadata.Rtp != nil {
		voipProc.RecordAttributedMediaScope(mediaResolution.CallID, pktInfo.Interface, voipCorrelationKey, mediaResolution.Lifetime)
		captureInfo := pktInfo.Packet.Metadata().CaptureInfo
		if captureInfo.Length == len(pktInfo.Packet.Data()) && captureInfo.CaptureLength == captureInfo.Length {
			voipProc.RecordAttributedPacketScope(mediaResolution.CallID, pktInfo.Interface, voipCorrelationKey, mediaResolution.Lifetime, pktInfo.Packet.Data())
		}
	}
	// A packet is forwarded only after it can be admitted to a batch.
	check, proof := s.smsSelectionChecks(pktInfo, voipLifetime)
	s.appendEnvelopeWithMultipartProof(envelope, nil, afterProcess, check, proof)

}

// sendBatch sends the current batch to the batches channel.
func (s *LocalSource) sendBatch() {
	if completion := s.publishBatch(); completion != nil {
		completion()
	}
}

// publishBatch returns cleanup instead of invoking callbacks under a caller's
// policy lock. Finite publications serialize sequence assignment and queue send.
func (s *LocalSource) publishBatch() (completion func()) {
	// Native lease callbacks can reenter source publication. Retire removed
	// originals only after the finite publication lock has been released.
	var retired []*pipeline.PacketEnvelope
	var staged *packetqueuetelemetry.HoldingToken
	defer func() {
		previous := completion
		if len(retired) == 0 && previous == nil {
			staged.Close()
			return
		}
		if previous == nil {
			capacity, one := uint64(cap(retired)), uint64(1)
			staged.Set(uint64(len(retired)), 1, &capacity, &one)
		}
		completion = func() {
			defer staged.Close()
			for _, envelope := range retired {
				envelope.ReleaseForwardingPayload()
			}
			if previous != nil {
				previous()
			}
		}
	}()
	finite := len(s.config.OfflineFiles) > 0
	if finite {
		s.publicationMu.Lock()
		defer s.publicationMu.Unlock()
	}
	s.batchMu.Lock()
	if len(s.currentBatch) == 0 {
		s.batchMu.Unlock()
		return nil
	}

	s.batchSeq++
	batchTime := time.Now()
	for _, envelope := range s.currentBatch {
		s.stampObservationDomain(envelope)
		envelope.Source.BatchSequence = s.batchSeq
		envelope.Source.BatchTimestamp = batchTime
	}
	batch := &PacketBatch{
		SignedCapturePolicy: append([]byte(nil), s.currentBatchSignedCapturePolicy...),
		RADIUSSourceTrusted: true,
		MediaSourceTrusted:  true,
		HistoricalReplay:    finite,
		CaptureEpoch:        s.CurrentCaptureEpoch(),
		ReplayPass:          s.CurrentReplayPass(),
		SourceID:            s.SourceID(),
		Envelopes:           s.currentBatch,
		forwardingPayloads:  append([]*pipeline.PacketEnvelope(nil), s.currentBatch...),
		beginHolding:        s.beginConsumerHolding,
		Sequence:            s.batchSeq,
		TimestampNs:         batchTime.UnixNano(),
		AfterProcess:        s.currentBatchAfterProcess,
	}

	policyChecks := s.currentBatchPolicyChecks
	s.currentBatchPolicyChecks = nil
	// Preserve the detached publication owner through queue admission or deferred cleanup.
	staged = s.stagingHolding.Hold(uint64(len(s.currentBatch)), uint64(cap(s.currentBatch)))
	// Reset batch
	s.currentBatch = make([]*pipeline.PacketEnvelope, 0, s.config.BatchSize)
	s.observeStaging()
	s.currentBatchSignedCapturePolicy = nil
	s.currentBatchAfterProcess = nil
	s.batchMu.Unlock()
	s.stats.AddBatch()
	if len(policyChecks) > 0 {
		check := func(batch *PacketBatch) []*pipeline.PacketEnvelope {
			var rejected []*pipeline.PacketEnvelope
			retained := batch.Envelopes[:0]
			for _, envelope := range batch.Envelopes {
				if current := policyChecks[envelope]; current.evaluate != nil {
					allowed, selectionRefusal := current.evaluate(envelope)
					if allowed {
						if err := envelope.ReconcileFilterAttribution(s.forwardingPayloadPool); err != nil {
							if payloadbudget.IsCapacityError(err) {
								err = fmt.Errorf("%w: %w", grpcadapter.ErrMetadataCapacity, err)
							}
							s.recordNormalizationFailure(err, true)
							if finite {
								s.finitePayloadFailed.Store(true)
								s.recordOfflineError(fmt.Errorf("finite filter attribution: %w", err))
							}
							rejected = append(rejected, envelope)
							continue
						}
						retained = append(retained, envelope)
						continue
					}
					if selectionRefusal {
						s.stats.AddSelectionRevalidationRejectedPacketProducts(1)
					} else {
						s.stats.AddQueuedBoundaryRefusedPacketProducts(1)
					}
					rejected = append(rejected, envelope)
					continue
				}
				retained = append(retained, envelope)
			}
			clear(batch.Envelopes[len(retained):])
			batch.Envelopes = retained
			return rejected
		}
		retired = check(batch)
		if len(batch.Envelopes) == 0 {
			return func() { batch.ReleaseForwardingPayloads(); batch.RunAfterProcess() }
		}
		// Queue ownership retains the original checks. Analysis cache retirement
		// cannot replace the captured evidence checked at consumer admission.
		batch.beforeProcess = func(batch *PacketBatch) {
			for _, envelope := range check(batch) {
				envelope.ReleaseForwardingPayload()
			}
		}
	}

	s.stats.add(&s.stats.selectedPacketProducts, uint64(len(batch.Envelopes)))
	batch.Stats = s.localBatchStats()

	if finite {
		select {
		case s.batches <- batch:
			return nil
		case <-s.ctx.Done():
			s.stats.addShutdownDiscards(uint64(len(batch.Envelopes)))
			return func() { batch.ReleaseForwardingPayloads(); batch.RunAfterProcess() }
		}
	}

	// Non-blocking send
	select {
	case s.batches <- batch:
		// Successfully sent
	default:
		// Buffer full - drop batch
		s.stats.AddBatchQueueRefusedPacketProducts(uint64(len(batch.Envelopes)))
		logger.Warn("LocalSource batch buffer full, dropping batch",
			"sequence", batch.Sequence,
			"packets", len(batch.Envelopes))
		return func() { batch.ReleaseForwardingPayloads(); batch.RunAfterProcess() }
	}
	return nil
}

func (s *LocalSource) normalizeLocalPacket(packet *data.CapturedPacket) (*pipeline.PacketEnvelope, error) {
	return grpcadapter.FromCapturedPacketWithMetadata(packet, pipeline.SourceProvenance{
		Kind:   pipeline.SourceLiveCapture,
		NodeID: s.SourceID(),
	}, s.setPacketMetadata)
}

// normalizeObservedLocalPacket retains local facts across the protobuf-backed
// metadata normalization step. These facts are not serialized by that adapter.
func (s *LocalSource) normalizeObservedLocalPacket(packet *data.CapturedPacket, info capture.PacketInfo) (*pipeline.PacketEnvelope, error) {
	kind := pipeline.SourceLiveCapture
	if len(s.config.OfflineFiles) > 0 {
		kind = pipeline.SourcePCAPReplay
	}
	return s.normalizeObservedPacket(packet, info, kind)
}

// Batches returns the channel that receives packet batches.
func (s *LocalSource) Batches() <-chan *PacketBatch {
	return s.batches
}

// Stats returns current capture statistics.
func (s *LocalSource) Stats() Stats {
	st := s.localCounterSnapshot()
	tcpTelemetry := s.tcpStreamTelemetry()
	if tcpTelemetry.CounterEpoch != "" {
		st.TCPCounters = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: tcpTelemetry.CounterEpoch, CountersSaturated: tcpTelemetry.CountersSaturated}
	}
	st.TCPEstablishedIdleRetentions = tcpTelemetry.EstablishedIdleRetentions
	st.TCPPreRearmDiscardedChunks = tcpTelemetry.PreRearmDiscardedChunks
	st.TCPRearmRejectedChunks = tcpTelemetry.RearmRejectedChunks
	st.TCPRearmKeepaliveChunks = tcpTelemetry.RearmKeepaliveChunks
	st.TCPOrphanControls = tcpTelemetry.OrphanControls
	st.TCPAcceptRejectedControls = tcpTelemetry.AcceptRejectedControls
	st.TCPReplacementDroppedBytes = tcpTelemetry.ReplacementDroppedBytes
	st.MediaAdmission = s.MediaAdmissionStatus()
	st.Fragments = s.FragmentTelemetry()
	return st
}

// replacePacketBuffer is called only after the old producers are joined. A
// final observation transfers its tail into the same source collector lifetime.
func (s *LocalSource) replacePacketBuffer(old, replacement *capture.PacketBuffer) {
	s.captureTelemetryMu.Lock()
	defer s.captureTelemetryMu.Unlock()
	s.stats.counterMu.Lock()
	defer s.stats.counterMu.Unlock()
	s.observeCaptureLocked(old)
	s.packetBuffer.Store(replacement)
	s.observeCaptureLocked(replacement)
}

func (s *LocalSource) droppedTotal() uint64 { return s.localCounterSnapshot().PacketsDropped }

// SourceID returns the source identifier for this local capture.
// Returns "{ProcessorID}-local" if ProcessorID is configured, otherwise "local".
func (s *LocalSource) SourceID() string {
	if s.config.ProcessorID != "" {
		return s.config.ProcessorID + "-local"
	}
	return "local"
}

// GetProtocolMode returns the protocol mode for this local capture.
// Returns the configured ProtocolMode, or "generic" if not set.
func (s *LocalSource) GetProtocolMode() string {
	if s.config.ProtocolMode != "" {
		return s.config.ProtocolMode
	}
	return "generic"
}

// SetBPFFilter updates the BPF filter. This requires restarting capture.
// Returns nil on success, or an error if the filter update fails.
func (s *LocalSource) SetBPFFilter(filter string) error {
	return s.setBPFFilter(filter, true, nil)
}

// SetTransportBPFFilter refreshes only self-traffic exclusions. A relay processor
// DNS change does not create a new capture-policy authorization epoch.
func (s *LocalSource) SetTransportBPFFilter(filter string) error {
	return s.setBPFFilter(filter, false, nil)
}

// SetCapturePredicate keeps the independent filters through replacement.
func (s *LocalSource) SetCapturePredicate(filter string, predicate *bpfutil.Predicate) error {
	return s.setBPFFilter(filter, true, predicate)
}

func (s *LocalSource) SetTransportCapturePredicate(filter string, predicate *bpfutil.Predicate) error {
	return s.setBPFFilter(filter, false, predicate)
}

// A legacy scalar represents one operator-authored clause.
func livePredicate(filter string, predicate *bpfutil.Predicate) *bpfutil.Predicate {
	if predicate != nil {
		return predicate
	}
	if filter == "" {
		return nil
	}
	return &bpfutil.Predicate{All: []string{filter}}
}

func (s *LocalSource) setBPFFilter(filter string, policyBoundary bool, predicate *bpfutil.Predicate) error {
	if len(s.config.OfflineFiles) > 0 {
		return s.setOfflineBPFFilter(filter, policyBoundary, predicate)
	}
	s.boundaryMu.Lock()
	defer s.boundaryMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return errors.New("local capture source is closed")
	}
	if policyBoundary {
		if s.learnedRuntime != nil && filter != "" {
			return errors.New("learned capture cannot install a restrictive policy BPF filter")
		}
	}

	// Re-applying an identical filter needlessly tears down and recreates every
	// live capture handle. Apart from causing a capture gap, repeated libpcap
	// filter operations while the old capture loops are winding down have been
	// observed to crash inside pcap_setfilter. Application-layer filter changes
	// commonly arrive here without changing the effective BPF expression, so
	// make equality a hard no-op at the capture-source boundary.
	if filter == s.config.BPFFilter && livePredicate(filter, predicate).Equal(livePredicate(filter, s.capturePredicate)) {
		select {
		case <-s.captureDone:
			// A failed replacement left no reader; identical desired text alone
			// cannot claim that capture is still installed.
		default:
			return nil
		}
	}
	if err := s.validateLivePredicateLocked(livePredicate(filter, predicate)); err != nil {
		return err
	}
	if policyBoundary {
		s.learnedBaseUnrestricted = filter == ""
	}

	if !s.started {
		// Not started yet, just update config
		s.config.BPFFilter = filter
		s.capturePredicate = predicate.Clone()
		return nil
	}

	logger.Info("LocalSource updating BPF filter")

	// Cancel current capture
	if s.captureCancel != nil {
		s.captureCancel()
	}
	// A changed filter is applied by reopening capture handles. Wait until every
	// old handle is closed before creating the next generation; otherwise the
	// old pcap_wait calls can overlap the new generation's pcap_setfilter calls.
	if s.captureDone != nil {
		<-s.captureDone
	}
	// Old handles can still enqueue packets while cancellation drains. Only
	// establish the new epoch after every old handle has stopped, so those
	// queued packets cannot seed association across the capture gap.
	if err := s.retireLiveCaptureLocked(); err != nil {
		return err
	}

	// Discard pending SMS before admitting a replacement capture generation.
	s.mu.Unlock()
	s.closeSMS()
	s.mu.Lock()

	// Shutdown may have started while the previous capture generation drained.
	// Preserve the requested configuration without adding a goroutine after
	// Start has begun waiting on its WaitGroup.
	if s.ctx == nil || s.ctx.Err() != nil {
		return errors.New("local capture is stopping")
	}
	return s.startCaptureLocked(filter, predicate)
}

// ValidateBPFFilter preflights confirmed link types and configured live-device
// resolver/netmask context without touching receiving handles. Before framing is
// known, syntax valid for any catalog link is provisional. Live-only extensions
// and injected-provider context remain subject to actual source installation.
func (s *LocalSource) ValidateBPFFilter(filter string) error {
	return s.ValidateCapturePredicate(filter, nil)
}

func (s *LocalSource) ValidateCapturePredicate(filter string, predicate *bpfutil.Predicate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.config.OfflineFiles) > 0 {
		return validateOfflinePredicate(filter, predicate, s.captureLinks)
	}
	return s.validateLivePredicateLocked(livePredicate(filter, predicate))
}

func (s *LocalSource) validateLivePredicateLocked(predicate *bpfutil.Predicate) error {
	if predicate == nil {
		return nil
	}
	if _, exact := s.config.FilterInstaller.(capture.KernelFilterInstaller); s.config.FilterInstaller != nil && !exact && s.config.CaptureInterfaces == nil && len(predicate.All)+len(predicate.Any) != 0 {
		return capture.ErrKernelPolicyInstallerConflict
	}
	if active := s.confirmedCapture.Load(); active != nil && active.compiler != nil && s.CaptureReady() {
		err := active.compiler.ValidatePredicate(active.ctx, *predicate)
		if !active.compiler.AllSourcesJoined() {
			return err
		}
	}
	return validateConfiguredLivePredicate(predicate, s.captureLinks, s.config.Interfaces, s.config.CaptureInterfaces != nil)
}

func validateLocalBPFFilter(filter string, links []layers.LinkType) error {
	return bpfutil.ValidateExpression(filter, links)
}

func validateLivePredicate(predicate *bpfutil.Predicate, links []layers.LinkType) error {
	err := bpfutil.ValidateLivePredicate(predicate, links, "")
	if errors.Is(err, bpfutil.ErrContextRequired) || errors.Is(err, bpfutil.ErrLiveCaptureRequired) {
		return nil
	} // actual live handles supply resolver/netmask context
	return err
}

// The default live provider uses these exact configured devices, so their local
// resolver/netmask context is authoritative for preflight. An injected provider
// may supply offline or virtual sources; inspecting it here could activate or
// consume them, and a display name cannot establish its libpcap device context.
func validateConfiguredLivePredicate(predicate *bpfutil.Predicate, links []layers.LinkType, interfaces []string, injected bool) error {
	if injected {
		return validateLivePredicate(predicate, links)
	}
	checked := false
	for _, names := range interfaces {
		for _, name := range strings.Split(names, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			checked = true
			if err := bpfutil.ValidateLivePredicate(predicate, links, name); err != nil && (!errors.Is(err, bpfutil.ErrLiveCaptureRequired) || errors.Is(err, bpfutil.ErrContextRequired)) {
				return err
			}
		}
	}
	if !checked {
		return validateLivePredicate(predicate, links)
	}
	return nil
}

// ApplyPolicyBoundary stops packet admission, drains every packet already
// admitted by the old capture generation through the downstream processor,
// runs apply while capture is quiescent, and then starts a fresh generation
// with filter. It serializes live policy changes so callers can safely reset
// stateful analysis and rotate producer identity in apply.
func (s *LocalSource) ApplyPolicyBoundary(ctx context.Context, filter string, apply func() error) error {
	return s.ApplyCapturePolicyBoundary(ctx, filter, nil, apply)
}

func (s *LocalSource) ApplyCapturePolicyBoundary(ctx context.Context, filter string, predicate *bpfutil.Predicate, apply func() error) error {
	if len(s.config.OfflineFiles) > 0 {
		return s.applyInitialOfflinePolicy(ctx, filter, predicate, apply)
	}
	if apply == nil {
		return nil
	}
	s.boundaryMu.Lock()
	defer s.boundaryMu.Unlock()

	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return errors.New("local capture source is closed")
	}
	if err := s.validateLivePredicateLocked(livePredicate(filter, predicate)); err != nil {
		s.mu.Unlock()
		return err
	}
	if !s.started {
		s.mu.Unlock()
		err := apply()
		if err == nil || sharedfilter.IsPolicyPublished(err) {
			s.mu.Lock()
			s.config.BPFFilter = filter
			s.capturePredicate = predicate.Clone()
			s.mu.Unlock()
		}
		return err
	}
	captureCancel := s.captureCancel
	captureDone := s.captureDone
	batchingDone := s.batchingDone
	packetBuffer := s.packetBuffer.Load()
	sourceCtx := s.ctx
	s.mu.Unlock()

	// Source Stop is authoritative even when the caller's management context
	// remains live. Joining this boundary also fences final Batches closure.
	boundaryCtx, cancelBoundary := context.WithCancel(ctx)
	stopSource := context.AfterFunc(sourceCtx, cancelBoundary)
	defer stopSource()
	defer cancelBoundary()
	ctx = boundaryCtx

	if captureCancel != nil {
		captureCancel()
	}
	if err := waitDone(ctx, captureDone); err != nil {
		return fmt.Errorf("quiesce local capture: %w", err)
	}
	if packetBuffer != nil {
		// Producers have quiesced, so close only the input lanes. The batching
		// worker must consume every packet already admitted before the policy
		// boundary is allowed to advance.
		packetBuffer.CloseInputs()
	}
	if err := waitDone(ctx, batchingDone); err != nil {
		if packetBuffer != nil {
			// A stalled consumer must not leak the merger indefinitely. Close is
			// the forced-cancellation path after graceful draining has timed out.
			packetBuffer.Close()
		}
		return fmt.Errorf("drain local capture workers: %w", err)
	}

	s.mu.Lock()
	owner, hasOwner := s.tcpAssembler.(TCPPolicyOwner)
	nativePolicy, hasNativePolicy := s.nativePacketProcessor.(NativePolicyOwner)
	s.mu.Unlock()
	if hasNativePolicy {
		if err := nativePolicy.QuiescePolicy(ctx); err != nil {
			return fmt.Errorf("quiesce local native policy owner: %w", err)
		}
	}
	if hasOwner {
		quiesced := make(chan error, 1)
		go func() { quiesced <- owner.QuiescePolicy(ctx) }()
		// Raw workers have joined, but native parser work may still be queued.
		// Keep its output consumer alive and flush partial batches so terminal
		// callbacks can cross the processor before their producer is joined.
		for {
			select {
			case err := <-quiesced:
				if err != nil {
					return fmt.Errorf("quiesce local TCP policy owner: %w", err)
				}
				goto producersJoined
			case injected, ok := <-s.tcpInjectionChan:
				if ok {
					s.processTCPInjection(injected)
					s.sendBatch()
				}
			}
		}
	producersJoined:
		// All old senders have joined. Drain their remaining accepted output
		// with the old application policy before the processor barrier.
		for {
			select {
			case injected, ok := <-s.tcpInjectionChan:
				if !ok {
					goto injectionsDrained
				}
				s.processTCPInjection(injected)
			default:
				goto injectionsDrained
			}
		}
	}
injectionsDrained:
	if err := ctx.Err(); err != nil {
		return err
	}
	s.sendBatch()
	s.retireSMS(true)

	processed := make(chan struct{})
	barrier := &PacketBatch{SourceID: s.SourceID(), AfterProcess: []func(){func() { close(processed) }}}
	select {
	case s.batches <- barrier:
	case <-ctx.Done():
		return fmt.Errorf("enqueue local processor drain barrier: %w", ctx.Err())
	}
	if err := waitDone(ctx, processed); err != nil {
		return fmt.Errorf("drain local processor pipeline: %w", err)
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	if s.ctx == nil || s.ctx.Err() != nil {
		return errors.New("local capture is stopping")
	}
	if err := apply(); err != nil {
		return err
	}
	if hasOwner {
		if err := owner.ResumePolicy(s.ctx); err != nil {
			return fmt.Errorf("resume local TCP policy owner: %w", err)
		}
	}
	if hasNativePolicy {
		if err := nativePolicy.ResumePolicy(s.ctx); err != nil {
			return fmt.Errorf("resume local native policy owner: %w", err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil || s.ctx.Err() != nil {
		return errors.New("local capture is stopping")
	}
	replacementBuffer, err := s.newPacketBuffer()
	if err != nil {
		return fmt.Errorf("recreate packet buffer: %w", err)
	}
	s.replacePacketBuffer(packetBuffer, replacementBuffer)
	if err := s.startCaptureLocked(filter, predicate); err != nil {
		replacementBuffer.Close()
		return err
	}
	s.batchingDone = make(chan struct{})
	s.wg.Add(1)
	go func(done chan struct{}) {
		defer close(done)
		s.batchingLoopWithWorkers(s.detectionWorkers)
	}(s.batchingDone)
	return nil
}

func waitDone(ctx context.Context, done <-chan struct{}) error {
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// TCPPolicyOwner owns asynchronous parser work independently of raw workers.
// Quiesce joins old callbacks; Resume retains valid correlation while replacing
// framing. Abort must release sink waits and join before returning.
type TCPPolicyOwner interface {
	QuiescePolicy(context.Context) error
	ResumePolicy(context.Context) error
	AbortCapture()
}

// Stop gracefully stops the source.
func (s *LocalSource) Stop() {
	s.mu.Lock()
	// Installed parser ownership is terminal even before capture starts.
	s.stopped = true
	started := s.started
	if s.cancel != nil {
		s.cancel()
	}
	owner, hasOwner := s.tcpAssembler.(TCPPolicyOwner)
	s.mu.Unlock()
	if hasOwner {
		owner.AbortCapture()
	}
	if !started {
		if err := s.finishNativeCapture(); err != nil {
			logger.Error("Finish unused native packet processor", "error", err)
		}
	}
	// Cancel asynchronous owners before waiting for a boundary that might be
	// joining them. Once this lock passes, no old policy callback can resume.
	s.boundaryMu.Lock()
	s.initialLanes = nil
	s.mu.Lock()
	dnsProcessor := s.dnsProcessor
	captureDone := s.captureDone
	s.mu.Unlock()
	if len(s.config.OfflineFiles) > 0 {
		if captureDone != nil {
			<-captureDone
		}
		s.retryOfflineCleanup()
	}
	s.boundaryMu.Unlock()
	if dnsProcessor != nil {
		dnsProcessor.Stop()
	}
	s.closeSMS()
}

// IsStarted returns whether the source has been started.
func (s *LocalSource) IsStarted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.started
}

// Interfaces returns the configured capture interfaces.
func (s *LocalSource) Interfaces() []string {
	return s.config.Interfaces
}

var errNativeOriginalConversion = errors.New("convert native original packet representation")

// convertPacketInfoChecked builds a local analyzer annotation carrier. Packet
// storage is borrowed from immutable capture owners, never copied into a second
// complete protobuf packet array. Actual transport encoding owns its bytes.
func convertPacketInfoChecked(info capture.PacketInfo) (*data.CapturedPacket, error) {
	kind := pipeline.SourceLiveCapture
	if info.SourcePath != "" || info.Provenance != nil {
		kind = pipeline.SourcePCAPReplay
	}
	if original := info.OriginalRecord(); original != nil {
		view, err := packetview.Apply(original.Data(), original.LinkType(), original.Recipe())
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errNativeOriginalConversion, err)
		}
		if info.Packet == nil || view.LinkType != info.LinkType || !bytes.Equal(view.Packet.Data(), info.Packet.Data()) {
			return nil, fmt.Errorf("%w: analysis view differs from original packet recipe", errNativeOriginalConversion)
		}
		if kind != pipeline.SourcePCAPReplay {
			// The carrier exposes owned annotations while borrowing immutable local
			// packet arrays. Keep RADIUS raw storage borrowed through this synchronous
			// validation too; its parser-owned metadata retains its separate bounds.
			observation := info.RADIUS
			info.RADIUS = nil
			envelope := captureadapter.FromPacketInfo(info, kind)
			envelope.RADIUS = observation
			carrier, err := grpcadapter.CapturedPacketCarrier(envelope)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", errNativeOriginalConversion, err)
			}
			return carrier, nil
		}
	}
	// This is an internal analysis-metadata carrier, not a wire publication.
	// Offline normalization restores exact local time and original provenance
	// from PacketInfo; timestamps outside signed wire nanoseconds stay valid
	// locally. Final external encoding remains checked by grpcadapter.
	var payload []byte
	var captured, length int
	var timestamp int64
	if info.Packet != nil {
		payload = info.Packet.Data()
		captured = len(payload)
		if metadata := info.Packet.Metadata(); metadata != nil {
			captured, length, timestamp = metadata.CaptureLength, metadata.Length, metadata.Timestamp.UnixNano()
		}
	}
	if timestamp == 0 {
		timestamp = time.Now().UnixNano()
	}
	return &data.CapturedPacket{Data: payload, TimestampNs: timestamp, CaptureLength: uint32(captured), OriginalLength: uint32(length), InterfaceIndex: capture.CaptureInterfaceIndex(info.Packet), LinkType: uint32(info.LinkType), InterfaceName: info.Interface}, nil
}

// Ensure LocalSource implements PacketSource.
var _ PacketSource = (*LocalSource)(nil)

// SupportsRADIUS reports whether observation processing and matching are installed.
func (s *LocalSource) SupportsRADIUS() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.appFilter.(radius.ObservationMatcher)
	return s.config.ProtocolMode != "voip" && s.radiusProcessor != nil && ok
}

// RADIUSCaptureBPF returns bidirectional service visibility for configured ports.
func (s *LocalSource) RADIUSCaptureBPF() string { return radius.CaptureBPF(s.config.RADIUSPorts...) }

// MediaAdmissionStatus snapshots the optional local capture optimization without
// changing existing capture drop counter meanings.
func (s *LocalSource) MediaAdmissionStatus() *mediaadmission.Snapshot {
	if s.config.AdmissionStatus == nil {
		return &mediaadmission.Snapshot{Scopes: []mediaadmission.ScopeTelemetry{{ScopeStatus: mediaadmission.ScopeStatus{State: mediaadmission.StateDisabled}}}}
	}
	snapshot := s.config.AdmissionStatus.Status()
	return &snapshot
}

func (s *LocalSource) filterCacheKey(callID, iface string, lifetime callregistry.Lifetime) string {
	s.mu.Lock()
	processor := s.voipProcessor
	s.mu.Unlock()
	if processor == nil {
		return callID
	}
	return processor.FilterCacheKeyForLifetime(callID, iface, lifetime)
}

// filterCacheKeyForScope retains an already resolved physical call incarnation.
// Empty scope preserves legacy live behavior; a private file key is never
// downgraded to a raw Call-ID when lookup or lifetime validation fails.
func (s *LocalSource) filterCacheKeyForScope(callID, iface, scope string, lifetime callregistry.Lifetime) string {
	if scope == "" {
		return s.filterCacheKey(callID, iface, lifetime)
	}
	s.mu.Lock()
	processor := s.voipProcessor
	s.mu.Unlock()
	if processor == nil {
		return ""
	}
	return processor.FilterCacheKeyForScopeLifetime(callID, iface, scope, lifetime)
}

// TCP injection and queued SMS retain the original packet facts rather than a
// current-source cursor. Resolve exactly the native processor's file key.
func (s *LocalSource) filterCacheKeyForPacket(callID string, info capture.PacketInfo, lifetime callregistry.Lifetime) string {
	s.mu.Lock()
	processor := s.voipProcessor
	s.mu.Unlock()
	if processor == nil {
		return callID
	}
	scope, err := processor.CorrelationKeyForPacketInfo(info)
	if err != nil {
		logger.Error("Resolve local VoIP selection scope", "error", err)
		return ""
	}
	return s.filterCacheKeyForScope(callID, info.Interface, scope, lifetime)
}

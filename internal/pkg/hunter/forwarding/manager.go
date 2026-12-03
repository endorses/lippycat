//go:build hunter || all

package forwarding

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/buffer"
	"github.com/endorses/lippycat/internal/pkg/hunter/pacing"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
)

// PacketProcessor is an optional interface for custom packet processing
// before packets are forwarded to the processor. This allows VoIP mode
// to buffer and filter packets based on call state.
type PacketProcessor interface {
	ProcessPacket(pktInfo capture.PacketInfo) bool
}

type replayObservationProcessor interface {
	AdvanceReplayObservation(time.Time) error
}

// CaptureFilterTypeProvider declares the selecting families implemented by a
// typed custom processor. Startup intersects this with the requested catalog;
// it does not imply support for generic RADIUS observation ingress.
type CaptureFilterTypeProvider interface {
	SupportedCaptureFilterTypes() []string
}

// SelectionPolicyContinuity is an explicit opt-in for retained analyzers that
// freeze ordinary selecting lifetimes on every original contribution and check
// them again at final forwarding admission. Unqualified analyzers keep their
// strict capture-generation boundary, even when the kernel BPF is unchanged.
type SelectionPolicyContinuity interface {
	PreservesSelectionLifetimes() bool
}

type rtpAttributionProvider interface {
	RTPAttributionStats() voip.RTPAttributionStats
}

type rtpAttributionRecorderReceiver interface {
	SetRTPAttributionRecorder(func(unresolved, ambiguous, suppressed uint64))
}

type rtpAttributionRecorder interface {
	RecordRTPAttribution(unresolved, ambiguous, suppressed uint64)
}

// ApplicationFilter provides application-layer packet filtering (protocol-agnostic)
type ApplicationFilter interface {
	// MatchPacket checks if a packet matches any filter.
	MatchPacket(packet gopacket.Packet) bool

	// MatchPacketWithIDs checks if a packet matches any filters and returns the matched filter IDs.
	// Used for LI correlation to map matched filters back to intercept task XIDs.
	MatchPacketWithIDs(packet gopacket.Packet) (matched bool, filterIDs []string)
}

// ApplicationFilterReceiver is an interface for components that can receive ApplicationFilter updates.
// This allows Hunter to inject the ApplicationFilter into packet processors after initialization,
// supporting the pattern where processors are created before Hunter.Start() but need the filter
// that is created inside Start().
type ApplicationFilterReceiver interface {
	SetApplicationFilter(filter voip.ApplicationFilter)
}

var _ ApplicationFilterReceiver = (*voip.VoIPPacketProcessor)(nil)

// DNSMetadataProvider provides DNS metadata for packets.
// Used for DNS tunneling detection at the hunter edge.
type DNSMetadataProvider interface {
	// ProcessPacket parses a DNS packet and returns proto-ready metadata.
	// Returns nil if the packet is not a DNS packet or parsing fails.
	ProcessPacket(packet gopacket.Packet) *types.DNSMetadata
}

// dnsCaptureBoundaryProvider optionally separates capture-derived DNS state
// across real source gaps. The capture owner supplies the boundary; a transport
// reconnect without a new source does not reset this shared provider.
type dnsCaptureBoundaryProvider interface {
	AdvanceBoundary(time.Time)
}

func (m *Manager) updateCaptureBoundary() {
	if source, ok := m.packetBufferProv.(interface {
		CaptureReopenBoundary() clockdomain.CaptureBoundary
	}); ok {
		b := source.CaptureReopenBoundary()
		if err := m.radiusProcessor.AdvanceCaptureBoundary(b); err != nil {
			logger.Error("Failed to reset RADIUS capture epoch", "error", err)
		}
		if provider, ok := m.dnsMetadataProvider.(interface {
			AdvanceCaptureBoundary(clockdomain.CaptureBoundary)
		}); ok {
			provider.AdvanceCaptureBoundary(b)
		} else if provider, ok := m.dnsMetadataProvider.(dnsCaptureBoundaryProvider); ok {
			provider.AdvanceBoundary(b.At)
		}
	} else if source, ok := m.packetBufferProv.(interface{ CaptureBoundary() time.Time }); ok {
		at := source.CaptureBoundary()
		if err := m.radiusProcessor.AdvanceBoundary(at); err != nil {
			logger.Error("Failed to reset RADIUS capture epoch", "error", err)
		}
		if provider, ok := m.dnsMetadataProvider.(dnsCaptureBoundaryProvider); ok {
			provider.AdvanceBoundary(at)
		}
	}
}

// StatsCollector provides access to hunter statistics
type StatsCollector interface {
	IncrementCaptured()
	IncrementMatched()
	IncrementForwarded(count uint64)
	IncrementDropped(count uint64)
	IncrementRetirementDiscards(count uint64)
	GetDropCounts() (batchChannelDrops, retirementDiscards uint64)
	GetCaptured() uint64
	GetMatched() uint64
	GetDropped() uint64
}

type rtpAttributionStatsSink interface {
	SetRTPAttribution(unresolved, ambiguous, inheritanceSuppressed uint64)
}

// batchQueueRefusalStats is optional for compatibility with collectors that do
// not measure this stage. Unknown must not be published as a measured zero.
type batchQueueRefusalStats interface {
	RecordBatchQueueRefusedPacketProducts(uint64)
	GetBatchQueueRefusedPacketProducts() uint64
}

type legacyBatchQueueRefusalStats interface {
	IncrementBatchQueueRefusedPacketProducts(uint64)
	GetBatchQueueRefusedPacketProducts() uint64
}

// Optional to preserve unknown availability for legacy collector implementations.
type selectionRevalidationStats interface {
	RecordSelectionRevalidationRejectedPacketProducts(uint64)
	GetSelectionRevalidationRejectedPacketProducts() uint64
}

// Queued boundary refusals are a separate subset of the legacy drop total.
// Older collectors cannot qualify this measurement, including a measured zero.
type queuedBoundaryRefusalStats interface {
	RecordQueuedBoundaryRefusedPacketProducts(uint64)
	GetQueuedBoundaryRefusedPacketProducts() uint64
}

// Prequeue refusals count concrete rejected envelopes before staging.
type prequeueBoundaryRefusalStats interface {
	RecordPrequeueBoundaryRefusedPacketProducts(uint64)
	GetPrequeueBoundaryRefusedPacketProducts() uint64
}

// Send errors describe uncertain attempted products, not unique packet loss.
// Legacy collectors without this optional stage retain unknown availability.
type sendErrorStats interface {
	RecordSendErrorPacketProducts(uint64)
	GetSendErrorPacketProducts() uint64
}

// Boundary calls do not expose their retained packet cardinality. Only owners
// implementing this capability may publish measured call-attempt counters.
type observedBoundaryRefusalStats interface {
	RecordObservedCaptureBoundaryRefusedAttempts(uint64)
	GetObservedCaptureBoundaryRefusedAttempts() uint64
}

// PacketBufferProvider provides access to the packet buffer
type PacketBufferProvider interface {
	GetPacketBuffer() *capture.PacketBuffer
}

// ProductionDecision describes the gate observation that admitted or refused work.
type ProductionDecision uint8

const (
	ProductionRefused ProductionDecision = iota
	ProductionAdmitted
	ProductionShutdown
	ProductionDestinationRefused
)

// PreparedBatchStaging reserves the first packet batch for a hunter run. Copies
// share one claim, including when a connection and persistent producer overlap.
type PreparedBatchStaging struct {
	capacity int
	claim    func() []*pipeline.PacketEnvelope
}

func PrepareBatchStaging(capacity int) (PreparedBatchStaging, error) {
	batch, err := allocateBatchStaging(capacity)
	if err != nil {
		return PreparedBatchStaging{}, err
	}
	var once sync.Once
	claim := func() (owned []*pipeline.PacketEnvelope) {
		once.Do(func() {
			owned = batch
			batch = nil
		})
		return owned
	}
	return PreparedBatchStaging{capacity: capacity, claim: claim}, nil
}

func (p PreparedBatchStaging) take(capacity int) ([]*pipeline.PacketEnvelope, error) {
	if p.claim != nil {
		if p.capacity != capacity {
			return nil, errors.New("prepared packet batch capacity differs from configuration")
		}
		if batch := p.claim(); batch != nil {
			return batch, nil
		}
	}
	return allocateBatchStaging(capacity)
}

func allocateBatchStaging(capacity int) (batch []*pipeline.PacketEnvelope, err error) {
	defer func() {
		if cause := recover(); cause != nil {
			err = fmt.Errorf("cannot allocate staging for %d packets: %v", capacity, cause)
		}
	}()
	return make([]*pipeline.PacketEnvelope, 0, capacity), nil
}

// Config contains forwarding configuration.
type Config struct {
	PreparedBatchStaging  PreparedBatchStaging
	ForwardingPayloadPool *payloadbudget.Pool
	// PreserveFragmentOriginals requires the exact finite replay capability on each sender.
	PreserveFragmentOriginals bool
	// PreserveTCPOriginals requires the authenticated finite TCP profile.
	PreserveTCPOriginals bool
	// PreserveFragmentedTCPOriginals requires TCP originals with fragment membership.
	PreserveFragmentedTCPOriginals bool
	// PreserveLiveTCPOriginals requires authenticated live packet readiness.
	PreserveLiveTCPOriginals bool
	// The native live source owns physical policy generations from capture
	// through handoff. Publishing a new generation fences queued groups.
	PreserveLiveFragmentOriginals bool
	LiveFragmentPolicyCurrent     func(uint64) bool
	// SignallingSelectionToken identifies explicit startup SIP-all authority.
	// It is local-only and must never be recreated from transported metadata.
	SignallingSelectionToken [32]byte
	// ValidateRemoteSignalling consults the one current capture-policy owner;
	// the per-packet argument contains frozen original dialog selection only.
	ValidateRemoteSignalling func(*pipeline.PacketEnvelope, *pipeline.RemoteSignallingSelection) bool
	// ValidateRemoteMedia re-resolves an ordinary media rule for the original
	// packet and returns that rule's inherited attribution only if still current.
	ValidateRemoteMedia func(*pipeline.PacketEnvelope, [32]byte) ([]string, bool)
	// LearnedCapture proposes independently authorized selections before ordinary
	// packet filters; nil results continue the ordinary path.
	LearnedCapture func(capture.PacketInfo) (*pipeline.PacketEnvelope, error)
	// ValidateCaptureSelection is mandatory for proof-bearing packets at both
	// admission and sealing, independently of the ordinary capture lease mode.
	// Both legacy proof and typed learned evidence require this authority check.
	ValidateCaptureSelection func(*pipeline.PacketEnvelope) bool
	ObservationDomain        func(string) (uint32, bool)
	// BatchSink makes this manager a lifetime producer. It uses the same packet
	// processing/batching path without owning a connection or an overflow sender.
	BatchSink func(*pipeline.PacketBatch) error
	// ExternalProducer prevents connection generations consuming capture twice.
	ExternalProducer bool
	// FiniteReplayQueue separates a run-owned, bounded capture producer from its
	// replaceable best-effort senders. ExternalProducer selects the sender role.
	FiniteReplayQueue *FiniteReplayQueue
	// DurableSendNext sends bounded retained work and waits for verified custody.
	// The durable receipt owner accounts delivery at commitment, independently
	// of this waiter returning successfully.
	DurableSendNext func(context.Context, data.DataService_StreamPacketsClient, func(context.Context) error) (uint64, error)
	// FinishCapture joins capture-owned protocol workers before the final seal.
	// A false argument denotes transport cancellation; the owner decides whether
	// its capture lifetime has actually ended (reconnect alone must preserve it).
	FinishCapture func(sourceEnded bool)
	// ReplayObservationFailed latches a native analysis failure before the
	// forwarding worker joins the protocol owner and seals its accepted tail.
	ReplayObservationFailed func(error)
	ProductionDecision      func() ProductionDecision
	// ShutdownCutoff reports that the run owner has ended accepted work.
	// A route cancellation or the initial graceful stop request alone does not.
	ShutdownCutoff func() bool
	// SendAllowed is an optional final handoff gate, independent of capture
	// production. It must be passive and nonblocking; false retires pending
	// best-effort work without attempting an RPC or deleting reliable custody.
	SendAllowed              func() bool
	CaptureAllowed           func(time.Time) bool
	RequireCaptureProvenance bool
	InitialCapturePolicy     []byte
	// CapturePolicyState survives stream replacement. ExternalProducer senders
	// never claim this capture producer owner.
	CapturePolicyState *CapturePolicyState
	// CaptureRADIUSProcessor is borrowed from the capture lifetime. A transport
	// replacement must neither recreate nor close this owner. Nil keeps the
	// standalone manager's existing ownership of a fresh capture processor.
	CaptureRADIUSProcessor *radius.CaptureProcessor
	RADIUSPorts            []uint16
	RADIUSScope            radius.CaptureScope
	RADIUSOnly             bool
	RADIUSCorrelation      radius.CorrelatorConfig
	RADIUSMatcher          radius.ObservationMatcher
	HunterID               string
	BatchSize              int
	BatchTimeout           time.Duration
	BufferSize             int
	BatchQueueSize         int // Number of batches to buffer for async sending (0 = default)
	IncludeHTTPHeaders     bool

	// Disk overflow buffer (optional)
	DiskBufferEnabled bool   // Enable disk overflow buffer
	DiskBufferDir     string // Directory for disk buffer (default: /var/tmp/lippycat-buffer)
	DiskBufferMaxSize uint64 // Maximum disk buffer size in bytes (default: 1GB)

	// SlowSendInterval paces sends while the processor requests FLOW_SLOW.
	// Zero uses the package default.
	SlowSendInterval time.Duration

	// SendTimeout is the maximum time a generation may spend in stream.Send.
	// Zero uses constants.DefaultSendTimeout.
	SendTimeout time.Duration

	// Clock is injectable for deterministic pacing tests. Nil uses monotonic live time.
	Clock Clock
	// AdmissionLimiter is shared by successive senders for one capture lifetime.
	// Its clock must match Clock. Nil creates a sender-local limiter.
	AdmissionLimiter *pacing.Limiter
	// DeferAdmission requires ReleaseAdmission after initial policy and flow.
	DeferAdmission bool
}

// Clock is injectable for monotonic sender pacing.
type Clock = pacing.Clock

// Manager handles packet batching and forwarding to processor
type Manager struct {
	stagingHolding, senderHolding *packetqueuetelemetry.HoldingToken
	initErr                       error  // immutable constructor rejection; non-nil means terminal inert manager
	captureGeneration             uint64 // protected by batchMu; changes under processingMu
	capturePolicyOwner            *capturePolicyOwner
	radiusProcessor               *radius.CaptureProcessor
	config                        Config

	// Streaming
	stream          data.DataService_StreamPacketsClient
	streamMu        sync.Mutex
	streamReady     chan struct{}
	streamReadyOnce sync.Once
	admissionReady  chan struct{}
	admissionOnce   sync.Once

	// sealMu preserves detach-to-custody ordering across concurrent flushes.
	// Selection releases run outside batchMu, but within this sealing boundary.
	sealMu       batchSeal
	closeErr     error // sealMu; retained cleanup outcome for repeated Close
	closeSettled bool  // sealMu; distinct from the processing/admission fence

	// Native replay progress joins callbacks that need processingMu. Policy
	// publication and Close take this outer lock before acquiring processingMu.
	replayObservationMu sync.Mutex

	// Batching
	batchMu            sync.Mutex
	processingMu       sync.Mutex
	capturePolicy      []byte
	currentBatchPolicy *pipeline.BatchCapturePolicy
	currentBatch       []*pipeline.PacketEnvelope
	batchClosed        bool // batchMu; terminal admission fence
	ownerClosed        bool // batchMu; excludes a policy-publication fence
	closedForShutdown  bool // batchMu; frozen at first owner Close
	batchSequence      uint64

	// productionDone covers protocol EOF finalization and the final batch seal.
	productionDone          chan struct{}
	reliableProductionFault atomic.Pointer[reliableFiniteProductionFault]

	// Batch sending (async)
	batchQueue         chan *pipeline.PacketBatch
	senderWg           sync.WaitGroup // tracks batch sender goroutine
	senderStopped      atomic.Bool    // set after the sole sender releases its stream
	deliveryRequests   chan deliveryRequest
	deliveryDone       chan struct{}
	deliveryIncomplete atomic.Bool // this sender observed an unsuccessful/uncertain handoff
	replayFinished     atomic.Bool // this sender received processor confirmation for its finite pass

	// Disk overflow buffer (optional)
	diskBuffer  *buffer.DiskOverflowBuffer
	overflowMu  sync.Mutex
	diskBacklog bool

	// Flow control
	flowControlState atomic.Int32  // FlowControl enum value
	paused           atomic.Bool   // Whether sending is paused
	flowChanged      chan struct{} // wakes the sender when transmission policy changes
	clock            Clock
	pacer            *pacing.Limiter

	// Connection health tracking
	consecutiveFailures atomic.Int32 // Track consecutive send failures
	disconnectCallback  func()       // Called when connection appears dead
	disconnectOnce      sync.Once
	disconnectMu        sync.Mutex
	disconnectPending   bool
	disconnectNotified  bool
	disconnectRetired   bool // disconnectMu; fences callback WaitGroup additions
	disconnectWg        sync.WaitGroup

	// Optional packet processing
	packetProcessor      PacketProcessor
	finitePublication    finitePacketPublisher
	rtpAttributionDirect bool // configured before processing; callbacks target the run collector directly
	applicationFilter    ApplicationFilter
	dnsMetadataProvider  DNSMetadataProvider

	// Dependencies
	statsCollector   StatsCollector
	packetBufferProv PacketBufferProvider

	// Context management
	connCtx context.Context
}

// New creates a new forwarding manager with a persistent batch queue
// The queue is provided externally to survive reconnections
func New(config Config, statsCollector StatsCollector, packetBufferProv PacketBufferProvider, connCtx context.Context, batchQueue chan *pipeline.PacketBatch) *Manager {
	m, err := NewChecked(config, statsCollector, packetBufferProv, connCtx, batchQueue)
	if err == nil {
		return m
	}
	logger.Error("Failed to initialize packet forwarding", "error", err)
	done := make(chan struct{})
	close(done)
	return &Manager{initErr: err, batchClosed: true, productionDone: done}
}

// NewChecked rejects invalid resource configuration before any constructor
// effects. Persistent queue custody remains with the caller across reconnects.
func NewChecked(config Config, statsCollector StatsCollector, packetBufferProv PacketBufferProvider, connCtx context.Context, batchQueue chan *pipeline.PacketBatch) (*Manager, error) {
	var err error
	config, err = NormalizeResourceConfig(config)
	if err != nil {
		return nil, err
	}
	if config.PreserveFragmentOriginals && config.FiniteReplayQueue == nil && config.BatchSink == nil && config.DurableSendNext == nil {
		return nil, packetwire.ErrFragmentOriginalsUnsupported
	}
	if config.PreserveTCPOriginals && (config.FiniteReplayQueue == nil && config.BatchSink == nil || config.DurableSendNext != nil || config.DiskBufferEnabled ||
		config.PreserveFragmentOriginals || config.PreserveLiveFragmentOriginals || config.PreserveLiveTCPOriginals || config.RequireCaptureProvenance) {
		return nil, packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	if config.PreserveFragmentedTCPOriginals && !config.PreserveLiveTCPOriginals && (!config.PreserveTCPOriginals || config.FiniteReplayQueue == nil && config.BatchSink == nil) {
		return nil, packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	if config.PreserveLiveTCPOriginals && (config.PreserveFragmentOriginals || config.PreserveLiveFragmentOriginals ||
		config.FiniteReplayQueue != nil || config.DurableSendNext != nil || config.DiskBufferEnabled ||
		config.RequireCaptureProvenance || config.LiveFragmentPolicyCurrent == nil || config.ForwardingPayloadPool == nil) {
		return nil, packetwire.ErrLiveTCPOriginalsUnsupported
	}
	if config.PreserveLiveFragmentOriginals && (config.PreserveFragmentOriginals || config.FiniteReplayQueue != nil || config.DiskBufferEnabled || config.LiveFragmentPolicyCurrent == nil || config.ForwardingPayloadPool == nil) {
		return nil, packetwire.ErrLiveFragmentOriginalsUnsupported
	}
	if queue := config.FiniteReplayQueue; queue != nil {
		if config.BatchSink != nil || config.DurableSendNext != nil || config.DiskBufferEnabled {
			return nil, errors.New("best-effort finite replay requires a memory-only queue")
		}
		if queue.batches != batchQueue || cap(batchQueue) == 0 {
			return nil, errors.New("best-effort finite replay requires its bounded run-owned batch channel")
		}
	}
	startSender := config.BatchSink == nil && (config.FiniteReplayQueue == nil || config.ExternalProducer)
	if config.Clock == nil {
		config.Clock = pacing.RealClock{}
	}
	staging, err := config.PreparedBatchStaging.take(config.BatchSize)
	if err != nil {
		return nil, fmt.Errorf("forwarding.batch_size: %w", err)
	}
	m := &Manager{
		config:           config,
		currentBatch:     staging,
		productionDone:   make(chan struct{}),
		deliveryRequests: make(chan deliveryRequest, 1),
		deliveryDone:     make(chan struct{}),
		statsCollector:   statsCollector,
		packetBufferProv: packetBufferProv,
		connCtx:          connCtx,
		batchQueue:       batchQueue, // Use provided persistent queue
		flowChanged:      make(chan struct{}, 1),
		clock:            config.Clock,
		streamReady:      make(chan struct{}),
		admissionReady:   make(chan struct{}),
		pacer:            config.AdmissionLimiter,
		capturePolicy:    append([]byte(nil), config.InitialCapturePolicy...),
	}

	m.config.InitialCapturePolicy = nil // The active publication owns the detached initial policy.
	if config.CapturePolicyState != nil && !config.ExternalProducer {
		m.capturePolicyOwner = &capturePolicyOwner{}
		m.captureGeneration, err = config.CapturePolicyState.bind(connCtx, m.capturePolicyOwner, config.InitialCapturePolicy)
		if err != nil {
			return nil, err
		}
	} else {
		m.captureGeneration = captureGenerations.Add(1)
	}

	if m.pacer == nil {
		m.pacer = pacing.New(config.Clock, config.SlowSendInterval)
	}
	if !config.DeferAdmission {
		m.ReleaseAdmission()
	}

	m.radiusProcessor = config.CaptureRADIUSProcessor
	if m.radiusProcessor == nil {
		var radiusErr error
		m.radiusProcessor, radiusErr = radius.NewLiveCaptureProcessor(captureScope(config), config.RADIUSCorrelation, config.RADIUSPorts...)
		if radiusErr != nil {
			logger.Error("Failed to initialize RADIUS capture", "error", radiusErr)
		}
	}

	// Initialize disk overflow buffer if enabled
	if config.DiskBufferEnabled {
		diskBuf, err := buffer.New(buffer.Config{
			ForwardingPayloadPool: config.ForwardingPayloadPool,
			Dir:                   config.DiskBufferDir,
			MaxDiskBytes:          config.DiskBufferMaxSize,
		})
		if err != nil {
			logger.Error("Failed to initialize disk overflow buffer", "error", err)
		} else {
			m.diskBuffer = diskBuf
			if recorder, ok := statsCollector.(interface{ EnableBestEffortDiskWriteCounter() }); ok {
				recorder.EnableBestEffortDiskWriteCounter()
			}
			if recorder, ok := statsCollector.(interface{ EnableBestEffortDiskRetirementCounters() }); ok {
				recorder.EnableBestEffortDiskRetirementCounters()
			}
			logger.Info("Disk overflow buffer enabled",
				"dir", config.DiskBufferDir,
				"max_size_mb", config.DiskBufferMaxSize/(1024*1024))
		}
	}

	if provider, ok := statsCollector.(interface {
		HoldingRegistry() *packetqueuetelemetry.HoldingRegistry
	}); ok {
		registry := provider.HoldingRegistry()
		one := uint64(1)
		capacity := uint64(cap(m.currentBatch))
		m.stagingHolding = registry.Register(data.PacketHoldingKind_PACKET_HOLDING_KIND_STAGING, &capacity, &one)
		if startSender && config.DurableSendNext == nil {
			m.senderHolding = registry.Register(data.PacketHoldingKind_PACKET_HOLDING_KIND_SENDER, nil, &one)
		}
	}
	if config.DurableSendNext == nil {
		if recorder, ok := statsCollector.(interface{ EnablePacketDiscardCounters() }); ok {
			recorder.EnablePacketDiscardCounters()
		}
	}
	if startSender && config.DurableSendNext == nil {
		if recorder, ok := statsCollector.(interface{ EnableBestEffortDiskReplayCounters() }); ok && m.diskBuffer != nil {
			recorder.EnableBestEffortDiskReplayCounters()
		}
		if recorder, ok := statsCollector.(interface{ EnableBestEffortHandoffCounters() }); ok {
			recorder.EnableBestEffortHandoffCounters()
		}
		if recorder, ok := statsCollector.(interface{ EnableForwardingRepresentationCounters() }); ok {
			recorder.EnableForwardingRepresentationCounters()
		}
	}
	if !config.ExternalProducer && config.DurableSendNext == nil {
		if recorder, ok := statsCollector.(interface{ EnableCaptureQueueGateCounters() }); ok && packetBufferProv != nil && config.ProductionDecision != nil {
			recorder.EnableCaptureQueueGateCounters()
		}
		if recorder, ok := statsCollector.(interface{ EnableForwardingPayloadCounters() }); ok && config.ForwardingPayloadPool != nil {
			recorder.EnableForwardingPayloadCounters()
		}
		if recorder, ok := statsCollector.(interface{ EnableSelectionCounters() }); ok {
			recorder.EnableSelectionCounters()
		}
		if recorder, ok := statsCollector.(interface{ EnablePrequeueBoundaryCounters() }); ok {
			recorder.EnablePrequeueBoundaryCounters()
		}
	}
	// Start async batch sender goroutine
	if startSender {
		m.senderWg.Add(1)
		if config.DurableSendNext != nil {
			go m.durableSender()
		} else {
			go m.batchSender()
		}
	} else {
		m.senderStopped.Store(true)
	}

	return m, nil
}

// SetStream sets the active data stream for forwarding
func (m *Manager) SetStream(stream data.DataService_StreamPacketsClient) {
	if m.initErr != nil {
		return
	}
	m.streamMu.Lock()
	m.stream = stream
	m.streamMu.Unlock()
	if stream != nil {
		m.streamReadyOnce.Do(func() { close(m.streamReady) })
	}
}

// ReleaseAdmission releases data only after attachment, initial flow and policy
// are coherent. It is safe to call repeatedly; cancellation keeps failed setup
// from consuming the persistent queue or retained spool.
func (m *Manager) ReleaseAdmission() {
	if m.initErr != nil {
		return
	}
	m.admissionOnce.Do(func() { close(m.admissionReady) })
}

func (m *Manager) waitAdmission() bool {
	for _, ready := range []<-chan struct{}{m.streamReady, m.admissionReady} {
		select {
		case <-m.connCtx.Done():
			return false
		case <-ready:
		}
	}
	return m.connCtx.Err() == nil
}

// waitDataAdmission always recomputes from the last actual data admission.
// Timer cancellation and control changes cannot leave a stale buffered tick.
func (m *Manager) waitDataAdmission(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		state := m.GetFlowControlState()
		if state == data.FlowControl_FLOW_PAUSE {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-m.flowChanged:
			}
			continue
		}
		if state != data.FlowControl_FLOW_SLOW {
			return nil
		}
		remaining := m.pacer.Remaining()
		if remaining <= 0 {
			return nil
		}
		timer := m.clock.NewTimer(remaining)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-m.flowChanged:
			timer.Stop()
		case <-timer.Chan():
		}
	}
}

// SetPacketProcessor sets an optional packet processor for custom filtering
func (m *Manager) SetPacketProcessor(processor PacketProcessor) {
	if m.initErr != nil {
		return
	}
	m.packetProcessor = processor
	m.finitePublication = nil
	if native, ok := processor.(finitePacketPublisher); ok && m.usesFinitePublication() && !m.config.ExternalProducer {
		native.SetFinitePublication(true)
		m.finitePublication = native
	}
	m.rtpAttributionDirect = false
	if receiver, ok := processor.(rtpAttributionRecorderReceiver); ok {
		if recorder, ok := m.statsCollector.(rtpAttributionRecorder); ok {
			receiver.SetRTPAttributionRecorder(recorder.RecordRTPAttribution)
			m.rtpAttributionDirect = true
		}
	}
}

// SetDisconnectCallback sets a callback to be invoked when connection appears
// dead. A callback must not call this manager's Wait or Close: it cannot join
// its own completion. Production callbacks signal their connection owner and
// schedule any retry/join work on a separate worker.
func (m *Manager) SetDisconnectCallback(callback func()) {
	if m.initErr != nil {
		return
	}
	m.disconnectMu.Lock()
	if m.disconnectRetired {
		m.disconnectMu.Unlock()
		return
	}
	m.disconnectCallback = callback
	notify := m.disconnectPending && !m.disconnectNotified && callback != nil
	if notify {
		m.disconnectNotified = true
		m.disconnectWg.Add(1)
	}
	m.disconnectMu.Unlock()
	if notify {
		go m.runDisconnectCallback(callback)
	}
}

// SetApplicationFilter sets an optional application-layer filter
func (m *Manager) SetApplicationFilter(filter ApplicationFilter) {
	if m.initErr != nil {
		return
	}
	m.applicationFilter = filter
}

// SetDNSMetadataProvider sets the DNS metadata provider for DNS analysis.
func (m *Manager) SetDNSMetadataProvider(provider DNSMetadataProvider) {
	if m.initErr != nil {
		return
	}
	m.dnsMetadataProvider = provider
}

// HandleFlowControl updates flow control state based on processor signals
func (m *Manager) HandleFlowControl(ctrl *data.StreamControl) {
	if m.initErr != nil {
		return
	}
	oldState := data.FlowControl(m.flowControlState.Load())
	newState := ctrl.FlowControl

	// PAUSE is the only state that gates transmission. CONTINUE and RESUME both
	// release the gate; RESUME remains distinct so the transition is observable.
	m.flowControlState.Store(int32(newState))
	m.paused.Store(newState == data.FlowControl_FLOW_PAUSE)
	select {
	case m.flowChanged <- struct{}{}:
	default:
	}

	// Log state changes
	if oldState != newState {
		logger.Info("Flow control state changed",
			"old_state", oldState,
			"new_state", newState,
			"ack_sequence", ctrl.AckSequence)
	}

	// Handle specific flow control actions
	switch newState {
	case data.FlowControl_FLOW_PAUSE:
		if oldState != data.FlowControl_FLOW_PAUSE {
			logger.Warn("Processor requested pause - buffering packets",
				"recommendation", "processor may be overloaded")
		}

	case data.FlowControl_FLOW_RESUME:
		if oldState == data.FlowControl_FLOW_PAUSE {
			logger.Info("Processor requested resume - sending packets")
		}

	case data.FlowControl_FLOW_SLOW:
		logger.Debug("Processor requested slow down")

	case data.FlowControl_FLOW_CONTINUE:
		// Normal operation - no action needed
		logger.Debug("Flow control: continue",
			"ack_sequence", ctrl.AckSequence)
	}

	// Log errors if any
	if ctrl.Error != "" {
		logger.Error("Processor reported error",
			"error", ctrl.Error,
			"ack_sequence", ctrl.AckSequence)
	}
}

// ForwardPackets reads from packet buffer and forwards batches to processor
func (m *Manager) ForwardPackets(wg *sync.WaitGroup) {
	if m.initErr != nil {
		if wg != nil {
			wg.Done()
		}
		return
	}
	defer wg.Done()
	if m.productionDone != nil {
		defer close(m.productionDone)
	}
	if m.config.ExternalProducer {
		<-m.connCtx.Done()
		return
	}

	// A custom protocol owner may retain inputs and publish them later. Only the
	// fallback application matcher gives a final verdict at this point.
	verdicts, _ := m.statsCollector.(interface{ RecordApplicationFilterVerdict(bool) })

	ticker := time.NewTicker(m.config.BatchTimeout)
	defer ticker.Stop()

	logger.Info("Packet forwarding started",
		"batch_size", m.config.BatchSize,
		"batch_timeout", m.config.BatchTimeout)

	for {
		buffer := m.packetBufferProv.GetPacketBuffer()
		select {
		case <-m.connCtx.Done():
			m.finishCapture(false)
			return

		case <-buffer.FiniteForwardingPressure():
			m.SendBatch()

		case pktInfo, ok := <-buffer.Receive():
			if !ok {
				if owner, ok := m.packetBufferProv.(interface{ FinalObservationTime() (time.Time, bool) }); ok {
					if at, known := owner.FinalObservationTime(); known {
						m.advanceObservation(at)
						if m.radiusProcessor != nil {
							m.radiusProcessor.AdvanceDomain(clockdomain.Replay, at)
						}
					}
				}
				// Channel closed: the source itself has finished, not just transport.
				m.finishCapture(true)
				return
			}
			if pktInfo.RunDrainBarrier() {
				continue
			}

			retired := false
			var replayErr error
			func() {
				defer func() { pktInfo.ReleaseForwardingPayload() }()
				var pending *pipeline.PacketEnvelope
				var pendingMetadata *data.PacketMetadata
				publisher := m.finitePublication
				clock, _ := publisher.(finiteReplayClock)
				defer func() {
					if publisher != nil {
						borrower, borrowsInput := publisher.(interface{ RetainsFiniteInput() bool })
						if pending == nil && !(borrowsInput && borrower.RetainsFiniteInput()) {
							pktInfo.ReleaseProcessedForwardingBytes()
						}
						publisher.DrainFinitePublication(context.WithValue(m.connCtx, finiteRawHolderKey{}, buffer))
						if clock != nil && replayErr == nil {
							replayErr = clock.FinitePublicationError()
						}
					}
					if pending != nil {
						m.admitFiniteRaw(buffer, pending, pendingMetadata)
					}
				}()
				observer, observesReplay := m.packetProcessor.(replayObservationProcessor)
				advanceReplay := observesReplay && pktInfo.ObservationTimeKnown && capture.ExpiryClockDomain(pktInfo) == clockdomain.Replay
				var observedGeneration uint64
				if advanceReplay && publisher != nil {
					observedGeneration, retired, replayErr = m.advanceFinitePublisher(observer, pktInfo.ObservationTime)
					if replayErr != nil || observedGeneration == 0 {
						return
					}
					drainCtx := context.WithValue(m.connCtx, finiteRawHolderKey{}, buffer)
					if clock != nil {
						if replayErr = clock.PrepareFiniteReplayObservation(drainCtx, pktInfo.ObservationTime); replayErr != nil {
							m.countCaptureQueueRetirement()
							return
						}
					} else {
						publisher.DrainFinitePublication(drainCtx)
					}
					advanceReplay = false
				}
				if advanceReplay {
					m.replayObservationMu.Lock()
					defer m.replayObservationMu.Unlock()
				}
				m.processingMu.Lock()
				defer m.processingMu.Unlock()
				if observedGeneration != 0 && (observedGeneration != m.captureGeneration || m.connCtx.Err() != nil) {
					m.recordRetiredCaptureProduct()
					return
				}
				if m.processingClosed() {
					// This dequeued original never reached protocol state. Leave
					// subsequent shared capture-buffer work to the successor.
					retired = true
					return
				}
				releaseProducer, current := m.borrowCaptureProducer()
				if !current {
					retired = true
					return
				}
				defer releaseProducer()
				if !m.allowCaptureInput() {
					return
				}
				if observedGeneration != 0 && clock != nil {
					if replayErr = clock.CommitFiniteReplayObservation(pktInfo.ObservationTime); replayErr != nil {
						m.countCaptureQueueRetirement()
						return
					}
				}
				if advanceReplay {
					// Let older callbacks complete with their original policy while
					// retaining the capture producer through the whole observation.
					replayErr = m.advanceNativeReplayObservation(observer, pktInfo.ObservationTime)
					if replayErr != nil || !m.allowCaptureInput() {
						return
					}
				}
				m.updateCaptureBoundary()
				// Replay admission time is stamped per accepted record; live clocks
				// ignore this value and sample their own monotonic now.
				m.advanceObservation(pktInfo.ObservationTime)
				m.radiusProcessor.AdvanceCaptureObservation(capture.ExpiryClockDomain(pktInfo), pktInfo.ObservationTime, pktInfo.ObservationTimeKnown)
				if m.config.CaptureAllowed != nil && !m.config.CaptureAllowed(time.Now()) {
					m.countCaptureQueueRetirement()
					return
				}
				m.batchMu.Lock()
				generation := m.captureGeneration
				m.batchMu.Unlock()
				capture.StampCapturePolicy(pktInfo.Packet, generation)

				if m.config.LearnedCapture != nil {
					envelope, err := m.config.LearnedCapture(pktInfo)
					if err != nil {
						if errors.Is(err, payloadbudget.ErrFull) || errors.Is(err, payloadbudget.ErrTooLarge) || errors.Is(err, payloadbudget.ErrClosed) {
							m.markFiniteReplayProductionIncomplete(fmt.Errorf("prepare learned packet payload: %w", err))
						}
						m.recordMetadataPreparationFailure(err, true)
						logger.Debug("Learned packet selection rejected", "error", err)
						return
					}
					if envelope != nil {
						full, err := m.AddObservedPacket(envelope)
						if err != nil {
							return
						}
						m.statsCollector.IncrementMatched()
						if full {
							m.SendBatch()
						}
						return
					}
				}

				// Track matched filter IDs for LI correlation
				var matchedFilterIDs []string
				var localSelection *pipeline.LocalSelectionProof

				radiusMatcher, _ := m.applicationFilter.(radius.ObservationMatcher)
				radiusMatcher = radius.CombineMatchers(radiusMatcher, m.config.RADIUSMatcher)
				radiusObservation := capture.ObserveRADIUS(m.radiusProcessor, pktInfo, radiusMatcher)
				if m.config.RADIUSOnly && radiusObservation == nil {
					return
				}
				radiusSelected := radiusObservation != nil && (len(radiusObservation.Direct) > 0 || len(radiusObservation.Inherited) > 0)
				if m.config.RADIUSMatcher != nil && !radiusSelected {
					return
				}

				// Apply custom packet processor if set (for VoIP buffering, etc.)
				if m.packetProcessor != nil {
					forward := m.packetProcessor.ProcessPacket(pktInfo)
					if provider, ok := m.packetProcessor.(rtpAttributionProvider); ok && !m.rtpAttributionDirect {
						attribution := provider.RTPAttributionStats()
						if attribution.CountersSaturated {
							if marker, ok := m.statsCollector.(interface{ MarkCountersSaturated() }); ok {
								marker.MarkCountersSaturated()
							}
						}
						if sink, ok := m.statsCollector.(rtpAttributionStatsSink); ok {
							sink.SetRTPAttribution(attribution.OwnershipUnresolved, attribution.OwnershipAmbiguous, attribution.InheritanceSuppressed)
						}
					}
					if !forward && !radiusSelected {
						// Packet was buffered or filtered out by processor
						return
					}
					// Packet should be forwarded - count it as matched
					m.statsCollector.IncrementMatched()
					// Note: VoIP processor doesn't provide filter IDs currently
				} else if m.applicationFilter != nil {
					// Fall back to application-layer filter if no custom processor
					// Use MatchPacketWithIDs to get filter IDs for LI correlation
					var matched bool
					var filterIDs []string
					if matcher, ok := m.applicationFilter.(capturepolicy.SelectionProofMatcher); ok {
						var proof capturepolicy.FilterSelectionProof
						matched, filterIDs, proof = matcher.MatchPacketWithSelectionProof(pktInfo.Packet)
						localSelection = &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(proof)}
					} else {
						matched, filterIDs = m.applicationFilter.MatchPacketWithIDs(pktInfo.Packet)
					}
					rejected := !matched && !radiusSelected
					if verdicts != nil {
						verdicts.RecordApplicationFilterVerdict(rejected)
					}
					if rejected {
						return
					}
					// Packet matched - count it and save filter IDs
					m.statsCollector.IncrementMatched()
					matchedFilterIDs = filterIDs
				}

				envelope := convertPacket(pktInfo, matchedFilterIDs)
				envelope.LocalSelection = localSelection
				if m.config.ObservationDomain != nil {
					envelope.Source.ObservationDomain, envelope.Source.ObservationDomainKnown = m.config.ObservationDomain(pktInfo.Interface)
				}
				envelope.RADIUS = radiusObservation
				captureRADIUSSelection(envelope)
				metadata := protocolmeta.Enrich(pktInfo.Packet, nil, m.config.IncludeHTTPHeaders)

				// Add DNS metadata if DNS processor is set
				if m.dnsMetadataProvider != nil {
					if dnsMetadata := m.dnsMetadataProvider.ProcessPacket(pktInfo.Packet); dnsMetadata != nil {
						if metadata == nil {
							metadata = &data.PacketMetadata{}
						}
						metadata.Dns = grpcadapter.DNSMetadataToProto(dnsMetadata)
					}
				}
				if m.usesFinitePublication() {
					pending, pendingMetadata = envelope, metadata
					return
				}
				if metadata != nil {
					err := grpcadapter.SetMetadataWithPool(envelope, metadata, m.config.ForwardingPayloadPool)
					if err != nil {
						m.markFiniteReplayProductionIncomplete(fmt.Errorf("normalize observed packet metadata: %w", err))
						logger.Error("Failed to normalize packet metadata", "error", err)
						m.recordMetadataPreparationFailure(err, true)
						return
					}
					envelope.Stages = envelope.Stages.With(pipeline.StageDetected).With(pipeline.StageAnalyzed)
				}

				// Add to current batch with minimal lock duration
				if m.AddPacketToBatch(envelope) {
					m.SendBatch()
				}
			}()
			if replayErr != nil {
				err := fmt.Errorf("advance native replay observation: %w", replayErr)
				logger.Error("Advance native replay observation", "error", err)
				if m.config.ReplayObservationFailed != nil {
					m.config.ReplayObservationFailed(err)
				}
				m.finishCapture(false)
				return
			}
			if retired {
				m.recordRetiredCaptureProduct()
				return
			}

		case <-ticker.C:
			// Send batch on timeout
			m.SendBatch()
		}
	}
}

func (m *Manager) recordRetiredCaptureProduct() {
	if measured, ok := m.statsCollector.(interface{ RecordDroppedCaptureQueueRetirement(uint64) }); ok {
		measured.RecordDroppedCaptureQueueRetirement(1)
		return
	}
	m.statsCollector.IncrementDropped(1)
	m.countCaptureQueueRetirement()
}

// countCaptureQueueRetirement records one dequeued input that did not reach
// protocol selection, independently of drops from a later publication.
func (m *Manager) countCaptureQueueRetirement() {
	if measured, ok := m.statsCollector.(interface{ IncrementCaptureQueueRetiredPacketProducts(uint64) }); ok {
		measured.IncrementCaptureQueueRetiredPacketProducts(1)
	}
}

// advanceNativeReplayObservation runs inside the replay and capture-producer
// barriers but releases ordinary packet processing admission to older callbacks.
func (m *Manager) advanceNativeReplayObservation(observer replayObservationProcessor, at time.Time) error {
	m.processingMu.Unlock()
	defer m.processingMu.Lock()
	err := observer.AdvanceReplayObservation(at)
	if err != nil {
		m.countCaptureQueueRetirement()
	}
	return err
}

func (m *Manager) productionDecision() ProductionDecision {
	if m.config.ProductionDecision == nil {
		return ProductionAdmitted
	}
	return m.config.ProductionDecision()
}

func (m *Manager) allowCaptureInput() bool {
	switch decision := m.productionDecision(); decision {
	case ProductionAdmitted:
		return true
	case ProductionShutdown, ProductionDestinationRefused:
		if recorder, ok := m.statsCollector.(interface{ RecordCaptureQueueGateRefusal(shutdown bool) }); ok {
			recorder.RecordCaptureQueueGateRefusal(decision == ProductionShutdown)
			return false
		}
	}
	m.countCaptureQueueRetirement()
	return false
}

func (m *Manager) finishCapture(sourceEnded bool) {
	if m.config.FinishCapture != nil {
		m.config.FinishCapture(sourceEnded)
	}
	m.SendBatch()
}

// SendBatch queues the current batch for async sending
func (m *Manager) SendBatch() {
	_ = m.sealBatch(nil)
}

func (m *Manager) sealBatch(ctx context.Context) error {
	if m.initErr != nil {
		return m.initErr
	}
	// A later timer/parser flush must not overtake an earlier batch while its
	// final selection reservations are released outside batchMu. Serialize the
	// complete seal through sink or memory/disk admission, not just detachment.
	locked, err := m.lockBatchSeal(ctx)
	if err != nil || !locked {
		return err
	}
	defer m.sealMu.Unlock()
	releaseProducer, current := m.borrowCaptureProducer()
	if !current {
		return nil
	}
	defer releaseProducer()
	m.batchMu.Lock()
	if m.batchClosed {
		m.batchMu.Unlock()
		return nil
	}
	// Preserve every original reference before in-place compaction. Releases
	// run outside batchMu and before any batch sink, including rejected packets.
	releases := append([]*pipeline.PacketEnvelope(nil), m.currentBatch...)
	kept := m.currentBatch[:0]
	for _, envelope := range m.currentBatch {
		if envelope.CurrentCaptureSelection != nil && !envelope.CurrentCaptureSelection() {
			// A captured callback can include continuing association authority.
			// Artifact authority is opaque, so proof-bearing or malformed
			// evidence remains an unclassified validation failure.
			local := envelope.LocalSelection
			m.recordQueuedRevalidationRefusal(!envelope.SelectionRevalidationOpaque && !envelope.HasCaptureEvidence() && envelope.RADIUS == nil && (local == nil || local.RemoteSignalling == nil && local.RemoteMedia == ([32]byte{})) && pipeline.ValidateCaptureEvidence(envelope) == nil)
			envelope.ReleaseForwardingPayload()
			continue
		}
		if m.config.RequireCaptureProvenance && (envelope.Source.CapturePolicyGeneration != m.captureGeneration || m.config.CaptureAllowed == nil || !m.config.CaptureAllowed(time.Now())) {
			m.recordQueuedRevalidationRefusal(false)
			envelope.ReleaseForwardingPayload()
			continue
		}
		if decision := m.localSelectionDecision(envelope); decision != localSelectionAdmitted {
			m.recordQueuedRevalidationRefusal(decision == localSelectionRejected)
			envelope.ReleaseForwardingPayload()
			continue
		}
		if !m.liveFragmentPolicyCurrent(envelope) {
			m.recordQueuedRevalidationRefusal(true)
			envelope.ReleaseForwardingPayload()
			continue
		}
		if m.config.BatchSink != nil && (m.config.PreserveFragmentOriginals || m.config.PreserveLiveFragmentOriginals) && envelope.FragmentOriginals != nil && !m.projectIndependentFragmentSelection(envelope) {
			if m.reliableFiniteProducer() {
				m.markFiniteReplayProductionIncomplete(fmt.Errorf("fragment group has inherited selection: %w", packetwire.ErrFragmentOriginalsUnsupported))
			}
			m.recordForwardingRepresentationRefusal(1)
			envelope.ReleaseForwardingPayload()
			continue
		}
		m.stripStaleLiveTCPOriginals(envelope)
		if m.config.BatchSink != nil && (m.config.PreserveTCPOriginals || m.config.PreserveLiveTCPOriginals) && len(envelope.TCPOriginals) != 0 {
			m.projectIndependentTCPSelection(envelope)
		}
		if m.config.BatchSink != nil {
			m.stripLocalReplayFragmentBacking(envelope)
		}
		if err := envelope.ReconcileFilterAttribution(m.config.ForwardingPayloadPool); err != nil {
			m.markFiniteReplayProductionIncomplete(err)
			m.recordAttributionRefusal(err)
			envelope.ReleaseForwardingPayload()
			continue
		}
		kept = append(kept, envelope)
	}
	staged := m.stagingHolding.Hold(uint64(len(releases)), uint64(cap(releases)))
	defer staged.Close()
	clear(m.currentBatch[len(kept):])
	m.currentBatch = kept
	m.observeStaging()
	if len(m.currentBatch) == 0 {
		m.currentBatchPolicy.Release()
		m.currentBatchPolicy = nil
		m.batchMu.Unlock()
		releaseLocalSelections(releases)
		return nil
	}
	if recorder, ok := m.statsCollector.(interface{ RecordSelectedPacketProducts(uint64) }); ok {
		recorder.RecordSelectedPacketProducts(uint64(len(m.currentBatch)))
	}

	// Snapshot every cumulative local loss stage for the data-plane batch stats.
	// The compatible aggregate must match the management heartbeat semantics.
	batchDrops, retirementDiscards := m.statsCollector.GetDropCounts()
	var queueRefused uint64
	var queueRefusedKnown bool
	switch measured := m.statsCollector.(type) {
	case batchQueueRefusalStats:
		queueRefused, queueRefusedKnown = measured.GetBatchQueueRefusedPacketProducts(), true
	case legacyBatchQueueRefusalStats:
		queueRefused, queueRefusedKnown = measured.GetBatchQueueRefusedPacketProducts(), true
	}
	var captureRetired uint64
	var sendErrors uint64
	var noStream, encodingError uint64
	var preSendDropsKnown bool
	var diskWriteFailed uint64
	var diskCapacityRefused uint64
	var dnsOriginalsLost uint64
	var packetOriginalsLost uint64
	var dnsOriginalsLostKnown bool
	var packetOriginalsLostKnown bool
	var diskReplayProducts, diskReplayUnknown uint64
	var diskShutdownUnknown, diskRetirementUnknown uint64
	var diskRetirementKnown bool
	var payloadRefused uint64
	var metadataRefused uint64
	var metadataEncodingErrors uint64
	var payloadRefusedKnown bool
	var metadataRefusedKnown bool
	var metadataEncodingErrorsKnown bool
	var diskWriteKnown bool
	var diskReplayKnown bool
	var representationRefused uint64
	var representationRefusedKnown bool
	var handedOff uint64
	var handedOffKnown bool
	var appFilterRejected uint64
	var appFilterReported bool
	var captureQueueDestinationRefused, captureQueueShutdownRefused uint64
	var captureQueueDestinationKnown, captureQueueShutdownKnown bool
	var rawDestinationRefused uint64
	var rawDestinationRefusedKnown bool
	var shutdownDiscarded, managerDiscarded uint64
	var shutdownDiscardedKnown, managerDiscardedKnown bool
	var selected uint64
	var selectedKnown bool
	var observedRefusals uint64
	observedStats, observedRefusalsKnown := m.statsCollector.(observedBoundaryRefusalStats)
	if observedRefusalsKnown {
		observedRefusals = observedStats.GetObservedCaptureBoundaryRefusedAttempts()
	}
	var prequeueBoundaryRefused uint64
	prequeueStats, prequeueBoundaryRefusedKnown := m.statsCollector.(prequeueBoundaryRefusalStats)
	if prequeueBoundaryRefusedKnown {
		prequeueBoundaryRefused = prequeueStats.GetPrequeueBoundaryRefusedPacketProducts()
	}
	sendStats, sendErrorsKnown := m.statsCollector.(sendErrorStats)
	if sendErrorsKnown {
		sendErrors = sendStats.GetSendErrorPacketProducts()
	}
	var selectionRejected uint64
	selectionStats, selectionRejectedKnown := m.statsCollector.(selectionRevalidationStats)
	if selectionRejectedKnown {
		selectionRejected = selectionStats.GetSelectionRevalidationRejectedPacketProducts()
	}
	var queuedBoundaryRefused uint64
	boundaryStats, queuedBoundaryRefusedKnown := m.statsCollector.(queuedBoundaryRefusalStats)
	if queuedBoundaryRefusedKnown {
		queuedBoundaryRefused = boundaryStats.GetQueuedBoundaryRefusedPacketProducts()
	}
	retirementStats, captureRetiredKnown := m.statsCollector.(interface{ GetCaptureQueueRetiredPacketProducts() uint64 })
	if captureRetiredKnown {
		captureRetired = retirementStats.GetCaptureQueueRetiredPacketProducts()
	}
	var captureObservation capture.BufferObservation
	queueAvailable := false
	if m.packetBufferProv != nil {
		captureObservation = capture.ObserveBufferFor(m.statsCollector, func() *capture.PacketBuffer {
			buffer := m.packetBufferProv.GetPacketBuffer()
			queueAvailable = buffer != nil
			return buffer
		})
	}
	captureSnapshot := captureObservation.Queue
	var packetQueues *packetqueuetelemetry.Snapshot
	if sampled, ok := m.statsCollector.(interface {
		PacketQueueSnapshot(*capture.PacketBufferSnapshot) *packetqueuetelemetry.Snapshot
	}); ok {
		packetQueues = sampled.PacketQueueSnapshot(&captureSnapshot)
	}
	regularDrops, sipDrops := captureObservation.RegularDropped, captureObservation.SIPDropped
	dropped, overflow := counterutil.Sum(regularDrops, sipDrops, batchDrops, retirementDiscards)
	if overflow {
		if marker, ok := m.statsCollector.(interface{ MarkCountersSaturated() }); ok {
			marker.MarkCountersSaturated()
		}
	}
	var epoch string
	var saturated, counterKnown bool
	if metadata, ok := m.statsCollector.(interface{ CounterMetadata() (string, bool) }); ok {
		epoch, saturated = metadata.CounterMetadata()
		counterKnown = true
	}
	saturated = saturated || overflow || captureObservation.Saturated
	captured, matched := m.statsCollector.GetCaptured(), m.statsCollector.GetMatched()
	if source, ok := m.statsCollector.(interface{ CounterSnapshot() counterutil.Snapshot }); ok {
		snapshot := source.CounterSnapshot()
		appFilterRejected, appFilterReported = snapshot.ApplicationFilterRejectedPacketProducts, snapshot.ApplicationFilterRejectedPacketProductsKnown
		captured, matched, dropped = snapshot.Captured, snapshot.Matched, snapshot.Dropped
		batchDrops, retirementDiscards, queueRefused = snapshot.PostCaptureDropped, snapshot.Retirement, snapshot.QueueRefusals
		regularDrops, sipDrops, captureObservation.SIPDemoted = snapshot.RegularDropped, snapshot.SIPDropped, snapshot.SIPDemoted
		captureRetired = snapshot.CaptureQueueRetired
		captureQueueDestinationRefused, captureQueueDestinationKnown = snapshot.CaptureQueueDestinationRefusedPacketProducts, snapshot.CaptureQueueDestinationRefusedPacketProductsKnown
		captureQueueShutdownRefused, captureQueueShutdownKnown = snapshot.CaptureQueueShutdownRefusedPacketProducts, snapshot.CaptureQueueShutdownRefusedPacketProductsKnown
		captureRetiredKnown = true
		selectionRejected = snapshot.SelectionRevalidationRejected
		prequeueBoundaryRefused = snapshot.PrequeueBoundaryRefusedPacketProducts
		prequeueBoundaryRefusedKnown = snapshot.PrequeueBoundaryRefusedPacketProductsKnown
		queuedBoundaryRefused = snapshot.QueuedBoundaryRefusedPacketProducts
		sendErrors = snapshot.SendErrorPacketProducts
		noStream = snapshot.BestEffortNoStreamPacketProducts
		encodingError = snapshot.BestEffortEncodingErrorPacketProducts
		preSendDropsKnown = snapshot.BestEffortPreSendDropsKnown
		diskWriteFailed = snapshot.BestEffortDiskWriteFailedPacketProducts
		diskCapacityRefused = snapshot.BestEffortDiskCapacityRefusedPacketProducts
		dnsOriginalsLost = snapshot.DnsAnalysisLostOriginalRecords
		packetOriginalsLost = snapshot.PacketAnalysisLostOriginalRecords
		dnsOriginalsLostKnown = snapshot.DnsAnalysisLostOriginalRecordsKnown
		packetOriginalsLostKnown = snapshot.PacketAnalysisLostOriginalRecordsKnown
		diskReplayProducts = snapshot.BestEffortDiskReplayDiscardedPacketProducts
		diskReplayUnknown = snapshot.BestEffortDiskReplayDiscardedUnknownRecords
		diskShutdownUnknown = snapshot.BestEffortDiskShutdownDiscardedUnknownRecords
		diskRetirementUnknown = snapshot.BestEffortDiskRetirementDiscardedUnknownRecords
		diskRetirementKnown = snapshot.BestEffortDiskRetirementDiscardsKnown
		payloadRefused = snapshot.ForwardingPayloadRefusedPacketProducts
		metadataRefused = snapshot.ForwardingMetadataRefusedPacketProducts
		payloadRefusedKnown = snapshot.ForwardingPayloadRefusedPacketProductsKnown
		metadataRefusedKnown = snapshot.ForwardingMetadataRefusedPacketProductsKnown
		metadataEncodingErrors = snapshot.ForwardingMetadataEncodingErrorPacketProducts
		metadataEncodingErrorsKnown = snapshot.ForwardingMetadataEncodingErrorPacketProductsKnown
		diskWriteKnown = snapshot.BestEffortDiskWriteKnown
		diskReplayKnown = snapshot.BestEffortDiskReplayDiscardsKnown
		representationRefused = snapshot.ForwardingRepresentationRefusedPacketProducts
		representationRefusedKnown = snapshot.ForwardingRepresentationRefusedPacketProductsKnown
		handedOff = snapshot.BestEffortHandedOffPacketProducts
		handedOffKnown = snapshot.BestEffortHandedOffPacketProductsKnown
		rawDestinationRefused = snapshot.RawDestinationRefusedPacketProducts
		rawDestinationRefusedKnown = snapshot.RawDestinationRefusedPacketProductsKnown
		shutdownDiscarded, shutdownDiscardedKnown = snapshot.ShutdownDiscardedPacketProducts, snapshot.ShutdownDiscardedPacketProductsKnown
		managerDiscarded, managerDiscardedKnown = snapshot.ManagerRetirementDiscardedPacketProducts, snapshot.ManagerRetirementDiscardedPacketProductsKnown
		selected, selectedKnown = snapshot.SelectedPacketProducts, snapshot.SelectedPacketProductsKnown
		observedRefusals = snapshot.ObservedCaptureBoundaryRefusedAttempts
		epoch, saturated, counterKnown = snapshot.Epoch, snapshot.Saturated, true
	}

	// Create batch message
	m.batchSequence++
	batch := &pipeline.PacketBatch{

		Source:    pipeline.SourceProvenance{Kind: batchSourceKind(m.currentBatch), NodeID: m.config.HunterID},
		Sequence:  m.batchSequence,
		CreatedAt: time.Now(),
		Packets:   m.currentBatch,
		HasStats:  true,
		Stats: pipeline.BatchStats{
			ForwardingRepresentationRefusedPacketProducts:      representationRefused,
			ForwardingRepresentationRefusedPacketProductsKnown: representationRefusedKnown,

			BestEffortDiskShutdownDiscardedUnknownRecords:        diskShutdownUnknown,
			BestEffortDiskShutdownDiscardedUnknownRecordsKnown:   diskRetirementKnown,
			BestEffortDiskRetirementDiscardedUnknownRecords:      diskRetirementUnknown,
			BestEffortDiskRetirementDiscardedUnknownRecordsKnown: diskRetirementKnown,

			CaptureQueueDestinationRefusedPacketProducts:      captureQueueDestinationRefused,
			CaptureQueueDestinationRefusedPacketProductsKnown: captureQueueDestinationKnown,
			ApplicationFilterRejectedPacketProducts:           appFilterRejected,
			ApplicationFilterRejectedPacketProductsKnown:      appFilterReported,
			CaptureQueueShutdownRefusedPacketProducts:         captureQueueShutdownRefused,
			CaptureQueueShutdownRefusedPacketProductsKnown:    captureQueueShutdownKnown,

			PacketQueues:                                     packetQueues,
			TotalCaptured:                                    captured,
			FilteredMatched:                                  matched,
			Dropped:                                          dropped,
			CounterEpoch:                                     epoch,
			CountersSaturated:                                saturated,
			CountersSaturatedKnown:                           counterKnown,
			CaptureBufferRegularDrops:                        regularDrops,
			CaptureBufferSIPDrops:                            sipDrops,
			CaptureBufferSIPDemotions:                        captureObservation.SIPDemoted,
			BatchChannelDrops:                                batchDrops,
			CaptureQueueRetiredPacketProducts:                captureRetired,
			CaptureQueueRetiredPacketProductsKnown:           captureRetiredKnown,
			BatchQueueRefusedPacketProducts:                  queueRefused,
			BatchQueueRefusedPacketProductsKnown:             queueRefusedKnown,
			ShutdownDiscardedPacketProducts:                  shutdownDiscarded,
			ShutdownDiscardedPacketProductsKnown:             shutdownDiscardedKnown,
			ManagerRetirementDiscardedPacketProducts:         managerDiscarded,
			ManagerRetirementDiscardedPacketProductsKnown:    managerDiscardedKnown,
			RetirementDiscards:                               retirementDiscards,
			RetirementDiscardsKnown:                          true,
			SelectionRevalidationRejectedPacketProducts:      selectionRejected,
			SelectionRevalidationRejectedPacketProductsKnown: selectionRejectedKnown,
			PrequeueBoundaryRefusedPacketProducts:            prequeueBoundaryRefused,
			PrequeueBoundaryRefusedPacketProductsKnown:       prequeueBoundaryRefusedKnown,
			QueuedBoundaryRefusedPacketProducts:              queuedBoundaryRefused,
			QueuedBoundaryRefusedPacketProductsKnown:         queuedBoundaryRefusedKnown,
			RawDestinationRefusedPacketProducts:              rawDestinationRefused,
			RawDestinationRefusedPacketProductsKnown:         rawDestinationRefusedKnown,
			SelectedPacketProducts:                           selected,
			SelectedPacketProductsKnown:                      selectedKnown,
			BestEffortNoStreamPacketProducts:                 noStream,
			BestEffortNoStreamPacketProductsKnown:            preSendDropsKnown,
			BestEffortEncodingErrorPacketProducts:            encodingError,
			BestEffortEncodingErrorPacketProductsKnown:       preSendDropsKnown,
			ForwardingPayloadRefusedPacketProducts:           payloadRefused,
			ForwardingMetadataRefusedPacketProducts:          metadataRefused,
			ForwardingPayloadRefusedPacketProductsKnown:      payloadRefusedKnown,
			ForwardingMetadataRefusedPacketProductsKnown:     metadataRefusedKnown,
			BestEffortDiskWriteFailedPacketProducts:          diskWriteFailed,
			BestEffortDiskCapacityRefusedPacketProducts:      diskCapacityRefused,
			DnsAnalysisLostOriginalRecords:                   dnsOriginalsLost,
			PacketAnalysisLostOriginalRecords:                packetOriginalsLost,
			BestEffortDiskReplayDiscardedPacketProducts:      diskReplayProducts,
			BestEffortDiskWriteFailedPacketProductsKnown:     diskWriteKnown,
			BestEffortDiskCapacityRefusedPacketProductsKnown: diskWriteKnown,
			DnsAnalysisLostOriginalRecordsKnown:              dnsOriginalsLostKnown,
			PacketAnalysisLostOriginalRecordsKnown:           packetOriginalsLostKnown,
			BestEffortDiskReplayDiscardedPacketProductsKnown: diskReplayKnown,
			BestEffortDiskReplayDiscardedUnknownRecords:      diskReplayUnknown,
			BestEffortDiskReplayDiscardedUnknownRecordsKnown: diskReplayKnown,
			SendErrorPacketProducts:                          sendErrors,
			BestEffortHandedOffPacketProducts:                handedOff, BestEffortHandedOffPacketProductsKnown: handedOffKnown,
			SendErrorPacketProductsKnown:                sendErrorsKnown,
			ObservedCaptureBoundaryRefusedAttempts:      observedRefusals,
			ObservedCaptureBoundaryRefusedAttemptsKnown: observedRefusalsKnown,
			QueueGaugesAvailable:                        queueAvailable,
			QueueGaugesAvailableKnown:                   true,
			BufferUsageAvailableKnown:                   true,
			CaptureBufferRegularLen:                     uint64(captureSnapshot.RegularLength),   // #nosec G115 -- channel lengths cannot be negative
			CaptureBufferRegularCapacity:                uint64(captureSnapshot.RegularCapacity), // #nosec G115 -- channel capacities cannot be negative
			CaptureBufferSIPLen:                         uint64(captureSnapshot.SIPLength),       // #nosec G115 -- channel lengths cannot be negative
			CaptureBufferSIPCapacity:                    uint64(captureSnapshot.SIPCapacity),     // #nosec G115 -- channel capacities cannot be negative
			CaptureBufferOutputLen:                      uint64(captureSnapshot.OutputLength),    // #nosec G115 -- channel lengths cannot be negative
			CaptureBufferOutputCapacity:                 uint64(captureSnapshot.OutputCapacity),  // #nosec G115 -- channel capacities cannot be negative

			ForwardingMetadataEncodingErrorPacketProducts:      metadataEncodingErrors,
			ForwardingMetadataEncodingErrorPacketProductsKnown: metadataEncodingErrorsKnown,
		},
	}

	batch.TakeCapturePolicy(m.currentBatchPolicy)
	m.currentBatchPolicy = nil

	batch.Stats.BufferUsage, batch.Stats.BufferUsageAvailable = batch.Stats.CaptureBufferUsage()
	batch.Stats.BufferUsageAvailable = queueAvailable && batch.Stats.BufferUsageAvailable

	// Reset batch
	m.currentBatch = make([]*pipeline.PacketEnvelope, 0, m.config.BatchSize)
	m.observeStaging()
	m.batchMu.Unlock()
	releaseLocalSelections(releases)
	if m.config.BatchSink != nil {
		owned := *batch
		defer owned.ReleaseForwardingPayload()
		if err := m.config.BatchSink(batch); err != nil {
			logger.Error("Failed to retain raw packet batch", "sequence", batch.Sequence, "error", err)
		}
		return nil
	}
	if queue := m.config.FiniteReplayQueue; queue != nil {
		if !queue.enqueue(m.connCtx, batch) {
			m.markDeliveryIncomplete()
			m.recordCustodyDiscard(uint64(len(batch.Packets)), m.shutdownCutoff())
			batch.ReleaseForwardingPayload()
			return m.connCtx.Err()
		}
		return nil
	}

	// Serialize admission across the memory and disk tiers. Once a batch spills
	// to disk, all later batches must follow it there until the sender drains the
	// disk backlog; otherwise newer memory batches can overtake older disk ones.
	m.overflowMu.Lock()
	defer m.overflowMu.Unlock()
	if m.diskBacklog {
		m.writeBatchToDisk(batch)
		return nil
	}

	// Queue batch for async sending (non-blocking).
	select {
	case m.batchQueue <- batch:
		// Successfully queued to memory
	default:
		m.writeBatchToDisk(batch)
	}
	return nil
}

// ApplyCapturePolicy seals the old batch before installing matchers and the new
// authenticated token. No capture packet straddles that producer boundary.
func (m *Manager) ApplyCapturePolicy(encoded []byte, apply func() error) error {
	if m.initErr != nil {
		return m.initErr
	}
	m.replayObservationMu.Lock()
	defer m.replayObservationMu.Unlock()
	m.processingMu.Lock()
	defer m.processingMu.Unlock()
	if m.processingClosed() {
		return ErrCaptureProvenance
	}
	releaseProducer, current := m.borrowCaptureProducer()
	if !current {
		return ErrCaptureProvenance
	}
	defer releaseProducer()
	m.SendBatch()
	// Invalidate delayed old callbacks before changing either matchers or token.
	m.batchMu.Lock()
	if m.config.CapturePolicyState != nil && !m.config.ExternalProducer {
		m.captureGeneration = m.config.CapturePolicyState.advance()
	} else {
		m.captureGeneration = captureGenerations.Add(1)
	}
	m.batchMu.Unlock()
	if err := apply(); err != nil {
		if sharedfilter.IsPolicyPublished(err) {
			if m.config.CapturePolicyState != nil && !m.config.ExternalProducer {
				m.config.CapturePolicyState.published(encoded)
			}
			m.batchMu.Lock()
			m.capturePolicy = append([]byte(nil), encoded...)
			m.batchClosed = true
			m.batchMu.Unlock()
		}
		return err
	}
	if m.config.CapturePolicyState != nil && !m.config.ExternalProducer {
		m.config.CapturePolicyState.published(encoded)
	}
	m.batchMu.Lock()
	m.capturePolicy = append([]byte(nil), encoded...)
	m.batchMu.Unlock()
	return nil
}

// ApplySelectionPolicy publishes ordinary matcher-only changes without revoking
// the unchanged capture authority. Delayed owners retain their capture stamp;
// their predicate-lifetime callbacks still revalidate before admission/sealing.
func (m *Manager) ApplySelectionPolicy(apply func() error) error {
	if m.initErr != nil {
		return m.initErr
	}
	m.replayObservationMu.Lock()
	defer m.replayObservationMu.Unlock()
	m.processingMu.Lock()
	defer m.processingMu.Unlock()
	if m.processingClosed() {
		return ErrCaptureProvenance
	}
	releaseProducer, current := m.borrowCaptureProducer()
	if !current {
		return ErrCaptureProvenance
	}
	defer releaseProducer()
	m.SendBatch()
	if apply == nil {
		return nil
	}
	err := apply()
	if sharedfilter.IsPolicyPublished(err) {
		m.batchMu.Lock()
		m.batchClosed = true
		m.batchMu.Unlock()
	}
	return err
}

func (m *Manager) WithCaptureBoundary(apply func() error) error {
	if m.initErr != nil {
		return m.initErr
	}
	m.processingMu.Lock()
	defer m.processingMu.Unlock()
	if m.processingClosed() {
		return ErrCaptureProvenance
	}
	releaseProducer, current := m.borrowCaptureProducer()
	if !current {
		return ErrCaptureProvenance
	}
	defer releaseProducer()
	return apply()
}

// processingClosed is called while holding processingMu. Close installs the
// fence under the same boundary before joining batch sealing and disk custody.
func (m *Manager) processingClosed() bool {
	m.batchMu.Lock()
	defer m.batchMu.Unlock()
	return m.batchClosed
}

func (m *Manager) durableSender() {
	defer m.senderWg.Done()
	defer m.senderStopped.Store(true)
	defer m.closeStream()
	if !m.waitAdmission() {
		return
	}
	m.streamMu.Lock()
	stream := m.stream
	m.streamMu.Unlock()
	wait := func(ctx context.Context) error {
		if err := m.waitDataAdmission(ctx); err != nil {
			return err
		}
		if m.shutdownCutoff() || m.config.SendAllowed != nil && !m.config.SendAllowed() {
			return context.Canceled
		}
		m.pacer.Admit()
		return nil
	}
	for m.connCtx.Err() == nil {
		_, err := m.config.DurableSendNext(m.connCtx, stream, wait)
		if err != nil {
			if m.connCtx.Err() == nil {
				logger.Error("Reliable raw sender stopped; retained records remain pending", "error", err)
				m.signalDisconnect()
			}
			return
		}
	}
}

// writeBatchToDisk is called with overflowMu held.
func (m *Manager) writeBatchToDisk(batch *pipeline.PacketBatch) {
	defer batch.ReleaseForwardingPayload()
	if m.diskBuffer == nil {
		logger.Warn("Batch queue full, dropping batch (disk buffer disabled)",
			"sequence", batch.Sequence, "packets", len(batch.Packets))
		m.recordBatchQueueRefusal(uint64(len(batch.Packets)))
		return
	}
	wireBatch, err := grpcadapter.ToPacketBatch(batch)
	if err != nil {
		logger.Error("Failed to encode batch for disk overflow", "sequence", batch.Sequence, "error", err)
		m.recordBatchQueueRefusal(uint64(len(batch.Packets)))
		return
	}
	if err := m.diskBuffer.WriteForwardingBatch(wireBatch, batch.Packets); err != nil {
		logger.Warn("Disk overflow admission failed, dropping batch",
			"sequence", batch.Sequence, "packets", len(batch.Packets), "error", err)
		count := uint64(len(batch.Packets))
		if errors.Is(err, buffer.ErrDiskCapacity) {
			if recorder, ok := m.statsCollector.(interface{ RecordBestEffortDiskCapacityRefusal(uint64) }); ok {
				recorder.RecordBestEffortDiskCapacityRefusal(count)
				return
			}
		}
		if errors.Is(err, buffer.ErrDiskWrite) {
			if recorder, ok := m.statsCollector.(interface{ RecordBestEffortDiskWriteFailure(uint64) }); ok {
				recorder.RecordBestEffortDiskWriteFailure(count)
				return
			}
		}
		m.recordBatchQueueRefusal(count)
		return
	}
	m.diskBacklog = true
	logger.Debug("Batch queued to disk overflow buffer",
		"sequence", batch.Sequence, "packets", len(batch.Packets))
}

func (m *Manager) shutdownCutoff() bool {
	return m.config.ShutdownCutoff != nil && m.config.ShutdownCutoff()
}

func (m *Manager) recordDiskReplaySettlement(settled buffer.Settlement) {
	if settled.PacketProducts == 0 && settled.UnknownRecords == 0 {
		return
	}
	if measured, ok := m.statsCollector.(interface{ RecordBestEffortDiskReplayDiscards(uint64, uint64) }); ok {
		measured.RecordBestEffortDiskReplayDiscards(settled.PacketProducts, settled.UnknownRecords)
	} else {
		m.statsCollector.IncrementDropped(settled.PacketProducts)
	}
	if settled.UnknownRecords != 0 {
		logger.Warn("Discarded disk buffer records with unknown packet-product count", "records", settled.UnknownRecords)
	}
}

func (m *Manager) recordCustodyDiscard(count uint64, shutdown bool) {
	if measured, ok := m.statsCollector.(interface{ RecordCustodyDiscard(uint64, bool) }); ok {
		measured.RecordCustodyDiscard(count, shutdown)
	} else {
		m.statsCollector.IncrementRetirementDiscards(count)
	}
}

// Called with batchMu held. A policy-publication fault fences prequeue admission
// while the producer is still current.
func (m *Manager) recordClosedProducer(current bool) {
	if m.ownerClosed || !current {
		m.recordRetiredProducerRefusal(m.ownerClosed && m.closedForShutdown)
	} else {
		m.recordPrequeueBoundaryRefusal()
	}
}

func (m *Manager) recordRetiredProducerRefusal(shutdown bool) {
	if measured, ok := m.statsCollector.(interface{ RecordRetiredProducerRefusal(uint64, bool) }); ok {
		measured.RecordRetiredProducerRefusal(1, shutdown)
	} else {
		m.statsCollector.IncrementDropped(1)
	}
}

// Finite staging can retry temporary pressure and can also fail while sealing
// predecessors or preparing separate metadata. Carry the originating boundary
// to the point where the caller actually abandons this product.
type stagingPayloadError struct{ error }

func (e stagingPayloadError) Unwrap() error { return e.error }

func (m *Manager) recordPayloadAdmissionFailure(err error) {
	if payloadbudget.IsCapacityError(err) {
		if measured, ok := m.statsCollector.(interface{ RecordForwardingPayloadRefusal() }); ok {
			measured.RecordForwardingPayloadRefusal()
			return
		}
	}
	m.statsCollector.IncrementDropped(1)
}

// A separate projection that cannot fit during seal/send is metadata pressure.
// Pool retirement and invalid owners retain only the inclusive drop outcome.
func (m *Manager) recordAttributionRefusal(err error) {
	if payloadbudget.IsCapacityError(err) {
		err = fmt.Errorf("%w: %w", grpcadapter.ErrMetadataCapacity, err)
	}
	m.recordMetadataPreparationFailure(err, true)
}

// Retained native publishers report legacy drops at their original owner.
func (m *Manager) recordMetadataPreparationFailure(err error, legacyDrop bool) {
	if errors.Is(err, grpcadapter.ErrMetadataEncoding) {
		if measured, ok := m.statsCollector.(interface{ RecordForwardingMetadataEncodingError(bool) }); ok {
			measured.RecordForwardingMetadataEncodingError(legacyDrop)
			return
		}
	}
	if errors.Is(err, grpcadapter.ErrMetadataCapacity) {
		if measured, ok := m.statsCollector.(interface{ RecordForwardingMetadataRefusal(bool) }); ok {
			measured.RecordForwardingMetadataRefusal(legacyDrop)
			return
		}
	}
	if legacyDrop {
		m.statsCollector.IncrementDropped(1)
	}
}

// Finite callers may also cancel their own operation while this producer is
// still live. Only the manager's canceled lifetime establishes retirement.
func (m *Manager) recordFiniteAdmissionFailure(err error) {
	if ctxErr := m.connCtx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
		m.recordRetiredProducerRefusal(m.shutdownCutoff())
	} else if errors.Is(err, grpcadapter.ErrMetadataEncoding) {
		m.recordMetadataPreparationFailure(err, true)
	} else if errors.As(err, new(stagingPayloadError)) {
		m.recordPayloadAdmissionFailure(err)
	} else {
		m.recordMetadataPreparationFailure(err, true)
	}
}

// recordBatchQueueRefusal records the precise stage without adding it twice to
// the inclusive legacy aggregate.
func (m *Manager) recordBatchQueueRefusal(count uint64) {
	if measured, ok := m.statsCollector.(batchQueueRefusalStats); ok {
		measured.RecordBatchQueueRefusedPacketProducts(count)
		return
	}
	m.statsCollector.IncrementDropped(count)
	if measured, ok := m.statsCollector.(legacyBatchQueueRefusalStats); ok {
		measured.IncrementBatchQueueRefusedPacketProducts(count)
	}
}

// batchSender goroutine sends batches from queue asynchronously
func (m *Manager) batchSender() {
	defer m.senderWg.Done()
	replay := m.config.FiniteReplayQueue
	var ownsReplay bool
	defer func() {
		if ownsReplay {
			replay.sending.Store(false)
		}
	}()
	defer func() { m.senderHolding.Close() }()
	defer close(m.deliveryDone)
	defer m.senderStopped.Store(true)
	defer m.closeStream()
	if !m.waitAdmission() {
		return
	}
	if replay != nil {
		ownsReplay = replay.sending.CompareAndSwap(false, true)
		if !ownsReplay {
			logger.Error("Finite replay already has an active packet sender")
			m.deliveryIncomplete.Store(true)
			m.signalDisconnect()
			return
		}
	}

	// Create ticker for checking disk buffer (only if enabled)
	var diskCheckTicker *time.Ticker
	var diskCheckChan <-chan time.Time
	if m.diskBuffer != nil {
		diskCheckTicker = time.NewTicker(100 * time.Millisecond) // Check disk every 100ms
		defer diskCheckTicker.Stop()
		diskCheckChan = diskCheckTicker.C
	}
	m.sendQueuedBatches(diskCheckChan)
}

// sendQueuedBatches owns at most one dequeued batch. A supplied disk clock lets
// the same loop be exercised at exact dequeue/control boundaries in tests.
func (m *Manager) sendQueuedBatches(diskCheckChan <-chan time.Time) {
	var pending *pipeline.PacketBatch
	replay := m.config.FiniteReplayQueue
	if replay != nil {
		pending = replay.takePending()
		m.observeSender(pending)
	}
	var delivery *deliveryRequest
	probeDisk := false
	ready := make(chan time.Time)
	close(ready)
	defer func() {
		// The sole sender owns a dequeued batch until it attempts handoff.
		// Finite replay preserves an unsent head for its joined successor.
		if pending != nil {
			if replay != nil {
				replay.preservePending(pending, m.senderHolding)
				m.senderHolding = nil
				return
			}
			m.recordCustodyDiscard(uint64(len(pending.Packets)), m.shutdownCutoff())
			pending.ReleaseForwardingPayload()
		}
	}()
	for {
		if pending != nil {
			if err := m.waitDataAdmission(m.connCtx); err != nil {
				return
			}
			if replay != nil && m.connCtx.Err() != nil {
				return
			}
			keepSending := m.sendBatch(pending)
			// sendBatch settles every outcome itself: successful handoff or a
			// counted whole-batch rejection/failure. Never retire it a second time.
			pending = nil
			m.observeSender(nil)
			if !keepSending {
				return
			}
			continue
		}
		if delivery != nil {
			if delivery.ctx.Err() != nil {
				delivery = nil
			} else if len(m.batchQueue) == 0 && m.diskBuffer == nil {
				m.completeDelivery(delivery)
				if delivery.finishReplay {
					return
				}
				delivery = nil
			}
		}

		// A nil channel disables the dequeue case. PAUSE therefore leaves all
		// capture-side batching and bounded overflow behavior active while it
		// prevents the sole stream owner from taking another batch.
		var sendQueue <-chan *pipeline.PacketBatch
		var diskQueue <-chan time.Time
		if !m.paused.Load() {
			sendQueue = m.batchQueue
			diskQueue = diskCheckChan
			if delivery != nil && probeDisk && m.diskBuffer != nil && len(m.batchQueue) == 0 {
				diskQueue = ready
			}
		}
		var requests <-chan deliveryRequest
		var requestCanceled <-chan struct{}
		if delivery == nil {
			requests = m.deliveryRequests
		} else {
			requestCanceled = delivery.ctx.Done()
		}
		select {
		case <-m.connCtx.Done():
			return

		case <-m.flowChanged:
			probeDisk = true
			continue
		case <-requestCanceled:
			delivery = nil
		case request := <-requests:
			delivery = &request
			probeDisk = true

		case batch := <-sendQueue:
			if replay != nil {
				replay.notifyDequeue()
			}
			pending = batch
			m.observeSender(pending)
			probeDisk = true

		case <-diskQueue:
			probeDisk = false
			// Memory batches all predate the disk backlog, so drain them first.
			// A tick selected concurrently with PAUSE must not dequeue disk work.
			if m.paused.Load() || len(m.batchQueue) != 0 {
				continue
			}
			m.overflowMu.Lock()
			batch, settled, err := m.readBudgetedDiskBatch()
			m.recordDiskReplaySettlement(settled)
			if errors.Is(err, buffer.ErrReadAdmissionDeferred) {
				// Record and sidecar remain untouched; retry only after a later sender tick.
			} else if err != nil {
				logger.Error("Failed to read or admit disk-buffered batch", "error", err)
			} else if batch == nil {
				m.diskBacklog = false
			}

			m.overflowMu.Unlock()
			if batch != nil {
				pending = batch
				m.observeSender(pending)
				probeDisk = true
			} else if err == nil && delivery != nil && len(m.batchQueue) == 0 {
				m.completeDelivery(delivery)
				delivery = nil
			}
		}
	}
}

// sendBatch is called only by batchSender, the sole Send/CloseSend owner.
func (m *Manager) sendBatch(batch *pipeline.PacketBatch) bool {
	owned := batch
	defer func() { owned.ReleaseForwardingPayload() }()
	// Get stream
	m.streamMu.Lock()
	stream := m.stream
	m.streamMu.Unlock()

	if stream == nil {
		m.markDeliveryIncomplete()
		logger.Warn("Stream not available, dropping batch",
			"sequence", batch.Sequence)
		count := uint64(len(batch.Packets))
		if recorder, ok := m.statsCollector.(interface{ RecordBestEffortNoStreamPacketProducts(uint64) }); ok {
			recorder.RecordBestEffortNoStreamPacketProducts(count)
		} else {
			m.statsCollector.IncrementDropped(count)
		}
		return true
	}
	// Data-flow and pacing waits precede this admission. Serialize the final
	// ordinary lifetime intersection with policy publication, then release the
	// fence before encoding or blocking transport I/O. A publication ordered
	// afterward cannot retroactively revoke an already admitted send.
	m.processingMu.Lock()
	hadPackets := len(batch.Packets) != 0
	var refusedFragmentGroups uint64
	var refusedLiveGroups uint64
	kept := batch.Packets[:0]
	captureAllowed := m.config.FiniteReplayQueue == nil || m.config.CaptureAllowed == nil || m.config.CaptureAllowed(time.Now())
	for _, envelope := range batch.Packets {
		if !captureAllowed {
			m.recordQueuedRevalidationRefusal(false)
			envelope.ReleaseForwardingPayload()
			continue
		}
		if decision := m.localSelectionDecision(envelope); decision != localSelectionAdmitted {
			m.recordQueuedRevalidationRefusal(decision == localSelectionRejected)
			envelope.ReleaseForwardingPayload()
			continue
		}
		if !m.liveFragmentPolicyCurrent(envelope) {
			m.recordQueuedRevalidationRefusal(true)
			envelope.ReleaseForwardingPayload()
			continue
		}
		if group := envelope.FragmentOriginals; group != nil && group.PhysicalPolicyGeneration() != 0 && (!m.config.PreserveLiveFragmentOriginals || !m.projectIndependentFragmentSelection(envelope)) {
			refusedLiveGroups++
			envelope.ReleaseForwardingPayload()
			continue
		}
		if m.config.PreserveFragmentOriginals && envelope.FragmentOriginals != nil && !m.projectIndependentFragmentSelection(envelope) {
			refusedFragmentGroups++
			envelope.ReleaseForwardingPayload()
			continue
		}
		m.stripStaleLiveTCPOriginals(envelope)
		if (m.config.PreserveTCPOriginals || m.config.PreserveLiveTCPOriginals) && len(envelope.TCPOriginals) != 0 {
			m.projectIndependentTCPSelection(envelope)
		}
		m.stripLocalReplayFragmentBacking(envelope)
		if err := envelope.ReconcileFilterAttribution(m.config.ForwardingPayloadPool); err != nil {
			m.markDeliveryIncomplete()
			m.markFiniteReplayProductionIncomplete(err)
			m.recordAttributionRefusal(err)
			envelope.ReleaseForwardingPayload()
			continue
		}
		kept = append(kept, envelope)
	}
	clear(batch.Packets[len(kept):])
	batch.Packets = kept
	m.observeSender(batch)
	m.processingMu.Unlock()
	if refusedFragmentGroups != 0 {
		err := fmt.Errorf("fragment group has inherited selection: %w", packetwire.ErrFragmentOriginalsUnsupported)
		m.markFiniteReplayProductionIncomplete(err)
		m.markDeliveryIncomplete()
		logger.Warn("Discarding fragment group", "error", err, "products", refusedFragmentGroups, "sequence", batch.Sequence)
		m.recordForwardingRepresentationRefusal(refusedFragmentGroups)
	}
	if refusedLiveGroups != 0 {
		m.markDeliveryIncomplete()
		logger.Warn("Discarding live fragment group without an independent selection and compatible profile", "products", refusedLiveGroups, "sequence", batch.Sequence)
		m.recordForwardingRepresentationRefusal(refusedLiveGroups)
	}
	if hadPackets && len(batch.Packets) == 0 {
		return true
	}

	var wireBatch *data.PacketBatch
	var err error
	if m.config.FiniteReplayQueue != nil {
		wireBatch, err = encodeFiniteReplayBatch(m.config.PreserveFragmentOriginals, m.config.offlineTCPOriginalsVersion(), batch, stream)
	} else if m.config.PreserveLiveFragmentOriginals {
		wireBatch, err = encodeLiveFragmentBatch(batch, stream)
	} else if m.config.PreserveLiveTCPOriginals {
		wireBatch, err = encodeLiveTCPBatch(batch, stream, m.config.liveTCPOriginalsVersion())
	} else {
		wireBatch, err = grpcadapter.ToPacketBatch(batch)
	}
	if err == nil {
		err = packetwire.ValidateBatchLinkTypes(wireBatch, packetwire.PeerLinkTypeBits(stream))
	}
	if err == nil && m.config.FiniteReplayQueue == nil && !m.config.PreserveLiveFragmentOriginals && !m.config.PreserveLiveTCPOriginals {
		err = packetwire.ValidateBatchPacketViews(wireBatch, packetwire.PeerPacketViewProfile(stream))
	}
	if errors.Is(err, packetwire.ErrWideLinkTypeUnsupported) || errors.Is(err, packetwire.ErrPacketViewUnsupported) || errors.Is(err, packetwire.ErrOfflineProvenanceUnsupported) || errors.Is(err, packetwire.ErrFragmentOriginalsUnsupported) || errors.Is(err, packetwire.ErrLiveFragmentOriginalsUnsupported) || errors.Is(err, packetwire.ErrOfflineTCPOriginalsUnsupported) || errors.Is(err, packetwire.ErrLiveTCPOriginalsUnsupported) {
		m.markDeliveryIncomplete()
		logger.Warn("Discarding packet batch unsupported by raw peer", "error", err, "sequence", batch.Sequence)
		m.recordForwardingRepresentationRefusal(uint64(len(batch.Packets)))
		// Best-effort rejection is local to this batch. The stream remains
		// usable for later legacy frames; no RPC or send admission occurred.
		return true
	}
	// Check the absolute shutdown boundary after selection and encoding, not
	// merely before a pacing wait or dequeue. A delayed cancellation observer
	// must not admit another RPC. A send already admitted retains its owner.
	if err == nil {
		if m.shutdownCutoff() {
			m.markDeliveryIncomplete()
			m.recordCustodyDiscard(uint64(len(batch.Packets)), true)
			return false
		}
		if m.config.SendAllowed != nil && !m.config.SendAllowed() {
			// A custom publication gate supplies no discard cause.
			m.markDeliveryIncomplete()
			m.statsCollector.IncrementRetirementDiscards(uint64(len(batch.Packets)))
			return false
		}
	}
	timedOut := atomic.Bool{}
	timer := time.AfterFunc(m.config.SendTimeout, func() {
		timedOut.Store(true)
		m.signalDisconnect()
	})
	var sendAttempted bool
	var sendProducts uint64
	if err == nil {
		sendProducts = uint64(len(wireBatch.Packets))
		if sender, ok := stream.(interface {
			SendReplayBatch(*data.PacketBatch, func()) error
		}); m.config.FiniteReplayQueue != nil && ok {
			err = sender.SendReplayBatch(wireBatch, func() {
				sendAttempted = true
				m.pacer.Admit()
			})
		} else {
			sendAttempted = true
			m.pacer.Admit()
			err = stream.Send(wireBatch)
		}
	}
	timer.Stop()
	if replay := m.config.FiniteReplayQueue; replay != nil && errors.Is(err, ErrReplayTransportRetired) {
		// Selection refusals were already released. Transfer the surviving
		// payloads and their holding token without counting an RPC attempt.
		replay.preservePending(batch, m.senderHolding)
		m.senderHolding = nil
		owned = nil
		return false
	}
	if err != nil {
		m.markDeliveryIncomplete()
		logger.Error("Failed to send batch", "error", err, "sequence", batch.Sequence,
			"timed_out", timedOut.Load())
		count := uint64(len(batch.Packets))
		if measured, ok := m.statsCollector.(sendErrorStats); sendAttempted && ok {
			measured.RecordSendErrorPacketProducts(sendProducts)
		} else if recorder, ok := m.statsCollector.(interface{ RecordBestEffortEncodingErrorPacketProducts(uint64) }); !sendAttempted && ok {
			recorder.RecordBestEffortEncodingErrorPacketProducts(count)
		} else {
			m.statsCollector.IncrementDropped(count)
		}
		m.recordSendFailure()
		return false
	}
	m.consecutiveFailures.Store(0)
	logger.Debug("Sent packet batch", "sequence", batch.Sequence, "packets", len(batch.Packets))
	if recorder, ok := m.statsCollector.(interface{ RecordBestEffortHandedOffPacketProducts(uint64) }); ok {
		recorder.RecordBestEffortHandedOffPacketProducts(sendProducts)
	} else {
		m.statsCollector.IncrementForwarded(uint64(len(batch.Packets)))
	}
	return true
}

type localSelectionMatcher interface {
	CurrentLocalSelection(*pipeline.LocalSelectionProof) (bool, []string, []string)
}

func (m *Manager) admitLocalSelection(envelope *pipeline.PacketEnvelope) bool {
	return m.localSelectionDecision(envelope) == localSelectionAdmitted
}

type localSelectionDecision uint8

const (
	localSelectionInvalid localSelectionDecision = iota
	localSelectionAdmitted
	localSelectionRejected
)

// localSelectionDecision preserves the existing admission order, separating a
// typed local proof with no surviving selection from opaque validation failure.
func (m *Manager) localSelectionDecision(envelope *pipeline.PacketEnvelope) localSelectionDecision {
	return (SelectionValidator{&m.config, m.applicationFilter}).localSelectionDecision(envelope)
}

// SelectionValidator rechecks the immutable evidence on a selected observation
// at its output boundary. The same decision applies to packet and event sinks.
type SelectionValidator struct {
	config            *Config
	applicationFilter ApplicationFilter
}

func NewSelectionValidator(config Config, filter ApplicationFilter) SelectionValidator {
	return SelectionValidator{&config, filter}
}

func (m SelectionValidator) Allows(envelope *pipeline.PacketEnvelope) bool {
	return m.localSelectionDecision(envelope) == localSelectionAdmitted
}

func (m SelectionValidator) localSelectionDecision(envelope *pipeline.PacketEnvelope) localSelectionDecision {
	if pipeline.ValidateCaptureEvidence(envelope) != nil {
		return localSelectionInvalid
	}
	local := envelope.LocalSelection
	if local != nil && local.MultipartSMS != nil && !local.MultipartSMS.Current() {
		return localSelectionRejected
	}
	remoteMedia := local != nil && local.RemoteMedia != ([32]byte{})
	// A manager without an application matcher retains its existing explicit
	// pass-through contract. Production hunters install the initialized-policy
	// owner even for empty/absent policy; this never bypasses that owner's deny.
	if m.applicationFilter == nil && !remoteMedia {
		return selectionValidationDecision(m.validCaptureEvidence(envelope))
	}
	// Signed capture artifacts have their independent authority validator;
	// ordinary local evidence is neither a replacement nor a server grant.
	if local == nil {
		return selectionValidationDecision((len(envelope.CaptureSelectionProof) != 0 || envelope.LearnedCaptureEvidence != nil) && m.validCaptureEvidence(envelope))
	}
	selected := len(envelope.CaptureSelectionProof) != 0 || envelope.LearnedCaptureEvidence != nil || local.SourcePolicy != ([32]byte{}) && local.SourcePolicy == m.config.SignallingSelectionToken
	var direct, inherited []string
	ordinaryRevalidation := false
	if matcher, ok := m.applicationFilter.(localSelectionMatcher); ok {
		ordinaryRevalidation = len(local.Direct) != 0
		for _, owner := range local.Owners {
			ordinaryRevalidation = ordinaryRevalidation || len(owner) != 0
		}
		ordinary, directIDs, inheritedIDs := matcher.CurrentLocalSelection(local)
		selected = selected || ordinary
		direct, inherited = directIDs, inheritedIDs
	}
	if len(envelope.CaptureSelectionProof) != 0 || envelope.LearnedCaptureEvidence != nil {
		// This branch's immutable artifact must pass the independent validator
		// below, including inherited attribution. Preserve that attribution;
		// ordinary direct claims still require their original local lifetimes.
		inherited = append(append([]string(nil), inherited...), envelope.InheritedMatchedFilterIDs...)
		sort.Strings(inherited)
		inherited = slices.Compact(inherited)
	}
	if remote := local.RemoteSignalling; remote != nil && m.config.ValidateRemoteSignalling != nil && m.config.ValidateRemoteSignalling(envelope, remote) {
		selected = true
		inherited = append(inherited, remote.InheritedFilterIDs...)
		sort.Strings(inherited)
		inherited = slices.Compact(inherited)
	}
	if remoteMedia && !m.config.RequireCaptureProvenance && !envelope.HasCaptureEvidence() && m.config.ValidateRemoteMedia != nil {
		if ids, valid := m.config.ValidateRemoteMedia(envelope, local.RemoteMedia); valid {
			selected = true
			inherited = append(inherited, ids...)
			sort.Strings(inherited)
			inherited = slices.Compact(inherited)
		}
	}
	originalRADIUS := envelope.RADIUS // Trimming replaces both the observation and its local proof.
	if !m.trimRADIUSSelection(envelope) && !selected {
		if envelope.SelectionRevalidationOpaque || local.RemoteSignalling != nil || remoteMedia {
			return localSelectionInvalid
		}
		if originalRADIUS != nil {
			_, hasMatcher := m.applicationFilter.(localSelectionMatcher)
			ordinaryRevalidation = hasMatcher && !m.config.RequireCaptureProvenance && directRADIUSWithdrawal(envelope, originalRADIUS, local)
		}
		if ordinaryRevalidation {
			return localSelectionRejected
		}
		return localSelectionInvalid
	}
	envelope.DirectMatchedFilterIDs, envelope.InheritedMatchedFilterIDs = direct, inherited
	ids := make(map[string]bool, len(direct)+len(inherited))
	for _, id := range direct {
		ids[id] = true
	}
	for _, id := range inherited {
		ids[id] = true
	}
	envelope.MatchedFilterIDs = envelope.MatchedFilterIDs[:0]
	for id := range ids {
		envelope.MatchedFilterIDs = append(envelope.MatchedFilterIDs, id)
	}
	sort.Strings(envelope.MatchedFilterIDs)
	// The authority owner checks only surviving ordinary claims. Invalid
	// artifacts still fail the entire packet, independently of local alternatives.
	return selectionValidationDecision(m.validCaptureEvidence(envelope))
}

func selectionValidationDecision(valid bool) localSelectionDecision {
	if valid {
		return localSelectionAdmitted
	}
	return localSelectionInvalid
}

func (m *Manager) recordPrequeueBoundaryRefusal() {
	if collector, ok := m.statsCollector.(prequeueBoundaryRefusalStats); ok {
		collector.RecordPrequeueBoundaryRefusedPacketProducts(1)
		return
	}
	m.statsCollector.IncrementDropped(1)
}

func (m *Manager) recordQueuedRevalidationRefusal(selectionRejected bool) {
	if selectionRejected {
		if collector, ok := m.statsCollector.(selectionRevalidationStats); ok {
			collector.RecordSelectionRevalidationRejectedPacketProducts(1)
			return
		}
		// An older collector missing the ordinary recorder must not turn that
		// known ordinary refusal into a different diagnostic population.
		m.statsCollector.IncrementDropped(1)
		return
	}
	if collector, ok := m.statsCollector.(queuedBoundaryRefusalStats); ok {
		collector.RecordQueuedBoundaryRefusedPacketProducts(1)
		return
	}
	m.statsCollector.IncrementDropped(1)
}

func (m *Manager) recordForwardingRepresentationRefusal(count uint64) {
	if recorder, ok := m.statsCollector.(interface{ RecordForwardingRepresentationRefusedPacketProducts(uint64) }); ok {
		recorder.RecordForwardingRepresentationRefusedPacketProducts(count)
	} else {
		m.statsCollector.IncrementDropped(count)
	}
}

func captureRADIUSSelection(envelope *pipeline.PacketEnvelope) {
	if envelope.RADIUS == nil {
		return
	}
	if envelope.LocalSelection == nil {
		envelope.LocalSelection = &pipeline.LocalSelectionProof{}
	}
	proofs := func(refs []radius.AttributionReference) []pipeline.SelectionTokenSet {
		out := make([]pipeline.SelectionTokenSet, len(refs))
		for i, ref := range refs {
			if ref.LocalFilterID != "" && ref.LocalFilterLifetime != ([32]byte{}) {
				out[i] = pipeline.SelectionTokenSet{ref.LocalFilterID: ref.LocalFilterLifetime}
			}
		}
		return out
	}
	envelope.LocalSelection.RADIUSDirect = proofs(envelope.RADIUS.Direct)
	envelope.LocalSelection.RADIUSInherited = proofs(envelope.RADIUS.Inherited)
}

// A refused directly attributed packet is an ordinary withdrawal only when all
// its original RADIUS groups were checked against their own local lifetimes.
// Missing, inherited and task evidence cannot identify that reason.
func directRADIUSWithdrawal(envelope *pipeline.PacketEnvelope, observation *radius.Observation, proof *pipeline.LocalSelectionProof) bool {
	if len(observation.Direct) == 0 || len(observation.Direct) != len(proof.RADIUSDirect) || len(observation.Inherited) != 0 || len(proof.RADIUSInherited) != 0 {
		return false
	}
	if len(proof.Owners) != 0 || proof.SourcePolicy != ([32]byte{}) || proof.LearnedBindings != ([32]byte{}) || proof.LearnedMediaProof || proof.MultipartSMS != nil {
		return false
	}
	for id, lifetime := range proof.Direct {
		if id == "" || lifetime == ([32]byte{}) {
			return false
		}
	}
	for i, ref := range observation.Direct {
		tokens := proof.RADIUSDirect[i]
		if ref.TaskID != "" || ref.TaskGeneration != 0 || ref.LocalFilterID == "" || ref.LocalFilterLifetime == ([32]byte{}) || len(tokens) != 1 || tokens[ref.LocalFilterID] != ref.LocalFilterLifetime {
			return false
		}
	}
	capture := observation.Capture
	return capture.Timestamp.Equal(envelope.CaptureTime) && capture.LinkType == envelope.LinkType &&
		capture.CapturedLength == envelope.CaptureLength && capture.OriginalLength == envelope.OriginalLength &&
		bytes.Equal(observation.Packet, envelope.Data) && radius.ValidateNativeProvenance(observation) == nil
}

func (m SelectionValidator) trimRADIUSSelection(envelope *pipeline.PacketEnvelope) bool {
	if envelope.RADIUS == nil || envelope.LocalSelection == nil {
		return false
	}
	matcher, _ := m.applicationFilter.(localSelectionMatcher)
	trim := func(refs []radius.AttributionReference, proofs []pipeline.SelectionTokenSet) ([]radius.AttributionReference, []pipeline.SelectionTokenSet) {
		var kept []radius.AttributionReference
		var keptProofs []pipeline.SelectionTokenSet
		for i, ref := range refs {
			var proof pipeline.SelectionTokenSet
			if i < len(proofs) {
				proof = proofs[i]
			}
			valid := false
			if ref.TaskID != "" {
				valid = m.config.RADIUSMatcher != nil && m.config.RADIUSMatcher.RADIUSEvidenceCurrent(ref)
			} else if matcher != nil && len(proof) != 0 {
				valid, _, _ = matcher.CurrentLocalSelection(&pipeline.LocalSelectionProof{Direct: proof})
			}
			if valid {
				if kept == nil {
					// Revalidation may only shrink the admitted reference projection.
					kept = make([]radius.AttributionReference, 0, len(refs))
					keptProofs = make([]pipeline.SelectionTokenSet, 0, len(refs))
				}
				kept = append(kept, ref)
				keptProofs = append(keptProofs, proof)
			}
		}
		return kept, keptProofs
	}
	observation := *envelope.RADIUS
	proof := *envelope.LocalSelection
	observation.Direct, proof.RADIUSDirect = trim(observation.Direct, proof.RADIUSDirect)
	observation.Inherited, proof.RADIUSInherited = trim(observation.Inherited, proof.RADIUSInherited)
	envelope.RADIUS = &observation
	envelope.LocalSelection = &proof
	return len(observation.Direct) != 0 || len(observation.Inherited) != 0
}

func (m *Manager) signalDisconnect() {
	m.disconnectOnce.Do(func() {
		m.disconnectMu.Lock()
		m.disconnectPending = true
		callback := m.disconnectCallback
		if m.disconnectRetired {
			callback = nil
		} else if callback != nil {
			m.disconnectNotified = true
			m.disconnectWg.Add(1)
		}
		m.disconnectMu.Unlock()
		if callback != nil {
			go m.runDisconnectCallback(callback)
		}
	})
}

func (m *Manager) runDisconnectCallback(callback func()) {
	defer m.disconnectWg.Done()
	callback()
}

// retireDisconnectCallbacks closes the launch gate before joining accepted
// callbacks. Callback execution and joining never hold disconnectMu or any
// processing/sealing lock needed by a callback.
func (m *Manager) retireDisconnectCallbacks() {
	m.disconnectMu.Lock()
	m.disconnectRetired = true
	m.disconnectCallback = nil
	m.disconnectMu.Unlock()
	m.disconnectWg.Wait()
}

func (m *Manager) closeStream() {
	m.streamMu.Lock()
	stream := m.stream
	m.stream = nil
	m.streamMu.Unlock()
	if stream != nil {
		if err := stream.CloseSend(); err != nil {
			if m.config.FiniteReplayQueue != nil {
				m.markDeliveryIncomplete()
			}
			logger.Error("Failed to close packet stream", "error", err)
		}
	}
}

// Wait joins the connection generation's stream owner, then fences and joins
// its disconnect callbacks. The sender goes first because a disconnect callback
// may be required to cancel a blocked Send. Callers must not hold locks required
// by their callback, or invoke Wait from that callback itself.
func (m *Manager) Wait() {
	m.senderWg.Wait()
	m.retireDisconnectCallbacks()
}

// recordSendFailure tracks consecutive send failures and triggers disconnect if threshold exceeded
func (m *Manager) recordSendFailure() {
	// Increment failure counter
	failures := m.consecutiveFailures.Add(1)

	// After N consecutive failures, assume connection is dead
	// This helps detect dead connections faster after laptop resume from standby
	if failures >= constants.MaxConsecutiveSendFailures {
		logger.Warn("Too many consecutive send failures, connection may be dead",
			"consecutive_failures", failures,
			"threshold", constants.MaxConsecutiveSendFailures)

		// Trigger disconnect callback if set
		m.signalDisconnect()

		// Reset counter to avoid repeated callbacks
		m.consecutiveFailures.Store(0)
	}
}

// Called with batchMu held. Only the first accepted packet funds the policy.
func (m *Manager) newBatchPolicy() *pipeline.BatchCapturePolicy {
	if len(m.currentBatch) != 0 {
		return nil
	}
	return pipeline.NewBatchCapturePolicy(m.capturePolicy)
}

// AddPacketToBatch adds a packet directly to the current batch
// Used by ForwardPacketWithMetadata for pre-constructed packets
func (m *Manager) AddPacketToBatch(envelope *pipeline.PacketEnvelope) bool {
	if m.initErr != nil {
		if envelope != nil {
			envelope.ReleaseLocalSelection()
			envelope.ReleasePreparedMetadata()
		}
		return false
	}
	m.batchMu.Lock()
	releaseProducer, current := m.borrowCaptureProducer()
	if current {
		defer releaseProducer()
	}
	if !current || m.batchClosed || envelope == nil {
		if envelope != nil {
			m.recordClosedProducer(current)
		}
		m.batchMu.Unlock()
		if envelope != nil {
			envelope.ReleaseLocalSelection()
			envelope.ReleasePreparedMetadata()
		}
		return false
	}
	if envelope.CurrentCaptureAssociation != nil && !envelope.CurrentCaptureAssociation() {
		m.batchMu.Unlock()
		m.recordPrequeueBoundaryRefusal()
		envelope.ReleaseLocalSelection()
		envelope.ReleasePreparedMetadata()
		return false
	}
	envelope.SetCaptureSelectionChecks(envelope.CurrentCaptureAssociation, envelope.CurrentCaptureSelection)
	policy := m.newBatchPolicy()
	if err := envelope.ReserveForwardingPayloadWithPolicy(m.config.ForwardingPayloadPool, policy); err != nil {
		m.markFiniteReplayProductionIncomplete(fmt.Errorf("reserve selected packet payload: %w", err))
		m.batchMu.Unlock()
		m.recordPayloadAdmissionFailure(err)
		envelope.ReleaseLocalSelection()
		envelope.ReleasePreparedMetadata()
		return false
	}
	if policy != nil {
		m.currentBatchPolicy = policy
	}
	m.currentBatch = append(m.currentBatch, envelope)
	m.observeStaging()
	batchLen := len(m.currentBatch)
	m.batchMu.Unlock()

	// Return true if batch is full
	return batchLen >= m.config.BatchSize
}

var captureGenerations atomic.Uint64

// ErrCaptureProvenance also rejects work addressed to a retired producer: its
// capture generation cannot authorize new mutations or packet admission.
var ErrCaptureProvenance = errors.New("packet capture authority is expired or belongs to an earlier policy generation")

// AddObservedPacket does not acquire processingMu: immediate UDP processing is
// already inside that boundary, while asynchronous TCP/buffer callbacks are not.
// batchMu linearizes both paths with policy replacement without lock recursion.
func (m *Manager) AddObservedPacket(envelope *pipeline.PacketEnvelope) (bool, error) {
	return m.AddObservedPacketWithPreparation(envelope, nil)
}

// AddObservedPacketWithPreparation attaches native metadata to a selected
// original. Finite replay prepares it after validating current authority so a
// resource error cannot turn an intentional stale-policy refusal into loss.
// Preparation must not wait for capacity or reenter the producer. Ordinary
// callers retain the historical preparation order.
func (m *Manager) AddObservedPacketWithPreparation(envelope *pipeline.PacketEnvelope, prepare func() error) (bool, error) {
	return m.tryAddObservedPacket(envelope, prepare, nil, observedAdmission{})
}

type observedAdmission struct {
	retrying    bool
	recordMatch bool // Native original matched; count once before this batch can seal.
}

// A retrying raw producer still owns its metadata and original after ErrFull.
// Native callbacks cannot wait while they hold their parser or policy boundary.
func (m *Manager) tryAddObservedPacket(envelope *pipeline.PacketEnvelope, prepare func() error, reserve func(*pipeline.BatchCapturePolicy) error, admission observedAdmission) (full bool, err error) {
	if prepare != nil && !m.usesFinitePublication() {
		if err := prepare(); err != nil {
			m.recordMetadataPreparationFailure(err, false)
			envelope.ReleaseLocalSelection()
			envelope.ReleasePreparedMetadata()
			return false, err
		}
		prepare = nil
	}
	if m.initErr != nil {
		if !admission.retrying {
			envelope.ReleaseLocalSelection()
			envelope.ReleasePreparedMetadata()
		}
		return false, m.initErr
	}
	m.batchMu.Lock()
	releaseProducer, current := m.borrowCaptureProducer()
	if current {
		defer releaseProducer()
	}
	defer func() {
		m.batchMu.Unlock()
		if err != nil && !admission.retrying {
			envelope.ReleaseLocalSelection()
			envelope.ReleasePreparedMetadata()
		}
	}()
	if envelope == nil {
		return false, ErrCaptureProvenance
	}
	if !current || m.batchClosed {
		m.recordClosedProducer(current)
		return false, ErrCaptureProvenance
	}
	if m.config.ObservationDomain != nil && !envelope.Source.ObservationDomainKnown {
		envelope.Source.ObservationDomain, envelope.Source.ObservationDomainKnown = m.config.ObservationDomain(envelope.Source.InterfaceName)
	}
	requireObservedGeneration := m.requiresObservedGeneration()
	if requireObservedGeneration || admission.retrying {
		generation := envelope.Source.CapturePolicyGeneration
		allowed := m.config.CaptureAllowed
		if generation == 0 || generation != m.captureGeneration || allowed == nil && requireObservedGeneration || allowed != nil && !allowed(time.Now()) {
			m.recordPrequeueBoundaryRefusal()
			return false, ErrCaptureProvenance
		}
	}
	if envelope.CurrentCaptureAssociation != nil && !envelope.CurrentCaptureAssociation() {
		m.recordPrequeueBoundaryRefusal()
		return false, ErrCaptureProvenance
	}
	if envelope.CurrentCaptureSelection != nil && !envelope.CurrentCaptureSelection() {
		m.recordPrequeueBoundaryRefusal()
		return false, ErrCaptureProvenance
	}
	envelope.SetCaptureSelectionChecks(envelope.CurrentCaptureAssociation, envelope.CurrentCaptureSelection)
	valid := false
	if envelope.LocalSelection != nil {
		valid = m.admitLocalSelection(envelope)
	} else {
		valid = m.validCaptureEvidence(envelope)
	}
	if !valid {
		m.recordPrequeueBoundaryRefusal()
		return false, ErrCaptureProvenance
	}
	if prepare != nil {
		if err := prepare(); err != nil {
			if !admission.retrying {
				m.recordMetadataPreparationFailure(err, false)
				m.markFiniteReplayProductionIncomplete(err)
			}
			return false, err
		}
	}
	if reserve == nil {
		reserve = func(policy *pipeline.BatchCapturePolicy) error {
			return envelope.ReserveForwardingPayloadWithPolicy(m.config.ForwardingPayloadPool, policy)
		}
	}
	policy := m.newBatchPolicy()
	if err := reserve(policy); err != nil {
		failure := fmt.Errorf("reserve selected packet payload: %w", err)
		if !admission.retrying {
			m.markFiniteReplayProductionIncomplete(failure)
			m.recordPayloadAdmissionFailure(err)
			return false, err
		}
		return false, stagingPayloadError{failure}
	}
	if policy != nil {
		m.currentBatchPolicy = policy
	}
	m.currentBatch = append(m.currentBatch, envelope)
	if admission.recordMatch {
		m.statsCollector.IncrementMatched()
	}
	m.observeStaging()
	return len(m.currentBatch) >= m.config.BatchSize, nil
}

// convertPacket converts capture.PacketInfo to the normalized pipeline format.
// matchedFilterIDs contains IDs of filters that matched this packet (for LI correlation)
func convertPacket(pktInfo capture.PacketInfo, matchedFilterIDs []string) *pipeline.PacketEnvelope {
	kind := pipeline.SourceLiveCapture
	if pktInfo.SourcePath != "" || pktInfo.Provenance != nil || pktInfo.ObservationScope.InputFile() != "" || capture.PacketObservationScope(pktInfo.Packet).InputFile() != "" {
		kind = pipeline.SourcePCAPReplay
	}
	envelope := captureadapter.FromPacketInfo(pktInfo, kind)
	// Live callers historically omit capture time; retain their forwarding-time
	// fallback. Offline timestamps, including zero and wide dates, are exact facts.
	if group := envelope.FragmentOriginals; kind == pipeline.SourceLiveCapture && group != nil {
		_, _, completion, _, _ := group.Record(group.Len() - 1)
		envelope.CaptureTime = completion.Timestamp
	} else if kind == pipeline.SourceLiveCapture && envelope.CaptureTime.IsZero() {
		envelope.CaptureTime = time.Now()
		logger.Debug("Packet has no capture timestamp; using forwarding time",
			"interface", pktInfo.Interface, "timestamp_source", "forwarding_fallback")
	}
	if len(matchedFilterIDs) > 0 {
		envelope.Stages = envelope.Stages.With(pipeline.StageFiltered)
	}
	envelope.MatchedFilterIDs = matchedFilterIDs
	envelope.DirectMatchedFilterIDs = append([]string(nil), matchedFilterIDs...)
	return envelope
}

// GetFlowControlState returns the current flow control state
func (m *Manager) GetFlowControlState() data.FlowControl {
	return data.FlowControl(m.flowControlState.Load())
}

// IsPaused returns whether sending is currently paused
func (m *Manager) IsPaused() bool {
	return m.paused.Load()
}

// Close retires producer and disk custody. Callers must cancel and join sender
// and capture owners first; shared memory-queue custody belongs to the successor.
func (m *Manager) Close() error {
	return m.close(m.shutdownCutoff())
}

// CloseForShutdown settles a run-owned producer after all its workers join.
func (m *Manager) CloseForShutdown() error {
	return m.close(true)
}

func (m *Manager) close(shutdown bool) error {
	if m.initErr != nil {
		return m.initErr
	}
	// Preserve Close's existing caller-owned sender join precondition. Do not
	// suppress a callback still needed to release a live sender. A caller which
	// skips cancellation/Wait has not established complete retirement.
	if m.senderStopped.Load() {
		m.retireDisconnectCallbacks()
	}
	// Join authorized protocol mutations and fence further work first. Never
	// retain processingMu while waiting for sealMu: a detached batch's release
	// hook may need the processing boundary before it can finish sealing.
	m.replayObservationMu.Lock()
	m.processingMu.Lock()
	m.batchMu.Lock()
	if !m.ownerClosed {
		m.ownerClosed = true
		m.closedForShutdown = shutdown
	}
	shutdown = m.closedForShutdown
	m.batchClosed = true
	m.batchMu.Unlock()
	m.processingMu.Unlock()
	m.replayObservationMu.Unlock()

	// Join detach-to-admission before settling custody. A batch already detached
	// by SendBatch must reach its queue or sink before disk cleanup.
	m.sealMu.Lock()
	if m.closeSettled {
		err := m.closeErr
		m.sealMu.Unlock()
		return err
	}
	m.batchMu.Lock()
	pending := m.currentBatch
	m.currentBatchPolicy.Release()
	m.currentBatchPolicy = nil
	staged := m.stagingHolding.Hold(uint64(len(pending)), uint64(cap(pending)))
	defer staged.Close()
	m.currentBatch = nil
	m.observeStaging()
	m.batchMu.Unlock()
	m.recordCustodyDiscard(uint64(len(pending)), shutdown)
	if m.diskBuffer != nil {
		m.overflowMu.Lock()
		settled, err := m.diskBuffer.CloseWithOutcome()
		m.closeErr = err
		m.overflowMu.Unlock()
		if measured, ok := m.statsCollector.(interface {
			RecordBestEffortDiskRetirementDiscards(products, unknownRecords uint64, shutdown bool)
		}); ok {
			measured.RecordBestEffortDiskRetirementDiscards(settled.PacketProducts, settled.UnknownRecords, shutdown)
		} else {
			m.recordCustodyDiscard(settled.PacketProducts, shutdown)
		}
		if settled.UnknownRecords != 0 {
			logger.Warn("Retired disk buffer records with unknown packet-product count", "records", settled.UnknownRecords, "shutdown", shutdown)
		}
	}
	m.closeSettled = true
	err := m.closeErr
	m.sealMu.Unlock()
	// Selection callbacks may reenter admission; release outside both fences.
	releaseLocalSelections(pending)
	releasePayloads(pending)
	m.stagingHolding.Close()
	if m.config.CaptureRADIUSProcessor == nil {
		m.radiusProcessor.Close()
	}
	return err
}

func releaseLocalSelections(packets []*pipeline.PacketEnvelope) {
	for _, packet := range packets {
		packet.ReleaseLocalSelection()
	}
}

// GetDiskBufferMetrics returns disk buffer metrics (if enabled)
func (m *Manager) GetDiskBufferMetrics() *buffer.DiskBufferMetrics {
	if m.diskBuffer == nil {
		return nil
	}
	metrics := m.diskBuffer.GetMetrics()
	return &metrics
}

func captureScope(config Config) radius.CaptureScope {
	scope := config.RADIUSScope
	scope.OriginNodeID = config.HunterID
	return scope
}

// WithObservedCaptureBoundary validates the original observation before any
// asynchronous protocol state changes, under the policy replacement boundary.
func (m *Manager) WithObservedCaptureBoundary(generation uint64, apply func() bool) bool {
	if m.initErr != nil {
		return false
	}
	m.processingMu.Lock()
	defer m.processingMu.Unlock()
	releaseProducer, current := m.borrowCaptureProducer()
	if current {
		defer releaseProducer()
	}
	m.batchMu.Lock()
	// Live SIP callbacks run before matching. A stamped message can only be
	// evaluated in its original capture generation. Ordinary local callers
	// may supply no stamp; finite and protected capture require one.
	valid := current && !m.batchClosed && (generation == 0 || generation == m.captureGeneration)
	if valid && m.requiresObservedGeneration() {
		valid = generation != 0 && m.config.CaptureAllowed != nil && m.config.CaptureAllowed(time.Now())
	}
	m.batchMu.Unlock()
	if !valid {
		// Compatibility counter: one refused callback, not an inferred number
		// of packet products retained by an asynchronous protocol owner.
		if measured, ok := m.statsCollector.(observedBoundaryRefusalStats); ok {
			measured.RecordObservedCaptureBoundaryRefusedAttempts(1)
		} else {
			m.statsCollector.IncrementDropped(1)
		}
		return false
	}
	return apply()
}

func (m *Manager) requiresObservedGeneration() bool {
	// A physical replay pass owns its observed callbacks even when ordinary
	// packet selection has no signed capture provenance requirement.
	return m.config.RequireCaptureProvenance || m.usesFinitePublication() && m.capturePolicyOwner != nil
}

// validCaptureEvidence separates schema validity from authoritative selection.
// A permissive callback cannot admit malformed or contradictory wire evidence.
func (m *Manager) validCaptureEvidence(envelope *pipeline.PacketEnvelope) bool {
	return (SelectionValidator{&m.config, m.applicationFilter}).validCaptureEvidence(envelope)
}

func (m SelectionValidator) validCaptureEvidence(envelope *pipeline.PacketEnvelope) bool {
	if pipeline.ValidateCaptureEvidence(envelope) != nil {
		return false
	}
	if !m.config.RequireCaptureProvenance && !envelope.HasCaptureEvidence() {
		return true
	}
	return m.config.ValidateCaptureSelection != nil && m.config.ValidateCaptureSelection(envelope)
}

// A batch can span sources. Its broad replay classification must never rewrite
// the individual original facts carried by each envelope.
func batchSourceKind(packets []*pipeline.PacketEnvelope) pipeline.SourceKind {
	for _, packet := range packets {
		if packet.Source.Kind == pipeline.SourcePCAPReplay {
			return pipeline.SourcePCAPReplay
		}
	}
	return packets[0].Source.Kind
}

// The legacy overflow encoding does not preserve file locators or wide times.
// A current live owner cannot establish the origin of recovered history.
func (m *Manager) decodeDiskBatch(wire *data.PacketBatch, credit *payloadbudget.Credit, proofAt func(int) *pipeline.LocalSelectionProof) (*pipeline.PacketBatch, error) {
	batch, err := grpcadapter.FromDiskReplayBatch(wire, m.config.ForwardingPayloadPool, credit, proofAt)
	if err != nil {
		return nil, err
	}
	batch.Source.Kind = pipeline.SourcePCAPReplay
	for _, envelope := range batch.Packets {
		envelope.Source.Kind = pipeline.SourcePCAPReplay
	}
	return batch, nil
}

// ProductionDone closes after the capture consumer, protocol finalizers and final
// batch sink have returned. Transport and unrelated run workers may remain live.
func (m *Manager) ProductionDone() <-chan struct{} { return m.productionDone }

func releasePayloads(packets []*pipeline.PacketEnvelope) {
	for _, packet := range packets {
		packet.ReleaseForwardingPayload()
	}
}

// readBudgetedDiskBatch never waits under overflowMu. The 10MiB disk prefix cap
// separately bounds serialized scratch; 3x prefix reserves a conservative bound
// for original, independent derived, RADIUS full-packet and encoded metadata
// arrays before their allocation.
func (m *Manager) readBudgetedDiskBatch() (*pipeline.PacketBatch, buffer.Settlement, error) {
	var credit *payloadbudget.Credit
	defer func() { credit.Close() }()
	return m.diskBuffer.ReadForForwarding(func(length, pinned uint64) error {
		var err error
		credit, err = m.config.ForwardingPayloadPool.TryCreditWithPinned(3*length, pinned)
		return diskAdmissionError(err)
	}, func(wire *data.PacketBatch, proofAt func(int) *pipeline.LocalSelectionProof) (*pipeline.PacketBatch, error) {
		batch, err := m.decodeDiskBatch(wire, credit, proofAt)
		return batch, diskAdmissionError(err)
	})
}

func diskAdmissionError(err error) error {
	if errors.Is(err, payloadbudget.ErrFull) {
		return errors.Join(buffer.ErrReadAdmissionDeferred, err)
	}
	return err
}

func (m *Manager) advanceObservation(at time.Time) {
	if owner, ok := m.applicationFilter.(interface{ AdvanceObservation(time.Time) }); ok {
		owner.AdvanceObservation(at)
	}
	if owner, ok := m.dnsMetadataProvider.(interface{ AdvanceObservation(time.Time) }); ok {
		owner.AdvanceObservation(at)
	}
}

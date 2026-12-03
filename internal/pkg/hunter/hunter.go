//go:build hunter || all

package hunter

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/failover"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/pacing"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/sysmetrics"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/spf13/viper"
)

func stableFilterIDUnion(direct, inherited []string) []string {
	result := make([]string, 0, len(direct)+len(inherited))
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
			result = append(result, id)
		}
	}
	return result
}

// Config contains hunter configuration
type Config struct {
	voipEventNativeDigest [32]byte
	voipEventIPv4Defrag   capture.IPv4DefragConfig
	voipEventIPv6Defrag   capture.IPv6DefragConfig
	// LearnedAdapters are immutable typed extensions registered before capture starts.
	LearnedAdapters   []core.Adapter
	LearnedRuntime    *core.Runtime
	CaptureInterfaces func() []pcaptypes.PcapInterface
	// PreserveFragmentOriginals retains exact physical VoIP fragment records in a supported packet profile.
	PreserveFragmentOriginals bool
	// PreserveTCPOriginals retains complete independently selected TCP SIP records.
	PreserveTCPOriginals bool
	// PreserveFragmentedTCPOriginals requests TCP originals with IP fragment membership.
	PreserveFragmentedTCPOriginals bool
	// LiveObservationNow controls live capture retention for this hunter.
	LiveObservationNow     func() time.Time
	Packets                packetforwarding.Config
	FilterPolicy           filterpolicy.Config
	EventAnalysis          *eventconfig.Config
	IncludeHTTPHeaders     bool // Owned sensitive enrichment decision for this run.
	MediaAdmission         *admissionintegration.Session
	MediaRules             mediarules.Settings
	VoIPInterfaceDomains   map[string]mediaadmission.DomainID
	RADIUSPorts            []uint16
	RADIUSScope            radius.CaptureScope
	RADIUSOnly             bool
	RADIUSCorrelation      radius.CorrelatorConfig
	RADIUSMatcher          radius.ObservationMatcher
	radiusMatchDigest      [32]byte
	ProcessorAddr          string
	Processors             []failover.Endpoint
	Failover               failover.Config
	HunterID               string
	APIKey                 string // Optional processor credential; never include in diagnostics.
	Interfaces             []string
	OfflinePace            bool
	OfflineReaderLimits    *capture.OfflineReaderLimits
	OfflineFiles           []string // Internal finite argument-order source; mutually exclusive with live capture.
	OfflinePasses          *uint32  // Internal finite pass count; nil selects one pass.
	Snaplen                int      // Zero selects the live backend default; explicit values are bytes.
	Promiscuous            *bool
	KernelBufferBytes      *int // Optional live capture buffer request; nonpositive selects 16 MiB.
	ReadTimeoutMS          *int // Optional requested libpcap read timeout in milliseconds; zero selects 200.
	ESPConfig              *capture.OfflineESPConfig
	BPFFilter              string
	ForwardingPayloadBytes uint64 // Queue-owned input/output/forwarding packet payload allowance.
	CapturePayloadBytes    uint64 // Retained capture INPUT payload bytes, shared across sources.
	BufferSize             int
	SIPPriority            capture.SIPPriorityConfig
	SIPBufferSize          int
	BatchSize              int
	BatchTimeout           time.Duration
	SlowInterval           time.Duration // Minimum data admission spacing while SLOW.
	BatchQueueSize         int           // Number of batches to buffer for async sending (0 = default: 1000)
	// Flow control settings
	MaxBufferedBatches   int           // Max batches to buffer before blocking (0 = unlimited)
	SendTimeout          time.Duration // Packet transport/final-status timeout; zero uses the normalized default.
	ShutdownDrainTimeout time.Duration // Selected-output drain budget; zero selects 5 seconds.
	ShutdownTimeout      time.Duration // Total shutdown budget; zero selects 10 seconds.
	// VoIP filtering
	VoIPSignallingPolicy string                    // matched (default), all or none
	VoIPMediaPolicy      string                    // local (default) or processor
	VoIPEventUDPOnly     bool                      // Dedicated VoIP event capture excludes TCP signalling.
	VoIPMode             bool                      // True for 'lc hunt voip' (with call buffering), false for generic hunt
	EnableVoIPFilter     bool                      // Enable VoIP filtering with GPU acceleration
	GPUBackend           string                    // GPU backend: "auto", "cuda", "opencl", "cpu-simd"
	GPUBatchSize         int                       // Batch size for GPU processing
	PatternAlgorithm     gpuaccel.PatternAlgorithm // CPU SIP matcher algorithm; independent of accelerator enablement.
	// Filter capabilities advertised to processor
	SupportedFilterTypes []string // Filter types this hunter supports (overrides VoIPMode defaults)
	// HTTPPacketProcessorFactory declares the typed raw HTTP selector. A blocked
	// destination defers construction until authenticated activation; the hunter
	// owns its lifetime, including no-start Close.
	HTTPPacketProcessorFactory func(context.Context, *Hunter) (*httpcapture.HTTPPacketProcessor, error)
	httpKeylogRequested        *bool
	HTTPEvents                 *HTTPEventConfig
	DNSEvents                  *DNSEventConfig
	TLSEvents                  *TLSEventConfig
	SMTPEvents                 *SMTPEventConfig
	// TLS settings
	TLSEnabled            bool   // Enable TLS encryption for gRPC connections
	TLSCertFile           string // Path to TLS certificate file (for server verification)
	TLSKeyFile            string // Path to TLS key file (for mutual TLS)
	TLSCAFile             string // Path to CA certificate file
	TLSSkipVerify         bool   // Skip certificate verification (insecure, for testing only)
	TLSServerNameOverride string // Override server name for TLS verification (testing only)
	// Disk overflow buffer
	DiskBufferEnabled bool   // Enable disk overflow buffer for nuclear-proof resilience
	DiskBufferDir     string // Directory for disk buffer (default: /var/tmp/lippycat-buffer)
	DiskBufferMaxSize uint64 // Maximum disk buffer size in bytes (default: 1GB)
	// Filter policy
	NoFilterPolicy string // Policy when no filters: "deny" (default) or explicit "allow".
	// Normalized event forwarding. Packet forwarding remains the compatibility default.
	ForwardMode                string
	EventFallbackToPackets     bool
	EventDeliveryProfile       string
	EventDestination           eventdest.Binding
	EventDestinationAccess     destinationaccess.Intent
	PacketDestinationAccess    destinationaccess.Intent
	EventSpoolDir              string
	EventSpoolMaxBytes         uint64
	EventSpoolMaxAge           time.Duration
	EventSpoolExhaustionPolicy string
}

// Hunter represents a hunter node
type Hunter struct {
	voipEventPolicy          [32]byte
	signallingSelectionToken [32]byte
	lifecycleMu              sync.Mutex
	lifecycleStarted         bool
	lifecycleRunning         bool
	lifecycleCloseDone       chan struct{}
	lifecycleCloseErr        error
	runDone                  chan struct{}
	runCleanup               func() error
	runCleanupOnce           sync.Once
	runCleanupErr            error
	shutdown                 atomic.Pointer[hunterShutdownState]
	shutdownClock            pacing.Clock // optional controlled clock, installed before Start
	mediaRules               *hunterMediaRules
	packetReplay             atomic.Uint64
	packetSpool              *packetspool.Spool
	packetDestinationAccess  *hunterPacketDestinationAccess
	packetProductionMu       sync.Mutex
	packetProductionPrepared atomic.Bool
	packetProductionReady    chan struct{}
	packetStartupFilterTypes []string
	packetStartupClock       *observationclock.Clock
	packetDelivery           *packetforwarding.DeliveryCounters
	packetReceiptVerifier    *packetreceipt.Verifier
	bestEffortReplay         *finiteBestEffortReplay
	packetProducer           *forwarding.Manager
	packetProducerMu         sync.RWMutex
	eventAnalysisDone        chan struct{}
	voipEventSource          atomic.Pointer[voipEventSource]
	eventAnalysisStarted     atomic.Bool // initial event policy has no analysis consumer before accepted event mode
	packetPacer              *pacing.Limiter
	packetCapturePolicy      *forwarding.CapturePolicyState
	radiusProcessor          *radius.CaptureProcessor // capture-lifetime owner; transports borrow it
	radiusCloseOnce          sync.Once
	config                   Config
	detectorLimits           detector.Limits

	// Managers
	captureManager        *huntercapture.Manager
	forwardingPayloadPool *payloadbudget.Pool
	filterManager         *filtering.Manager
	connectionManager     *connection.Manager
	statsCollector        *stats.Collector

	// Application-level filtering (GPU-accelerated, protocol-agnostic)
	applicationFilter *ApplicationFilter

	// DNS processing (tunneling detection at edge)
	dnsProcessor *DNSProcessor

	// Custom packet processing
	packetProcessor      forwarding.PacketProcessor // Optional custom processor for VoIP buffering, etc.
	captureProtocols     captureProtocolPassState
	ownedHTTPProcessor   *httpcapture.HTTPPacketProcessor
	ownedHTTPCancel      context.CancelFunc
	httpEventSelector    *httpEventSelector
	dnsEventSelector     *dnsEventSelector
	tlsEventSelector     *tlsEventSelector
	smtpEventSelector    *smtpEventSelector
	requestedFilterTypes []string

	// Persistent batch queue (survives reconnections)
	batchQueue           chan *pipeline.PacketBatch
	batchQueueSize       int
	batchQueueEpoch      string
	preparedBatchStaging forwarding.PreparedBatchStaging

	// Control
	ctx                    context.Context
	cancel                 context.CancelFunc
	healthMu               sync.RWMutex
	finalControl           atomic.Pointer[finalControlOwner] // First-fault freeze; never reads mutable owner pointers.
	terminalFault          error
	sourceFault            error       // finite input failure; accepted output still drains
	finiteCaptureCompleted atomic.Bool // source, protocol output and custody have settled
	finitePolicyMu         sync.Mutex  // serializes initial policy publication and file activation
	wg                     sync.WaitGroup
	eventRuntime           *eventanalysis.Runtime
	eventDispatcher        *events.Dispatcher
	eventForwarder         *eventforwarding.Client
	eventSpool             *eventspool.Spool
	eventDestinationAccess *hunterEventDestinationAccess
	eventMu                sync.RWMutex
	eventLossMu            sync.Mutex
	eventLossSource        *events.Dispatcher
	eventLossCount         uint64
	eventLastBatch         uint64
	eventPass              *finiteEventPass
	eventPassMu            sync.Mutex
}

// New creates a new hunter instance
func New(config Config) (*Hunter, error) {
	config, limits, err := normalizeHunterConstruction(config)
	if err != nil {
		return nil, err
	}
	return newPreparedHunter(config, limits, nil)
}

// normalizeHunterConstruction performs validation before resourceful preparation.
func normalizeHunterConstruction(config Config) (Config, detector.Limits, error) {
	var sourceErr error
	config, sourceErr = normalizeOfflineHunterConfigWithInspection(config, false)
	if sourceErr != nil {
		return Config{}, detector.Limits{}, sourceErr
	}
	config, sourceErr = normalizeCaptureSelection(config)
	if sourceErr != nil {
		return Config{}, detector.Limits{}, sourceErr
	}
	if config.VoIPMode && config.ForwardMode == "events" {
		if err := config.ValidateVoIPEventMode(); err != nil {
			return Config{}, detector.Limits{}, err
		}
		policies, err := (voip.CapturePolicies{Signalling: voip.SignallingPolicy(config.VoIPSignallingPolicy), Media: voip.MediaPolicy(config.VoIPMediaPolicy)}).Normalize()
		if err != nil {
			return Config{}, detector.Limits{}, err
		}
		config.VoIPSignallingPolicy, config.VoIPMediaPolicy = string(policies.Signalling), string(policies.Media)
	}
	if config.usesVoIPEventTCP() || config.usesVoIPEventUDPFragments() {
		config.voipEventIPv4Defrag, sourceErr = capture.IPv4DefragConfigFromViper()
		if sourceErr != nil {
			return Config{}, detector.Limits{}, sourceErr
		}
		config.voipEventIPv6Defrag, sourceErr = capture.IPv6DefragConfigFromViper()
		if sourceErr != nil {
			return Config{}, detector.Limits{}, sourceErr
		}
	} else if err := capture.ValidateIPDefragConfig(); err != nil {
		return Config{}, detector.Limits{}, err
	}
	detectorLimits, limitsErr := detector.ResolveLimits(viper.GetViper())
	if limitsErr != nil {
		return Config{}, detector.Limits{}, fmt.Errorf("detector configuration: %w", limitsErr)
	}
	if err := detector.CheckDefaultLimits(detectorLimits); err != nil {
		return Config{}, detector.Limits{}, fmt.Errorf("detector configuration: %w", err)
	}
	if config.ESPConfig != nil {
		if err := config.ESPConfig.Validate(); err != nil {
			return Config{}, detector.Limits{}, fmt.Errorf("hunter ESP configuration: %w", err)
		}
	}
	var err error
	config, err = NormalizeResourceConfig(config)
	if err != nil {
		return Config{}, detector.Limits{}, err
	}
	config, err = normalizeSMTPEventConfig(config)
	if err != nil {
		return Config{}, detector.Limits{}, err
	}
	config, err = normalizeTLSEventConfig(config)
	if err != nil {
		return Config{}, detector.Limits{}, err
	}
	config, err = normalizeDNSEventConfig(config)
	if err != nil {
		return Config{}, detector.Limits{}, err
	}
	config, err = normalizeHTTPEventConfig(config)
	if err != nil {
		return Config{}, detector.Limits{}, err
	}
	if config.EventSpoolMaxAge < 0 {
		return Config{}, detector.Limits{}, errors.New("hunter.events.spool.max_age must be non-negative (0 = unlimited)")
	}
	if config.NoFilterPolicy == "" {
		config.NoFilterPolicy = "deny"
	}
	if config.NoFilterPolicy != "deny" && config.NoFilterPolicy != "allow" {
		return Config{}, detector.Limits{}, errors.New("hunter.no_filter_policy must be allow or deny")
	}
	if err := ValidateSecurityConfig(config); err != nil {
		return Config{}, detector.Limits{}, err
	}
	// Preserve transport/capture validation priority while still rejecting raw
	// spool resource errors before any policy, spool or capture owner is opened.
	packets, packetErr := config.Packets.Normalize()
	if packetErr != nil {
		return Config{}, detector.Limits{}, packetErr
	}
	config.Packets = packets
	policy, policyErr := eventconfig.Resolve(config.EventAnalysis)
	if policyErr != nil {
		return Config{}, detector.Limits{}, fmt.Errorf("event analysis configuration: %w", policyErr)
	}
	config.EventAnalysis = policy

	if config.RADIUSCorrelation.Now == nil {
		config.RADIUSCorrelation.Now = config.LiveObservationNow
	}
	config.RADIUSCorrelation, err = radius.NormalizeCorrelatorConfig(config.RADIUSCorrelation)
	if err != nil {
		return Config{}, detector.Limits{}, err
	}
	for _, port := range config.RADIUSPorts {
		if port == 0 {
			return Config{}, detector.Limits{}, fmt.Errorf("RADIUS service port must be nonzero")
		}
	}
	legacyProcessor := config.ProcessorAddr
	if len(config.Processors) > 0 {
		legacyProcessor = ""
	}
	endpoints, err := failover.NormalizeEndpoints(legacyProcessor, config.Processors)
	if err != nil {
		return Config{}, detector.Limits{}, fmt.Errorf("processor endpoints: %w", err)
	}
	if len(endpoints) == 0 {
		return Config{}, detector.Limits{}, fmt.Errorf("processor address is required")
	}
	config.Processors = endpoints
	config.ProcessorAddr = endpoints[0].Address
	config.Failover, err = failover.NormalizeConfig(config.Failover)
	if err != nil {
		return Config{}, detector.Limits{}, fmt.Errorf("processor failover: %w", err)
	}

	if config.HunterID == "" {
		return Config{}, detector.Limits{}, fmt.Errorf("hunter ID is required")
	}
	if _, err := observationscope.New(observationscope.Facts{NodeID: config.HunterID}); err != nil {
		return Config{}, detector.Limits{}, errors.New("hunter.id is not a representable observation identity")
	}
	config.Interfaces, err = capture.NormalizeLiveInterfaceNames(config.Interfaces)
	if err != nil {
		return Config{}, detector.Limits{}, err
	}
	// Validate even disabled settings before any constructor opens stores or
	// creates admission owners. Policy-dependent enablement remains unchanged.
	config.MediaRules, _, err = validatedMediaRuleConfig(config)
	if err != nil {
		return Config{}, detector.Limits{}, fmt.Errorf("hunter.voip.media_rules: %w", err)
	}
	config.FilterPolicy, err = filterpolicy.NormalizeHunter(config.FilterPolicy)
	if err != nil {
		return Config{}, detector.Limits{}, fmt.Errorf("initialize hunter shared policy: %w", err)
	}
	if err := config.ValidateReliableHTTPKeylog(); err != nil {
		return Config{}, detector.Limits{}, err
	}
	config, err = normalizeRADIUSEventSelection(config)
	if err != nil {
		return Config{}, detector.Limits{}, err
	}
	config.RADIUSPorts = append([]uint16(nil), config.RADIUSPorts...)
	return config, detectorLimits, nil
}

func newPreparedHunter(config Config, detectorLimits detector.Limits, owner *hunterShutdownState) (_ *Hunter, result error) {
	batchQueue, err := newHunterBatchQueue(config.BatchQueueSize)
	if err != nil {
		return nil, err
	}
	initialLanes, err := capture.PreparePacketLanes(capture.PacketBufferConfig{RegularCapacity: config.BufferSize, SIPCapacity: config.SIPBufferSize})
	if err != nil {
		return nil, fmt.Errorf("hunter.%w", err)
	}
	var staging forwarding.PreparedBatchStaging
	if config.ForwardMode != "events" || config.EventFallbackToPackets {
		staging, err = forwarding.PrepareBatchStaging(config.BatchSize)
		if err != nil {
			return nil, fmt.Errorf("hunter.batch_size: %w", err)
		}
	}
	// The recovery-only open authenticates the existing checkpoint and refuses
	// unsealed stores before any payload recovery or cleanup. Keep its exclusive
	// owner through construction; it is never opened twice.
	var recoverySpool *packetspool.Spool
	if config.Packets.DeliveryProfile == "reliable" {
		spoolConfig, err := config.Packets.SpoolConfig(config.HunterID)
		if err != nil {
			return nil, err
		}
		recoverySpool, err = packetspool.OpenRetirementRecovery(spoolConfig)
		if err != nil {
			if sourceErr := validateOfflineHunterFiles(config.OfflineFiles); sourceErr != nil {
				return nil, sourceErr
			}
			if !errors.Is(err, packetspool.ErrRetirementPending) {
				return nil, err
			}
		}
	} else if err := validateOfflineHunterFiles(config.OfflineFiles); err != nil {
		return nil, err
	}
	defer func() {
		if result != nil && recoverySpool != nil {
			result = errors.Join(result, recoverySpool.Close())
		}
	}()
	clock := observationclock.NewLive(config.LiveObservationNow)
	var liveNow func() time.Time
	if len(config.OfflineFiles) > 0 {
		clock = observationclock.NewReplay()
	} else {
		liveNow = clock.Now
	}
	radiusScope := config.RADIUSScope
	radiusScope.OriginNodeID = config.HunterID
	radiusProcessor, err := radius.NewLiveCaptureProcessor(radiusScope, config.RADIUSCorrelation, config.RADIUSPorts...)
	if err != nil {
		return nil, fmt.Errorf("create hunter RADIUS capture owner: %w", err)
	}
	constructed := false
	defer func() {
		if !constructed {
			radiusProcessor.Close()
		}
	}()
	// Set defaults for flow control if not configured
	if config.MaxBufferedBatches == 0 {
		config.MaxBufferedBatches = 10 // Default: buffer up to 10 batches
	}

	// Capture and media admission consume the same owned, normalized names.

	requestedFilterTypes := config.SupportedFilterTypes
	if requestedFilterTypes != nil {
		requestedFilterTypes = append([]string{}, requestedFilterTypes...)
	}
	if config.HTTPPacketProcessorFactory != nil && config.ForwardMode == "events" {
		return nil, errors.New("HTTP retained packet processor requires packet forwarding mode")
	}
	// Validate cached policy against the expected default capture path. Start
	// refines this catalog after an optional custom processor is installed.
	config.SupportedFilterTypes = sharedfilter.CaptureFilterCatalog(config.SupportedFilterTypes, config.VoIPMode, !config.VoIPMode && config.DNSEvents == nil && config.TLSEvents == nil && config.SMTPEvents == nil, true)

	// Constructors inside an owned run share its accepted-work lifetime.
	ctx := context.Background()
	if owner != nil {
		ctx = owner.accepted
	}

	// Create capture manager (will be recreated with proper context in Start())
	typedCapture := (capture.CaptureOptions{Promiscuous: config.Promiscuous, ReadTimeoutMS: config.ReadTimeoutMS, KernelBufferBytes: config.KernelBufferBytes, ESPConfig: config.ESPConfig, OfflineReaderLimits: config.OfflineReaderLimits}).Clone()
	config.KernelBufferBytes = typedCapture.KernelBufferBytes
	config.Promiscuous, config.ReadTimeoutMS, config.ESPConfig = typedCapture.Promiscuous, typedCapture.ReadTimeoutMS, typedCapture.ESPConfig
	config.OfflineReaderLimits = typedCapture.OfflineReaderLimits
	var admissionInstaller capture.FilterInstaller
	if config.MediaAdmission != nil {
		admissionInstaller = config.MediaAdmission.Installer()
	}
	forwardingPayloadPool := payloadbudget.New(config.ForwardingPayloadBytes)
	var h *Hunter
	// Preferential service of the SIP lane may otherwise move an offer or
	// a successor call ahead of earlier RTP on the finite source.
	orderedFileSelection := len(config.OfflineFiles) > 0 && (config.PreserveFragmentOriginals || config.PreserveTCPOriginals || config.PreserveFragmentedTCPOriginals || config.ForwardMode == "events" && config.VoIPMode || config.ForwardMode != "events" && config.Packets.DeliveryProfile == "best_effort")
	captureManager := huntercapture.New(huntercapture.Config{
		InitialLanes:     initialLanes,
		AdmissionAllowed: func() bool { return h == nil || h.packetDestinationProductionAllowed() },
		FragmentApplicationPolicy: func() uint64 {
			if h == nil || h.applicationFilter == nil {
				return 0
			}
			return h.applicationFilter.FragmentPolicyGeneration()
		},
		FiniteForwardingBackpressure:   orderedFileSelection,
		HunterID:                       config.HunterID,
		OfflineFiles:                   config.OfflineFiles,
		OfflinePace:                    config.OfflinePace,
		OfflineReaderLimits:            config.OfflineReaderLimits,
		Snaplen:                        config.Snaplen,
		Promiscuous:                    config.Promiscuous,
		ReadTimeoutMS:                  config.ReadTimeoutMS,
		KernelBufferBytes:              config.KernelBufferBytes,
		ESPConfig:                      config.ESPConfig,
		ReassembleIPFragments:          config.VoIPMode,
		RetainFragmentOriginals:        config.PreserveFragmentOriginals || config.PreserveFragmentedTCPOriginals && len(config.OfflineFiles) != 0 || config.usesFiniteVoIPEventTCP() || config.usesVoIPEventUDPFragments(),
		RetainLiveTCPOriginals:         config.preservesLiveTCPOriginals() || config.usesLiveVoIPEventTCP(),
		RetainLiveTCPFragmentOriginals: config.PreserveFragmentedTCPOriginals && config.preservesLiveTCPOriginals() || config.usesLiveVoIPEventTCP(),
		IPv4Defrag:                     config.voipEventIPv4Defrag,
		IPv6Defrag:                     config.voipEventIPv6Defrag,
		CaptureInterfaces:              config.CaptureInterfaces,
		LiveObservationNow:             liveNow,
		FilterInstaller:                admissionInstaller,
		RADIUSPorts:                    config.RADIUSPorts,
		Interfaces:                     config.Interfaces,
		BaseFilter:                     config.BPFFilter,
		BufferSize:                     config.BufferSize,
		CapturePayloadBytes:            config.CapturePayloadBytes,
		ForwardingPayloadPool:          forwardingPayloadPool,
		SIPBufferSize:                  config.SIPBufferSize,
		SIPPriority:                    config.SIPPriority,
		ProcessorAddr:                  config.ProcessorAddr,
		Processors:                     append([]failover.Endpoint(nil), config.Processors...),
	}, ctx)

	h = &Hunter{
		packetSpool:           recoverySpool,
		packetStartupClock:    clock,
		forwardingPayloadPool: forwardingPayloadPool,
		requestedFilterTypes:  requestedFilterTypes,
		radiusProcessor:       radiusProcessor,
		packetPacer:           pacing.New(pacing.RealClock{}, config.SlowInterval),
		packetCapturePolicy:   &forwarding.CapturePolicyState{},
		config:                config,
		detectorLimits:        detectorLimits,
		statsCollector:        stats.New(),
		captureManager:        captureManager,
		batchQueue:            batchQueue,
		preparedBatchStaging:  staging,
		batchQueueSize:        cap(batchQueue),
		batchQueueEpoch:       rand.Text(),
	}
	if h.usingVoIPEventSink() {
		h.voipEventPolicy = config.voipEventPolicyDigest()
	}
	if len(config.OfflineFiles) != 0 && config.ForwardMode != "events" && config.Packets.DeliveryProfile == "best_effort" {
		h.bestEffortReplay = &finiteBestEffortReplay{queue: forwarding.NewFiniteReplayQueue(h.batchQueue)}
	}
	h.statsCollector.SetPacketQueueProvider(h.packetQueueSnapshot)

	if owner != nil {
		if err := h.beginRun(); err != nil {
			return nil, err
		}
		owner.attach(h)
	}

	defer func() {
		if !constructed {
			result = errors.Join(result, h.closeMediaRules())
		}
	}()

	if config.VoIPSignallingPolicy == "all" {
		h.signallingSelectionToken = newSelectionLifetime()
	}
	if config.MediaAdmission != nil {
		h.statsCollector.SetMediaAdmissionProvider(config.MediaAdmission)
	}
	if err := h.configureMediaRules(); err != nil {
		return nil, fmt.Errorf("configure hunter media rules: %w", err)
	}

	if err := h.configureLearnedCapture(); err != nil {
		return nil, fmt.Errorf("configure learned capture: %w", err)
	}

	// Create filter manager with capture restarter interface
	var policyCapture filtering.CaptureRestarter = captureManager
	if recoverySpool != nil {
		policyCapture = retainedOutputCapture{}
	}
	h.filterManager = filtering.New(config.HunterID, policyCapture, h)
	if config.HTTPPacketProcessorFactory != nil && recoverySpool == nil {
		// Declare the typed HTTP factory's contract without constructing analysis.
		// A blocked raw destination must authenticate before native allocation.
		if err := h.filterManager.SetHTTPSelectionEnabled(true); err != nil {
			return nil, err
		}
		config.SupportedFilterTypes = concreteCaptureFilterCatalog(requestedFilterTypes, config.VoIPMode, false, true, true)
		h.config.SupportedFilterTypes = config.SupportedFilterTypes
	}
	if config.HTTPEvents != nil {
		h.httpEventSelector = &httpEventSelector{hunter: h, local: httpcapture.NewContentFilter(config.HTTPEvents.Content)}
		if err := h.filterManager.SetHTTPSelectionEnabled(true); err != nil {
			return nil, err
		}
		config.SupportedFilterTypes = concreteCaptureFilterCatalog(requestedFilterTypes, false, false, true, true)
		h.config.SupportedFilterTypes = config.SupportedFilterTypes
	}
	if config.DNSEvents != nil {
		h.dnsEventSelector = &dnsEventSelector{hunter: h}
		config.SupportedFilterTypes = dnsEventFilterCatalog(requestedFilterTypes)
		h.config.SupportedFilterTypes = config.SupportedFilterTypes
	}
	if config.SMTPEvents != nil {
		h.smtpEventSelector = newSMTPEventSelector(h)
		config.SupportedFilterTypes = smtpEventFilterCatalog(requestedFilterTypes)
		h.config.SupportedFilterTypes = config.SupportedFilterTypes
	}
	if config.TLSEvents != nil {
		h.tlsEventSelector = &tlsEventSelector{hunter: h}
		config.SupportedFilterTypes = tlsEventFilterCatalog(requestedFilterTypes)
		h.config.SupportedFilterTypes = config.SupportedFilterTypes
	}
	if err := h.filterManager.SetSupportedFilterTypes(config.SupportedFilterTypes); err != nil {
		return nil, fmt.Errorf("configure hunter filter capabilities: %w", err)
	}
	if h.hasConcreteHTTPSelection() || config.HTTPPacketProcessorFactory != nil {
		h.filterManager.SetFilterValidator(validateHTTPSelectionFilters)
	} else if h.mediaRules != nil && h.config.VoIPMode {
		h.filterManager.SetFilterValidator(validateProcessorMediaFilters)
	} else if h.config.LearnedRuntime != nil {
		h.filterManager.SetFilterValidator(validateGenericCaptureFilters)
	}
	if err := h.filterManager.InitializeSharedPolicy(config.FilterPolicy, config.SupportedFilterTypes); err != nil {
		return nil, fmt.Errorf("initialize hunter shared policy: %w", err)
	}
	if err := h.configureReliablePackets(); err != nil {
		return nil, errors.Join(err, h.filterManager.CloseSharedPolicy())
	}
	defer func() {
		if !constructed && h.packetSpool != nil && h.packetSpool != recoverySpool {
			result = errors.Join(result, h.packetSpool.Close())
		}
	}()
	if h.packetSpool != nil {
		if err := h.initializePacketDestinationAccess(h.packetSpool); err != nil {
			return nil, errors.Join(err, h.filterManager.CloseSharedPolicy())
		}
	}
	if recoverySpool == nil && h.packetDestinationProductionAllowed() {
		setup := ctx
		if owner != nil {
			setup = owner.request
		}
		if err := h.initializeOwnedHTTPProcessor(setup); err != nil {
			return nil, errors.Join(err, h.filterManager.CloseSharedPolicy())
		}
	}
	defer func() {
		if !constructed {
			h.closeOwnedHTTPProcessor()
		}
	}()
	h.statsCollector.SetRawPacketProvider(h.rawPacketStatus)
	h.statsCollector.SetFragmentProvider(h.captureManager.FragmentTelemetry)
	h.statsCollector.SetEventLossProvider(h.eventLossStatus)
	h.filterManager.SetPolicyChangeCoordinator(h)

	// Note: Application filter will be wired up in Start() after initialization
	// This allows filter manager to hot-reload app-level filters without restart

	constructed = true
	recoverySpool = nil
	return h, nil
}

// closeRADIUSCapture releases capture state only after its single run has joined.
func (h *Hunter) closeRADIUSCapture() {
	h.radiusCloseOnce.Do(func() { h.radiusProcessor.Close() })
}

// SetPacketProcessor sets a custom packet processor for this hunter.
// This should be called before Start() to enable custom packet handling.
func (h *Hunter) SetPacketProcessor(processor forwarding.PacketProcessor) {
	// Native event-only paths can process without a packet forwarding manager.
	// Bind before publication/owner Start; joined old owners retain their callback
	// into this run's collector while a successor is being installed.
	if h.statsCollector != nil {
		h.enableReportingDNSPacketOwner(processor)
		h.enableReportingPacketAnalysisOwner(processor)
		if receiver, ok := processor.(interface {
			SetRTPAttributionRecorder(func(unresolved, ambiguous, suppressed uint64))
		}); ok {
			receiver.SetRTPAttributionRecorder(h.statsCollector.RecordRTPAttribution)
		}
	}
	h.packetProcessor = processor
}

// run owns every worker and cleanup action even if Start reports a deadline.
func (h *Hunter) run(ctx context.Context) (runErr error) {
	// Registered before resource cleanup so the final result observes faults
	// raised by owners while cancellation and cleanup are being joined.
	defer func() {
		if err := h.terminalError(); err != nil {
			if h.captureManager.IsOffline() {
				runErr = errors.Join(runErr, err)
			} else {
				runErr = err
			}
		}
	}()
	recoveringPackets := h.packetSpool != nil && h.packetSpool.Status().RetirementRequested
	h.PrepareRunContext(ctx)
	blockedPackets := h.packetSpool != nil && !h.packetDestinationProductionAllowed()
	h.packetProductionReady = make(chan struct{})
	// Producer cancellation must not destroy the current registration's final
	// diagnostic lane. The coordinator cancels both at the drain boundary.
	controlCtx, controlCancel := context.WithCancel(context.WithoutCancel(ctx))
	if state := h.shutdown.Load(); state != nil {
		state.control.Store(&shutdownCancellation{cancel: controlCancel})
		if state.coordinator.Aborted() {
			controlCancel()
		}
	}
	var controlWG sync.WaitGroup
	var runOwners sync.Once
	joinRunOwners := func() {
		runOwners.Do(func() {
			h.beginShutdownCleanup()
			h.captureManager.StopAdmission()
			h.cancel()
			h.shutdownResponsibility("control and source worker joins")
			h.quiesceControlSources(ctx, controlCancel, &controlWG)
			h.wg.Wait()
			h.shutdownResponsibility("native protocol worker joins")
			if err := h.recordShutdownCleanupError(h.finalizeCaptureProtocolPass()); err != nil {
				runErr = errors.Join(runErr, err)
			}
			h.shutdownResponsibility("capture owner join")
			h.joinCaptureAndSampleLosses()
			if err := h.recordShutdownCleanupError(h.closeMediaRules()); err != nil {
				runErr = errors.Join(runErr, err)
			}
			if err := h.finishCommandCleanup(); err != nil {
				runErr = errors.Join(runErr, err)
			}
		})
	}
	defer func() { controlCancel(); controlWG.Wait() }()
	if h.captureManager.IsOffline() {
		h.captureManager.SetTerminalErrorHandler(h.recordFiniteSourceFault)
	} else {
		h.captureManager.SetTerminalErrorHandler(h.failTerminal)
	}
	h.captureManager.SetOriginalRecordHandler(h.statsCollector.IncrementCaptured)
	defer func() { h.captureManager.StopAdmission(); h.cancel() }()
	defer h.closeForwardingPayloads()
	defer h.closeReliablePackets()
	defer h.startPacketDestinationMaintenance()()
	defer h.closeOwnedHTTPProcessor()
	defer h.closeRADIUSCapture()
	defer func() {
		joinRunOwners()
		if err := h.filterManager.CloseSharedPolicy(); err != nil {
			h.failTerminal(h.recordShutdownCleanupError(fmt.Errorf("close hunter shared policy: %w", err)))
			logger.Error("Failed to close hunter shared policy", "error", err)
		}
	}()

	logger.Info("Hunter starting", "hunter_id", h.config.HunterID)
	logger.Info("Capture input payload configuration", "limit_bytes", h.config.CapturePayloadBytes, "scope", "retained-capture-input", "units", "bytes")
	timeoutDiagnostic := h.CaptureReadTimeoutDiagnostics()
	logger.Info("Capture read timeout configuration", "requested_ms", timeoutDiagnostic.RequestedMS, "effective_configured_ms", timeoutDiagnostic.EffectiveConfiguredMS, "units", timeoutDiagnostic.Units, "scope", timeoutDiagnostic.Scope, "status", timeoutDiagnostic.Status)
	espDiagnostic := h.CaptureESPDiagnostics()
	logger.Info("Capture ESP normalization configuration", "enabled", espDiagnostic.Enabled, "mode", espDiagnostic.Mode, "configured_icv_bytes", espDiagnostic.ConfiguredICVBytes, "icv_policy", espDiagnostic.ICVPolicy, "units", espDiagnostic.Units, "scope", espDiagnostic.Scope, "status", espDiagnostic.Status)
	if h.usingVoIPEventSink() && h.packetProcessor == nil && !h.hasCaptureProtocolPassFactory() {
		return h.startError(errors.New("VoIP event forwarding requires a native selection processor"))
	}
	if !recoveringPackets && !blockedPackets {
		if err := h.validateFiniteProcessor(); err != nil {
			return h.startError(err)
		}
	}
	if h.config.ForwardMode == "events" {
		if h.captureManager.IsOffline() {
			if err := h.prepareFiniteEventPass(); err != nil {
				return h.startError(err)
			}
		}
		if err := h.initializeEventForwarding(); err != nil {
			return h.startError(err)
		}
		defer h.closeEventsWithFinalStatus(ctx, controlCancel, &controlWG)
		defer h.startEventDestinationMaintenance()()
	}

	// Start system metrics collection (CPU/RAM monitoring)
	metricsCollector := sysmetrics.New()
	metricsCollector.Start(h.ctx)
	defer metricsCollector.Stop()

	// Initialize application filter (always, for hot-reload support)
	// GPU acceleration is only enabled if VoIP filtering is enabled
	var gpuConfig *gpuaccel.GPUConfig
	if h.config.EnableVoIPFilter {
		gpuConfig = &gpuaccel.GPUConfig{
			Enabled:          true,
			DeviceID:         0,
			Backend:          h.config.GPUBackend,
			MaxBatchSize:     h.config.GPUBatchSize,
			PinnedMemory:     true,
			StreamCount:      4,
			PatternAlgorithm: h.config.PatternAlgorithm,
		}
	} else {
		// CPU-only mode (no GPU acceleration)
		gpuConfig = &gpuaccel.GPUConfig{
			Enabled:          false,
			PatternAlgorithm: h.config.PatternAlgorithm,
		}
	}

	observationClock := h.packetStartupClock
	appFilter, err := NewApplicationFilterWithObservationClock(gpuConfig, h.detectorLimits, observationClock)
	if err != nil {
		if h.usingVoIPEventSink() || h.config.MediaAdmission != nil || h.config.FilterPolicy.Owner == "li" || h.config.preservesLiveFragmentOriginals() || h.config.preservesLiveTCPOriginals() {
			return h.startError(fmt.Errorf("initialize required admission selection filter: %w", err))
		}
		logger.Warn("Failed to initialize application filter, continuing without it", "error", err)
	} else {
		h.applicationFilter = appFilter
		if err := appFilter.SetSourceID(h.config.HunterID); err != nil {
			return h.startError(err)
		}

		appFilter.SetNoFilterPolicy(NoFilterPolicy(h.config.NoFilterPolicy))

		logger.Info("Application filter initialized",
			"gpu_enabled", h.config.EnableVoIPFilter,
			"gpu_backend", h.config.GPUBackend,
			"batch_size", h.config.GPUBatchSize,
			"no_filter_policy", h.config.NoFilterPolicy)

		if h.config.MediaAdmission != nil && h.mediaRules == nil {
			if err := appFilter.SetAdmissionPolicyPreparer(func(prefixes []netip.Prefix, noFilters bool) (sharedfilter.PreparedApplicationPolicy, error) {
				return h.config.MediaAdmission.PrepareSelectors(h.ctx, prefixes, noFilters)
			}); err != nil {
				failure := h.startError(fmt.Errorf("initialize admission packet selectors: %w", err))
				appFilter.Close()
				return failure
			}
		}
		if err := appFilter.SetHTTPSelectionEnabled(h.hasConcreteHTTPSelection()); err != nil {
			return h.startError(err)
		}
		// Wire up application filter to filter manager for hot-reload
		h.filterManager.SetApplicationFilterUpdater(appFilter)
		logger.Info("Application filter hot-reload enabled (filters update without restart)")

		// Wire up ApplicationFilter to packet processor if it supports it
		// This allows VoIP packet processor to use the filter for proper multi-filter support
		if h.packetProcessor != nil {
			if receiver, ok := h.packetProcessor.(forwarding.ApplicationFilterReceiver); ok {
				receiver.SetApplicationFilter(appFilter)
				logger.Info("ApplicationFilter wired to packet processor")
			}
		}
	}
	defer func() {
		if h.applicationFilter != nil {
			h.applicationFilter.Close()
		}
	}()

	var radiusIngress bool
	if !recoveringPackets && !blockedPackets {
		radiusIngress, err = h.finalizeFilterCapabilities()
		if err != nil {
			return h.startError(err)
		}
	}

	if blockedPackets {
		// Dormant registration advertises its configured catalog. Construction
		// must confirm it exactly before policy or production can activate.
		radiusIngress = !h.config.VoIPMode && !h.hasCaptureProtocolPassFactory() && h.config.HTTPPacketProcessorFactory == nil
		h.config.SupportedFilterTypes = concreteCaptureFilterCatalog(h.requestedFilterTypes, h.config.VoIPMode, radiusIngress, h.applicationFilter != nil, h.config.HTTPPacketProcessorFactory != nil)
		if err := h.filterManager.SetSupportedFilterTypes(h.config.SupportedFilterTypes); err != nil {
			return h.startError(fmt.Errorf("configure dormant raw capture capabilities: %w", err))
		}
	}
	h.packetStartupFilterTypes = append([]string(nil), h.config.SupportedFilterTypes...)

	// Initialize DNS processor if tunneling detection is enabled
	if !recoveringPackets && !blockedPackets && h.config.EventAnalysis.EffectiveDNS().DetectTunneling {
		h.dnsProcessor = NewDNSProcessorWithObservationClock(true, observationClock)
		logger.Info("DNS tunneling detection enabled at hunter edge")
	}
	defer func() {
		if h.dnsProcessor != nil {
			h.dnsProcessor.Stop()
		}
	}()

	// Note: We use the capture manager created in New() constructor.
	// It was created with a background context, but that's fine - it will create
	// its own child context in Start() anyway. No need to recreate the manager here.

	// A waiting shared-policy hunter establishes authenticated policy before
	// opening capture. Its stable queue can already serve transport readiness.
	if !recoveringPackets {
		if err := h.captureManager.PrepareBuffer(); err != nil {
			return h.startError(err)
		}
	}
	defer h.captureManager.Stop()
	defer joinRunOwners()
	if !recoveringPackets {
		h.maintainMediaRules()
	}
	// Periodically update stats with system metrics
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-h.ctx.Done():
				return
			case <-ticker.C:
				h.statsCollector.SetSystemMetrics(metricsCollector.Get())
				h.observeCaptureQueue()
				h.sampleEventQueueLosses()
			}
		}
	}()

	// Retained live groups require the versioned route even when new capture
	// no longer requests physical groups in this run.
	liveFragmentContract := h.config.preservesLiveFragmentOriginals() || h.packetSpool != nil && h.packetSpool.LiveFragmentOriginalsVersion() != 0
	liveTCPContract := h.config.preservesLiveTCPOriginals() || h.packetSpool != nil && h.packetSpool.LiveTCPOriginalsVersion() != 0
	waitForLivePacketReadiness := liveFragmentContract || liveTCPContract
	captureStarted := !recoveringPackets && !blockedPackets && !h.captureManager.IsOffline() && !waitForLivePacketReadiness && h.filterManager.SharedStartupReady()
	if !recoveringPackets && !blockedPackets {
		if err := h.startPacketProducer(); err != nil {
			return h.startError(err)
		}
		if h.packetSpool != nil {
			h.packetProductionPrepared.Store(true)
			close(h.packetProductionReady)
		}
	}
	if captureStarted {
		if err := h.captureManager.Start(h.filterManager.GetFilters()); err != nil {
			return h.startError(fmt.Errorf("failed to start capture: %w", err))
		}
	}

	if ctx.Err() != nil {
		h.requestShutdown()
	}
	if state := h.shutdown.Load(); state != nil && state.coordinator.Stopped() {
		h.drainAcceptedWork()
		return nil
	}

	if err := h.ctx.Err(); err != nil {
		if h.captureManager.IsOffline() {
			return h.startError(err)
		}
		// Match normal live-run shutdown for caller cancellation. Deferred
		// cleanup still joins capture owners, and the terminal-error defer
		// returns any real first fault raised before or during that cleanup.
		return nil
	}
	// Create and start connection manager (handles initial connect and reconnections)
	h.connectionManager = connection.New(
		connection.Config{
			HasTerminalFault:               h.hasTerminalFault,
			HasSourceFault:                 h.hasFiniteSourceFault,
			CaptureActivated:               h.captureReadyForStatus,
			CaptureCompleted:               h.finiteCaptureCompleted.Load,
			PacketPassRetryTimeout:         h.config.SendTimeout,
			RetainedOutputOnly:             recoveringPackets,
			BestEffortReplayIdentity:       h.bestEffortReplayOffer(),
			PreserveFragmentOriginals:      h.config.PreserveFragmentOriginals && h.captureManager.IsOffline() || h.packetSpool != nil && h.packetSpool.FragmentOriginalsVersion() != 0,
			PreserveTCPOriginals:           h.PreserveTCPOriginals() || h.packetSpool != nil && h.packetSpool.OfflineTCPOriginalsVersion() != 0,
			PreserveFragmentedTCPOriginals: h.PreserveFragmentedTCPOriginals() || h.packetSpool != nil && h.packetSpool.OfflineTCPOriginalsVersion() == packetwire.OfflineTCPFragmentOriginalsVersion,
			PreserveLiveTCPOriginals:       liveTCPContract,
			PreserveLiveFragmentOriginals:  liveFragmentContract,
			PacketPassRetryAllowed: func() bool {
				if h.packetSpool == nil {
					return false
				}
				s := h.packetSpool.Status()
				return s.RetirementRequested && !s.Closed && !s.DurabilityUncertain
			},
			CaptureAuthorityAllowed: func(now time.Time) bool {
				return h.filterManager.CaptureAuthorityStatus(now).Allowed
			},
			OnTerminalError:     h.failTerminal,
			APIKey:              h.config.APIKey,
			OpenPacketStream:    h.reliablePacketStreamFactory(),
			PreparePacketAccess: h.packetAccessFactory(),
			PacketAccessReady:   h.packetAccessPreparation(),
			OpenMediaRules:      h.openMediaRules,
			InventoryEnabled:    h.config.EventAnalysis.Inventory.Enabled,
			DNSNoticesEnabled:   h.config.EventAnalysis.EffectiveDNS().DetectTunneling,
			IncludeHTTPHeaders:  h.config.IncludeHTTPHeaders,
			SSHEnabled:          h.config.EventAnalysis.EffectiveSSH().Enabled,
			RequiredEventKinds:  protoadapter.RequiredDNSNoticeKinds(nil, h.config.EventAnalysis.EffectiveDNS().DetectTunneling),
			ProcessorAddr:       "", // Processors is the normalized source of truth.
			Processors:          append([]failover.Endpoint(nil), h.config.Processors...),
			Failover:            h.config.Failover,
			OnEndpoint: func(ctx context.Context, endpoint failover.Endpoint) error {
				if recoveringPackets {
					return nil
				}
				// An attempted route does not replace the authenticated media
				// session. Existing signed offline rules retain their bounded
				// deadlines; openMediaRules invalidates them during new control
				// setup and pins the replacement to its verified issuer.
				return h.captureManager.PrepareProcessor(ctx, endpoint, h.filterManager.GetFilters())
			},
			HunterID:              h.config.HunterID,
			Interfaces:            h.config.Interfaces,
			BufferSize:            h.config.BufferSize,
			BatchSize:             h.config.BatchSize,
			BatchTimeout:          h.config.BatchTimeout,
			SlowInterval:          h.config.SlowInterval,
			VoIPMode:              h.config.VoIPMode,
			SupportedFilterTypes:  h.config.SupportedFilterTypes,
			RADIUSIngress:         radiusIngress,
			HTTPSelection:         h.hasConcreteHTTPSelection() || blockedPackets && h.config.HTTPPacketProcessorFactory != nil,
			TLSEnabled:            h.config.TLSEnabled,
			TLSCertFile:           h.config.TLSCertFile,
			TLSKeyFile:            h.config.TLSKeyFile,
			TLSCAFile:             h.config.TLSCAFile,
			TLSSkipVerify:         h.config.TLSSkipVerify,
			TLSServerNameOverride: h.config.TLSServerNameOverride,
			MaxReconnectAttempts:  0, // 0 = infinite
			ForwardMode:           h.config.ForwardMode, EventFallbackToPackets: h.config.EventFallbackToPackets,
			EventSpoolMaxBytes: h.config.EventSpoolMaxBytes, EventSpoolMaxAge: h.config.EventSpoolMaxAge,
			PrepareEventAccess: h.prepareEventAccess,
		},
		h.statsCollector,
		h.filterManager,
		h.captureManager,
		h, // ForwardingManagerFactory interface
		h.handleFlowControl,
	)
	if state := h.shutdown.Load(); state != nil {
		state.route.Store(h.connectionManager)
		if state.coordinator.Stopped() {
			h.connectionManager.BeginDrain()
		}
	}
	h.connectionManager.SetEventForwarder(h.eventForwarder)
	h.statsCollector.SetProcessorSelectionProvider(func() *management.ProcessorSelectionStatus {
		status := h.connectionManager.Status()
		addresses := make([]string, len(status.Candidates))
		for i, endpoint := range status.Candidates {
			addresses[i] = endpoint.Address
		}
		var lastConnected int64
		if !status.LastConnected.IsZero() {
			lastConnected = status.LastConnected.UnixNano()
		}
		return &management.ProcessorSelectionStatus{
			Candidates: addresses, ActiveEndpoint: status.ActiveEndpoint, AttemptEndpoint: status.AttemptEndpoint,
			State: status.State, Reason: status.Reason, LastConnectedNs: lastConnected,
			FailoverCount: status.Failovers, FailoverCountSaturated: &status.FailoverCountSaturated,
		}
	})
	h.finalControl.Store(&finalControlOwner{control: h.connectionManager})
	if h.hasTerminalFault() {
		h.connectionManager.FreezeForFinalStatus()
	}
	h.connectionManager.StartWithSourceContext(controlCtx, h.ctx, &controlWG)
	if recoveringPackets {
		mode, err := h.connectionManager.WaitAcceptedMode(h.ctx)
		if err != nil {
			return h.startError(fmt.Errorf("wait for recovered packet output route: %w", err))
		}
		if mode != management.ForwardingMode_FORWARDING_MODE_PACKETS {
			return h.startError(errors.New("recovered packet output requires packet forwarding mode"))
		}
		status := h.packetSpool.Status()
		if err := h.waitReliablePacketRetirement(h.ctx, status.LastSequence); err != nil {
			return fmt.Errorf("finish recovered packet output: %w", err)
		}
		logger.Info("Recovered packet output retirement completed; capture input was not started", "hunter_id", h.config.HunterID)
		publication, cancel := context.WithTimeout(h.ctx, h.config.SendTimeout)
		defer cancel()
		if err := h.connectionManager.PublishHeartbeat(publication); err != nil {
			return fmt.Errorf("publish recovered packet output status: %w", err)
		}
		return nil
	}

	if blockedPackets && !recoveringPackets {
		select {
		case <-h.shutdown.Load().coordinator.StopRequested():
			h.drainAcceptedWork()
			return nil
		case <-h.ctx.Done():
			if h.captureManager.IsOffline() {
				return h.ctx.Err()
			}
			return nil
		case <-h.packetProductionReady:
		}
		if !h.captureManager.IsOffline() {
			if _, err := h.connectionManager.WaitAcceptedMode(h.ctx); err != nil {
				if onlyCancellation(err) {
					return nil
				}
				return h.startError(fmt.Errorf("wait for authenticated raw capture setup: %w", err))
			}
		}
	}

	if !captureStarted {
		if h.captureManager.IsOffline() {
			// Readiness is published only after the registered processor's
			// initial policy and packet ingress admission have committed.
			mode, err := h.connectionManager.WaitAcceptedMode(h.ctx)
			if err != nil {
				return h.startError(fmt.Errorf("wait for finite capture policy: %w", err))
			}
			expected := management.ForwardingMode_FORWARDING_MODE_PACKETS
			if h.config.ForwardMode == "events" {
				expected = management.ForwardingMode_FORWARDING_MODE_EVENTS
			}
			if mode != expected {
				return h.startError(errors.New("finite capture forwarding mode differs from configured mode"))
			}
		} else {
			if waitForLivePacketReadiness {
				ready, cancel := context.WithCancel(h.ctx)
				stop := context.AfterFunc(ctx, cancel)
				mode, err := h.connectionManager.WaitAcceptedMode(ready)
				stop()
				cancel()
				if ctx.Err() != nil && onlyCancellation(err) {
					h.drainAcceptedWork()
					return nil
				}
				if err != nil {
					return h.startError(fmt.Errorf("wait for live original packet readiness: %w", err))
				}
				if mode != management.ForwardingMode_FORWARDING_MODE_PACKETS {
					return h.startError(errors.New("preserving live packet originals requires negotiated packet forwarding mode"))
				}
			}
			select {
			case <-h.shutdown.Load().coordinator.StopRequested():
				h.drainAcceptedWork()
				return nil
			case <-h.ctx.Done():
				h.captureManager.StopAdmission()
				h.wg.Wait()
				return h.ctx.Err()
			case <-h.filterManager.SharedReady():
			}
		}
		if err := h.startCaptureAfterPolicy(); err != nil {
			if !h.captureManager.IsOffline() && h.shutdown.Load().coordinator.Stopped() && onlyCancellation(err) {
				// Stop can fence a live source while its handles are opening.
				// Settle accepted output before waiting for the run workers.
				h.drainAcceptedWork()
				return nil
			}
			failure := fmt.Errorf("start capture after shared policy: %w", err)
			h.failPolicyBoundary(failure)
			h.captureManager.StopAdmission()
			h.wg.Wait()
			return failure
		}
	}
	if h.eventRuntime != nil {
		h.eventAnalysisDone = make(chan struct{})
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			defer close(h.eventAnalysisDone)
			mode, err := h.initialEventAnalysisMode()
			if err != nil {
				h.failPolicyBoundary(fmt.Errorf("wait for event forwarding mode: %w", err))
				return
			}
			if mode == management.ForwardingMode_FORWARDING_MODE_EVENTS {
				h.eventAnalysisStarted.Store(true)
				h.analyzeEvents()
			}
		}()
	} else if h.eventForwarder != nil {
		h.eventAnalysisDone = make(chan struct{})
		// Recovery of a committed final sequence starts forwarding-only. Consume
		// the current connection's negotiated mode, drain that final record, then
		// rotate the exhausted identity before enabling analysis again.
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			defer close(h.eventAnalysisDone)
			mode, err := h.initialEventAnalysisMode()
			if err != nil {
				h.failPolicyBoundary(fmt.Errorf("wait for recovered event forwarding mode: %w", err))
				return
			}
			if mode == management.ForwardingMode_FORWARDING_MODE_EVENTS {
				h.resumeEventsAfterExhaustedDrain(h.eventLastBatch)
			}
		}()
	}

	logger.Info("Hunter started successfully", "hunter_id", h.config.HunterID)
	if h.captureManager.IsOffline() {
		return h.completeFiniteCapture(h.ctx)
	}

	// A stop request fences input before canceling accepted analysis/output.
	select {
	case <-h.shutdown.Load().coordinator.StopRequested():
		h.drainAcceptedWork()
	case <-h.ctx.Done():
	}
	h.beginShutdownCleanup()
	h.captureManager.StopAdmission()

	// Wait for goroutines
	h.wg.Wait()

	logger.Info("Hunter stopped", "hunter_id", h.config.HunterID)
	return nil
}

func (h *Hunter) resumeEventsAfterExhaustedDrain(lastBatch uint64) {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		status := h.eventSpool.Status()
		if err := exhaustedRecoveryStatusError(status); err != nil {
			h.failTerminal(fmt.Errorf("recover exhausted event producer: %w", err))
			logger.Error("Exhausted event producer cannot continue durable recovery", "error", err)
			return
		}
		if !h.eventSpool.HasPending() {
			break
		}
		if status.PendingLosses > 0 && lastBatch != ^uint64(0) {
			result, err := h.eventForwarder.FlushPendingLosses(lastBatch+1, 1)
			if recoveryErr := exhaustedRecoveryPublicationError(result, err); recoveryErr != nil {
				h.failTerminal(fmt.Errorf("publish recovered terminal event losses: %w", recoveryErr))
				logger.Error("Failed to publish recovered terminal event losses", "error", recoveryErr)
				return
			}
			if result.Stored {
				lastBatch++
				if err != nil {
					logger.Warn("Event spool cleanup deferred after recovered terminal loss publication", "error", err, "logical_commit", true)
				}
				continue
			}
		}
		if status.PendingRecords == 0 && status.PendingLosses > 0 {
			h.failTerminal(errEventLossSequenceExhausted)
			logger.Error("Exhausted event producer drained its final carrier but exact pending loss coverage cannot be assigned another batch sequence", "pending_loss_records", status.PendingLosses)
			return
		}
		select {
		case <-h.ctx.Done():
			return
		case <-ticker.C:
		}
	}
	h.eventMu.Lock()
	if state := h.shutdown.Load(); state != nil && state.coordinator.Stopped() {
		h.eventMu.Unlock()
		return
	}
	producer, err := events.NewLiveProducer(h.config.HunterID)
	if err == nil {
		err = h.eventSpool.ResetSession(h.eventSessionPolicy(producer.SessionID()))
	}
	var forwarder *eventforwarding.Client
	var dispatcher *events.Dispatcher
	var runtime *eventanalysis.Runtime
	if err == nil {
		forwarder, dispatcher, runtime, err = h.newEventPipeline(h.eventSpool, producer, 1)
	}
	if err != nil {
		h.eventMu.Unlock()
		h.failTerminal(fmt.Errorf("rotate exhausted event producer: %w", err))
		logger.Error("Failed to rotate exhausted event producer after draining final batch", "error", err)
		return
	}
	h.eventForwarder, h.eventDispatcher, h.eventRuntime = forwarder, dispatcher, runtime
	h.connectionManager.SetEventForwarder(forwarder)
	h.connectionManager.MarkDisconnected()
	h.eventMu.Unlock()
	mode, err := h.connectionManager.WaitAcceptedMode(h.ctx)
	if err == nil && mode == management.ForwardingMode_FORWARDING_MODE_EVENTS {
		h.eventAnalysisStarted.Store(true)
		h.analyzeEvents()
	}
}

func exhaustedRecoveryStatusError(status eventspool.Status) error {
	if status.DurabilityUncertain {
		return eventspool.ErrDurabilityUncertain
	}
	if status.CheckpointRequired {
		return eventspool.ErrCheckpointRequired
	}
	return nil
}

func exhaustedRecoveryPublicationError(result eventspool.EnqueueResult, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, eventspool.ErrDurabilityUncertain) {
		return err
	}
	var cleanupErr *eventspool.CleanupError
	if result.Stored && errors.As(err, &cleanupErr) {
		return nil
	}
	return err
}

// Sample from the current owner under the collector's observation lock. Heartbeat,
// batch, maintenance and retirement all advance the same cumulative counts.
func (h *Hunter) observeCaptureQueue() {
	if h.statsCollector != nil && h.captureManager != nil {
		h.statsCollector.ObserveCaptureBuffer(h.captureManager.GetPacketBuffer)
	}
}

// Join readers after the periodic sampler has stopped, then capture the final
// tail, including a run that ended before its first maintenance tick.
func (h *Hunter) joinCaptureAndSampleLosses() {
	if err := h.captureManager.Quiesce(context.Background()); err != nil {
		h.failTerminal(fmt.Errorf("join hunter capture ownership: %w", err))
		logger.Error("Join hunter capture ownership", "error", err)
	}
	h.observeCaptureQueue()
}

func (h *Hunter) initializeEventForwarding() error {
	h.eventMu.Lock()
	defer h.eventMu.Unlock()
	spool, err := eventspool.Open(eventspool.Config{Directory: h.config.EventSpoolDir, MaxBytes: h.config.EventSpoolMaxBytes, MaxAge: h.config.EventSpoolMaxAge, Policy: eventspool.ExhaustionPolicy(h.config.EventSpoolExhaustionPolicy), DestinationID: h.config.EventDestination.DestinationID, AuthoritySPKIFingerprint: h.config.EventDestination.AuthoritySPKIFingerprint})
	if err != nil {
		return fmt.Errorf("initialize hunter event spool: %w", err)
	}
	initialized := false
	defer func() {
		if !initialized {
			if closeErr := spool.Close(); closeErr != nil {
				logger.Error("Failed to close hunter event spool after initialization error", "error", closeErr)
			}
		}
	}()
	source, session, lastEvent, lastBatch, err := spool.RecoveryState()
	if err != nil {
		return err
	}
	policy := h.eventSessionPolicy(session)
	if session != "" {
		if source != h.config.HunterID {
			return fmt.Errorf("event spool belongs to node %q, configured node is %q", source, h.config.HunterID)
		}
		recovered, ok := spool.SessionPolicy()
		// An absent analysis fingerprint has unknown historical semantics. It
		// cannot authorize resuming the current analyzer under the old producer.
		if !ok || recovered != policy {
			// Binding the new identity below rejects pending records atomically.
			// Once drained, changed semantics must not reuse the old event IDs.
			session, lastEvent, lastBatch = "", 0, 0
			policy = h.eventSessionPolicy("")
		}
	}
	var producer *events.Producer
	if session == "" {
		producer, err = events.NewLiveProducer(h.config.HunterID)
	} else {
		if lastEvent == ^uint64(0) || lastBatch == ^uint64(0) {
			if err := spool.BindSessionPolicy(policy); err != nil {
				return err
			}
			if err := h.initializeEventDestinationAccess(spool); err != nil {
				return err
			}
			forwarder, forwardErr := h.newEventForwarder(spool, session)
			if forwardErr != nil {
				return forwardErr
			}
			// The exhausted session cannot admit another event or batch, but its
			// committed records must remain drainable after restart. Pending loss
			// carriers are staged as ACKs free capacity, then the session rotates.
			h.eventSpool, h.eventForwarder, h.eventLastBatch = spool, forwarder, lastBatch
			initialized = true
			return nil
		}
		producer, err = events.ResumeLiveProducer(source, session, lastEvent)
	}
	if err != nil {
		return err
	}
	policy.ProducerSessionID = producer.SessionID()
	if err := spool.BindSessionPolicy(policy); err != nil {
		return err
	}
	if err := h.initializeEventDestinationAccess(spool); err != nil {
		return err
	}
	h.eventSpool = spool
	forwarder, dispatcher, runtime, err := h.newEventPipeline(spool, producer, lastBatch+1)
	if err != nil {
		return err
	}
	h.eventForwarder, h.eventDispatcher, h.eventRuntime = forwarder, dispatcher, runtime
	initialized = true
	return nil
}

func (h *Hunter) eventSessionPolicy(sessionID string) eventspool.SessionPolicy {
	deliveryProfile := h.config.EventDeliveryProfile
	if deliveryProfile == "" {
		deliveryProfile = "reliable"
	}
	analysis := eventconfig.Default()
	if h.config.EventAnalysis != nil {
		analysis = h.config.EventAnalysis.Clone()
	}
	base := analysis.Fingerprint()
	dns := analysis.EffectiveDNS()
	// Only the DNS and TLS analyzers categorically exclude DHCP/NTP.
	datagramAssociations := h.config.DNSEvents == nil && h.config.TLSEvents == nil
	if !h.IsOfflineCapture() {
		if h.config.TLSEvents == nil && h.config.SMTPEvents == nil && (dns.QueryCorrelation != nil || dns.DetectTunneling) {
			base = "native-live-dns-expiry-v1:" + base
		}
		// Inventory precedes completed-message selection in every profile.
		if analysis.Inventory.Enabled || datagramAssociations {
			base = "native-live-network-expiry-v1:" + base
		}
		esp := h.config.ESPConfig
		if (esp != nil && esp.Enabled) || (esp == nil && capture.ESPDecapEnabled()) {
			base = "native-live-esp-context-v1:" + base
		}
	} else {
		base = eventconfig.ReplayActivityRevision + ":" + base
	}
	base = h.voipEventAnalysisFingerprint(h.smtpEventAnalysisFingerprint(h.tlsEventAnalysisFingerprint(h.dnsEventAnalysisFingerprint(h.eventAnalysisFingerprint(base)))))
	policy := eventspool.SessionPolicy{
		AnalysisFingerprint: h.radiusEventAnalysisFingerprint(base),
		Version:             1, SourceNodeID: h.config.HunterID, ProducerSessionID: sessionID,
		DeliveryProfile: deliveryProfile, IncludeHTTPHeaders: h.config.IncludeHTTPHeaders, SemanticRevision: 1,
	}
	if h.config.EventDestination != (eventdest.Binding{}) {
		policy.Version = 2
		policy.DestinationID = h.config.EventDestination.DestinationID
		policy.AuthoritySPKIFingerprint = h.config.EventDestination.AuthoritySPKIFingerprint
	}
	return policy
}

func (h *Hunter) newEventPipeline(spool *eventspool.Spool, producer *events.Producer, firstBatch uint64) (*eventforwarding.Client, *events.Dispatcher, *eventanalysis.Runtime, error) {
	forwarder, err := h.newEventForwarder(spool, producer.SessionID())
	if err != nil {
		return nil, nil, nil, err
	}
	sink, err := eventforwarding.NewSink(forwarder, firstBatch, 1)
	if err != nil {
		return nil, nil, nil, err
	}
	destinationProducer, err := newEventDestinationProducer(spool, producer, h.shutdownEventPublicationAllowed)
	if err != nil {
		return nil, nil, nil, err
	}
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 1024, SinkQueueSize: 1024, DropPolicy: events.DropNew, Producer: destinationProducer, OnTerminalError: h.failTerminal})
	if err != nil {
		return nil, nil, nil, err
	}
	if err = dispatcher.Register(sink); err != nil {
		return nil, nil, nil, err
	}
	runtimeConfig := eventanalysis.Config{OnCountersSaturated: h.statsCollector.MarkCountersSaturated, OnRetentionCountersSaturated: h.statsCollector.MarkCountersSaturated, OnAssociationCountersSaturated: h.statsCollector.MarkCountersSaturated, Policy: h.config.EventAnalysis, DetectorNodeID: h.config.HunterID, AnalysisEpoch: producer.SessionID(), Dispatcher: dispatcher, LiveExpiry: !h.IsOfflineCapture(), IncludeHTTPHeaders: h.config.IncludeHTTPHeaders}
	runtimeConfig.NativeLiveTCPRetention = runtimeConfig.LiveExpiry
	if runtimeConfig.LiveExpiry && h.packetStartupClock != nil {
		runtimeConfig.LiveExpiryNow = h.packetStartupClock.Now
	}
	if h.config.HTTPEvents != nil {
		runtimeConfig.HTTP = h.config.HTTPEvents.parserConfig(h.httpEventSelector)
		runtimeConfig.MaxReassemblyStreams = h.config.HTTPEvents.MaxSessions
	}
	if h.config.DNSEvents != nil {
		runtimeConfig.DNS = h.config.DNSEvents.parserConfig(h.dnsEventSelector)
		runtimeConfig.MaxReassemblyStreams = h.config.DNSEvents.MaxSessions
	}
	if h.config.SMTPEvents != nil {
		runtimeConfig.SMTP = h.config.SMTPEvents.parserConfig(h.smtpEventSelector)
	}
	if h.config.TLSEvents != nil {
		runtimeConfig.TLS = h.config.TLSEvents.parserConfig(h.tlsEventSelector)
	}
	runtime, err := eventanalysis.New(runtimeConfig)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := dispatcher.Start(h.ctx); err != nil {
		runtime.Close()
		return nil, nil, nil, err
	}
	return forwarder, dispatcher, runtime, nil
}

func (h *Hunter) newEventForwarder(spool *eventspool.Spool, sessionID string) (*eventforwarding.Client, error) {
	profile := eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE
	if h.config.EventDeliveryProfile == "memory_only" {
		profile = eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY
	}
	return eventforwarding.New(eventforwarding.Config{SendAllowed: h.shutdownPublicationAllowed, SlowInterval: h.config.SlowInterval, Destination: h.config.EventDestination, SourceNodeID: h.config.HunterID, ProducerSessionID: sessionID, EventAPIMajor: 1, SemanticProfileRevision: 1, EventKinds: protoadapter.SupportedKinds(h.config.EventAnalysis != nil && h.config.EventAnalysis.Inventory.Enabled), Profile: profile, OnLoss: func(kind eventsv1.LossKind, count uint64) {
		switch kind {
		case eventsv1.LossKind_LOSS_KIND_TRANSPORT:
			h.statsCollector.IncrementTransportLoss(count)
		case eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT:
			h.statsCollector.IncrementUnsupportedKindLoss(count)
		}
	}}, spool)
}

func (h *Hunter) analyzeEvents() {
	if h.IsOfflineCapture() {
		defer h.finiteEventConsumerFinisher()()
		if h.usingVoIPEventSink() {
			if owner, ok := h.packetProcessor.(finiteVoIPEventPublisher); ok {
				owner.SetFinitePublication(true)
			}
		}
	}
	h.eventAnalysisStarted.Store(true)
	for {
		select {
		case <-h.ctx.Done():
			return
		case info, ok := <-h.captureManager.GetPacketBuffer().Receive():
			if !ok {
				if !h.IsOfflineCapture() {
					h.finishEventObservation()
				}
				return
			}
			if info.RunDrainBarrier() {
				continue
			}
			h.analyzeEventPacket(info)
			info.ReleaseForwardingPayload()
		}
	}
}

// RequiresInitialPolicyBoundary keeps cached event authority on startup's
// source-owned publication boundary until its actual event analysis consumer
// exists. Configured packet fallback has no event consumer and continues using
// this hook, which selects its actual raw producer and signed policy token.
func (h *Hunter) RequiresInitialPolicyBoundary() bool {
	return h.config.ForwardMode == "events" && !h.eventAnalysisStarted.Load()
}

// ApplyApplicationPolicyChange preserves capture only when the filter manager
// has proved the effective capture restriction unchanged. Event publication
// retains its strict producer-session/replay boundary and capture restart.
func (h *Hunter) ApplyApplicationPolicyChange(hotReload, restartCapture, startReplay func() error) error {
	if err := h.guardShutdownPolicy(); err != nil {
		return err
	}
	hotReload = h.fencePublishedPolicyFailure(hotReload)
	if h.captureManager != nil && h.captureManager.IsOffline() {
		return h.ApplyPolicyChangeWithHistoricalReplay(restartCapture, startReplay)
	}
	continuity, qualified := h.packetProcessor.(forwarding.SelectionPolicyContinuity)
	if h.config.ForwardMode == "events" || h.config.LearnedRuntime != nil || h.mediaRules != nil || h.config.RADIUSOnly || h.config.RADIUSMatcher != nil || !qualified || !continuity.PreservesSelectionLifetimes() {
		return h.ApplyPolicyChangeWithHistoricalReplay(restartCapture, startReplay)
	}
	return h.withPolicyProducer(func(parent context.Context, producer *forwarding.Manager) error {
		publish := func() error { return producer.ApplySelectionPolicy(hotReload) }
		if h.captureManager == nil {
			return publish()
		}
		buffer := h.captureManager.GetPacketBuffer()
		if buffer == nil {
			return publish()
		}
		ctx, cancel := h.rawPolicyBoundaryContext(parent)
		defer cancel()
		return buffer.WithDrainedInputs(ctx, publish)
	}, hotReload)
}

// ApplyPolicyChange creates a strict analysis-authority boundary around an
// effective live filter change. Old-session state is flushed and acknowledged
// before the new policy becomes visible, so one producer session never spans
// two filtering policies.
func (h *Hunter) ApplyPolicyChange(apply func() error) error {
	return h.ApplyPolicyChangeWithHistoricalReplay(apply, nil)
}

// ApplyInitialPolicyChange separates first application authority from a later
// event-session replacement. The source owner handles no-consumer cleanup;
// existing raw consumers finish old-policy work before publication instead.
func (h *Hunter) ApplyInitialPolicyChange(noConsumer, consumerDrained func() error) error {
	var encoded []byte
	if h.filterManager != nil {
		encoded = h.filterManager.EffectiveCapturePolicy()
	}
	return h.ApplyInitialCaptureSnapshot(encoded, noConsumer, consumerDrained)
}

// ApplyInitialCaptureSnapshot uses the actual raw producer when one exists,
// including packet fallback from configured event mode. Before the event
// analyzer starts, noConsumer publishes without closing its runtime or rotating
// historical spool custody. Neither callback may start an unfiltered receiver.
func (h *Hunter) ApplyInitialCaptureSnapshot(encoded []byte, noConsumer, consumerDrained func() error) error {
	if err := h.guardShutdownPolicy(); err != nil {
		return err
	}
	if noConsumer == nil || consumerDrained == nil {
		return errors.New("initial policy publication requires both source callbacks")
	}
	if h.captureManager != nil && h.captureManager.IsOffline() {
		h.finitePolicyMu.Lock()
		defer h.finitePolicyMu.Unlock()
		if err := h.refuseFinitePolicyReplacement(); err != nil {
			return err
		}
	}
	encoded = append([]byte(nil), encoded...)
	noConsumer = h.fencePublishedPolicyFailure(noConsumer)
	consumerDrained = h.fencePublishedPolicyFailure(consumerDrained)
	apply := func(ctx context.Context, producer *forwarding.Manager) error {
		if err := h.guardShutdownPolicy(); err != nil {
			return err
		}
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if producer == nil {
			// First event modeReady follows this initial commit; Start launches
			// analyzeEvents only after that readiness, so no analyzer races this
			// source-owned cleanup and no event runtime/session rotation is needed.
			// The source callback reserves sole queue ownership and discards its
			// exact prepolicy contents. Normal replacement's nil-route refusal
			// remains stricter because it cannot make that initial-only promise.
			return noConsumer()
		}
		if err := h.drainRawPolicySource(ctx); err != nil {
			return err
		}
		return producer.ApplyCapturePolicy(encoded, consumerDrained)
	}
	if producer := h.reliablePacketProducer(); producer != nil {
		return apply(h.ctx, producer)
	}
	if h.connectionManager != nil {
		_, err := h.connectionManager.WithForwardingManager(apply)
		return err
	}
	return apply(h.ctx, nil)
}

// ApplyPolicyChangeWithHistoricalReplay releases only the fenced old producer's
// accepted stream. New production stays behind eventMu and policy publication;
// historical custody must drain before this producer identity can be rotated.
func (h *Hunter) ApplyPolicyChangeWithHistoricalReplay(apply func() error, startReplay func() error) error {
	if err := h.guardShutdownPolicy(); err != nil {
		return err
	}
	if apply == nil {
		return nil
	}
	apply = h.fencePublishedPolicyFailure(apply)
	if h.captureManager != nil && h.captureManager.IsOffline() {
		h.finitePolicyMu.Lock()
		defer h.finitePolicyMu.Unlock()
		if err := h.refuseFinitePolicyReplacement(); err != nil {
			return err
		}
		var err error
		err = h.withPolicyProducer(func(_ context.Context, producer *forwarding.Manager) error {
			return producer.ApplyCapturePolicy(h.filterManager.EffectiveCapturePolicy(), apply)
		}, apply)
		if err != nil {
			h.failPolicyBoundary(err)
		}
		return err
	}
	if h.config.ForwardMode != "events" {
		return h.withPolicyProducer(func(ctx context.Context, producer *forwarding.Manager) error {
			if err := h.drainRawPolicySource(ctx); err != nil {
				return err
			}
			return producer.ApplyCapturePolicy(h.filterManager.EffectiveCapturePolicy(), apply)
		}, apply)
	}
	h.eventMu.RLock()
	runtimeReady := h.eventRuntime != nil
	drainingExhaustedSession := !runtimeReady && h.eventForwarder != nil
	h.eventMu.RUnlock()
	if drainingExhaustedSession {
		return errors.New("apply event policy change: exhausted producer session is still draining; retry after session rotation")
	}
	if !runtimeReady {
		return apply()
	}
	boundaryCtx, boundaryCancel := context.WithTimeout(h.ctx, 30*time.Second)
	defer boundaryCancel()
	if err := h.captureManager.Quiesce(boundaryCtx); err != nil {
		failure := fmt.Errorf("quiesce capture before policy change: %w", err)
		h.failPolicyBoundary(failure)
		return failure
	}
	if buffer := h.captureManager.GetPacketBuffer(); buffer != nil {
		if err := buffer.Drain(boundaryCtx); err != nil {
			failure := fmt.Errorf("drain captured packets before policy change: %w", err)
			h.failPolicyBoundary(failure)
			return failure
		}
	}
	if h.RetainLiveVoIPEventTCPOriginals() {
		parser, ok := h.packetProcessor.(interface{ DrainTCP(context.Context) error })
		if !ok {
			failure := errors.New("live TCP VoIP event capture requires an owned parser drain")
			h.failPolicyBoundary(failure)
			return failure
		}
		if err := parser.DrainTCP(boundaryCtx); err != nil {
			failure := fmt.Errorf("drain TCP VoIP parsing before event policy change: %w", err)
			h.failPolicyBoundary(failure)
			return failure
		}
	}
	// The capture marker joins source reads and synchronous admission. Join
	// parser and SIP sinks while their callbacks can still enter the old session.
	if sink, ok := h.packetProcessor.(interface{ DrainSIP(context.Context) error }); h.config.VoIPMode && ok {
		if err := sink.DrainSIP(boundaryCtx); err != nil {
			failure := fmt.Errorf("drain VoIP signalling before event policy change: %w", err)
			h.failPolicyBoundary(failure)
			return failure
		}
	}
	h.eventMu.Lock()
	defer h.eventMu.Unlock()
	if err := h.guardShutdownPolicy(); err != nil {
		return err
	}
	h.eventRuntime.Close()
	drainCtx := boundaryCtx
	if err := h.eventDispatcher.Close(drainCtx); err != nil {
		failure := fmt.Errorf("flush event session before policy change: %w", err)
		h.failPolicyBoundary(failure)
		return failure
	}
	h.sampleEventQueueLossesLocked(h.eventDispatcher)
	if startReplay != nil && h.eventSpool.HasPending() {
		if err := h.guardShutdownPolicy(); err != nil {
			return err
		}
		if err := startReplay(); err != nil {
			failure := fmt.Errorf("start fenced historical event replay: %w", err)
			h.failPolicyBoundary(failure)
			return failure
		}
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for h.eventSpool.HasPending() {
		select {
		case <-drainCtx.Done():
			failure := fmt.Errorf("drain event spool before policy change: %w", drainCtx.Err())
			h.failPolicyBoundary(failure)
			return failure
		case <-ticker.C:
		}
	}
	if err := h.guardShutdownPolicy(); err != nil {
		return err
	}
	producer, err := events.NewLiveProducer(h.config.HunterID)
	if err != nil {
		h.failTerminal(err)
		return err
	}
	if err := h.eventSpool.ResetSession(h.eventSessionPolicy(producer.SessionID())); err != nil {
		h.failTerminal(err)
		return err
	}
	forwarder, dispatcher, runtime, err := h.newEventPipeline(h.eventSpool, producer, 1)
	if err != nil {
		h.failPolicyBoundary(err)
		return err
	}
	if err := apply(); err != nil {
		h.failPolicyBoundary(err)
		runtime.Close()
		if closeErr := dispatcher.Close(context.Background()); closeErr != nil {
			h.failTerminal(fmt.Errorf("close uninstalled event pipeline: %w", closeErr))
			logger.Error("Close uninstalled event pipeline after policy failure", "error", closeErr)
		}
		return err
	}
	h.eventForwarder, h.eventDispatcher, h.eventRuntime = forwarder, dispatcher, runtime
	if h.connectionManager != nil {
		h.connectionManager.SetEventForwarder(forwarder)
		h.connectionManager.MarkDisconnected()
	}
	return nil
}

// fencePublishedPolicyFailure runs inside the producer boundary, so a published
// but unusable policy cancels production before the producer gate is released.
func (h *Hunter) fencePublishedPolicyFailure(apply func() error) func() error {
	if apply == nil {
		return nil
	}
	return func() error {
		if err := h.guardShutdownPolicy(); err != nil {
			return err
		}
		err := apply()
		if sharedfilter.IsPolicyPublished(err) {
			if state := h.shutdown.Load(); state != nil {
				state.authorityRevoked.Store(true)
			}
			h.failTerminal(err)
			return err
		}
		if err != nil && onlyCancellation(err) {
			if stopped := h.guardShutdownPolicy(); stopped != nil {
				return errors.Join(err, stopped)
			}
		}
		return err
	}
}

// drainRawPolicySource must run before acquiring the producer processing lock:
// the consumer needs that lock to finish the predecessors of the drain marker.
func (h *Hunter) drainRawPolicySource(parent context.Context) error {
	if h.captureManager == nil {
		return nil
	}
	ctx, cancel := h.rawPolicyBoundaryContext(parent)
	defer cancel()
	if err := h.captureManager.Quiesce(ctx); err != nil {
		h.failPolicyBoundary(err)
		return err
	}
	if buffer := h.captureManager.GetPacketBuffer(); buffer != nil {
		if err := buffer.Drain(ctx); err != nil {
			h.failPolicyBoundary(err)
			return err
		}
	}
	return nil
}

func (h *Hunter) rawPolicyBoundaryContext(parent context.Context) (context.Context, context.CancelFunc) {
	timeout := h.config.Failover.AttemptTimeout
	if timeout == 0 {
		timeout = 30 * time.Second // existing analysis-policy boundary bound
	}
	if parent == nil {
		parent = context.Background()
	}
	return context.WithTimeout(parent, timeout)
}

// withPolicyProducer snapshots one route owner for the entire operation. A
// retired callback cannot select or mutate the producer of a successor route.
func (h *Hunter) withPolicyProducer(operation func(context.Context, *forwarding.Manager) error, unstarted func() error) error {
	if err := h.guardShutdownPolicy(); err != nil {
		return err
	}
	if producer := h.reliablePacketProducer(); producer != nil {
		return operation(h.ctx, producer)
	}
	if h.connectionManager != nil {
		_, err := h.connectionManager.WithForwardingManager(func(ctx context.Context, producer *forwarding.Manager) error {
			if producer != nil {
				return operation(ctx, producer)
			}
			if h.captureManager != nil && h.captureManager.CaptureActive() {
				return errors.New("policy boundary requires an active packet forwarding generation")
			}
			if unstarted != nil {
				return unstarted()
			}
			return nil
		})
		return err
	}
	if unstarted == nil {
		return nil
	}
	return unstarted()
}

// CreateForwardingManager implements ForwardingManagerFactory interface
func (h *Hunter) CreateForwardingManager(connCtx context.Context, stream data.DataService_StreamPacketsClient) *forwarding.Manager {
	manager, err := h.CreateForwardingManagerChecked(connCtx, stream)
	if err != nil {
		logger.Error("Cannot construct packet forwarding manager", "error", err)
	}
	return manager
}

// CreateForwardingManagerChecked rejects invalid generations before the
// connection owner publishes them or starts capture consumption.
func (h *Hunter) CreateForwardingManagerChecked(connCtx context.Context, stream data.DataService_StreamPacketsClient) (*forwarding.Manager, error) {
	// Log queue depth on reconnection (shows buffered batches)
	queueDepth := len(h.batchQueue)
	if queueDepth > 0 {
		logger.Info("Reconnected with buffered batches",
			"queued_batches", queueDepth,
			"estimated_packets", queueDepth*h.config.BatchSize,
			"queue_capacity", h.batchQueueSize)
	}

	config := h.packetForwardingConfig()
	if h.packetSpool != nil {
		var err error
		config, err = h.reliableSenderConfig(stream)
		if err != nil {
			err = fmt.Errorf("construct reliable raw sender: %w", err)
			h.failTerminal(err)
			return nil, err
		}
	}
	if h.bestEffortReplay != nil {
		config.ExternalProducer = true
		config.FiniteReplayQueue = h.bestEffortReplay.queue
	}
	config.DeferAdmission = true
	fwdMgr, err := forwarding.NewChecked(
		config,
		h.statsCollector,
		h.captureManager,
		connCtx,
		h.batchQueue, // Pass persistent queue (survives reconnections)
	)
	if err != nil {
		err = fmt.Errorf("construct packet forwarding manager: %w", err)
		h.failTerminal(err)
		return nil, err
	}
	fwdMgr.SetStream(stream)
	h.configurePacketProcessor(fwdMgr)
	// The connection owner installs its generation-specific disconnect callback.
	return fwdMgr, nil
}

// handleFlowControl processes flow control signals from processor
// This is called by the connection manager and delegated to the forwarding manager
func (h *Hunter) handleFlowControl(ctrl *data.StreamControl) {
	if h.connectionManager != nil {
		if fwdMgr := h.connectionManager.GetForwardingManager(); fwdMgr != nil {
			fwdMgr.HandleFlowControl(ctrl)
		}
	}
}

// convertPacket converts capture.PacketInfo to the normalized pipeline format.
func (h *Hunter) convertPacket(pktInfo capture.PacketInfo) *pipeline.PacketEnvelope {
	pkt := pktInfo.Packet
	scope := pktInfo.ObservationScope
	if !scope.Available() {
		scope = capture.PacketObservationScope(pkt)
	}

	if pktInfo.SourcePath != "" || pktInfo.Provenance != nil || scope.InputFile() != "" {
		envelope := captureadapter.FromPacketInfo(pktInfo, pipeline.SourcePCAPReplay)
		envelope.Source.NodeID = h.config.HunterID
		return envelope
	}
	group := pktInfo.FragmentOriginalRecords()

	captureLen := 0
	originalLen := 0
	var packetData []byte
	timestamp := time.Now()
	hasCaptureTimestamp := false

	if pkt != nil {
		if pkt.Data() != nil {
			packetData = pkt.Data()
			captureLen = len(packetData)
		}
		if meta := pkt.Metadata(); meta != nil {
			captureLen = meta.CaptureLength
			originalLen = meta.Length
			if !meta.Timestamp.IsZero() {
				timestamp = meta.Timestamp
				hasCaptureTimestamp = true
			}
		}
	}
	captureEpoch := ""
	if group != nil {
		// Reassembled live products retain the completing record's physical
		// capture time, including an unavailable timestamp.
		_, _, complete, _, known := group.Record(group.Len() - 1)
		timestamp = time.Time{}
		if known {
			timestamp = complete.Timestamp
		}
		captureEpoch = scope.CaptureEpoch()
	} else if !hasCaptureTimestamp {
		logger.Debug("Packet has no capture timestamp; using forwarding time",
			"interface", pktInfo.Interface,
			"timestamp_source", "forwarding_fallback")
	}

	// Packet field conversions (safe: lengths are from pcap, LinkType is enum < 300)
	return &pipeline.PacketEnvelope{
		SelectionRevalidationOpaque: pktInfo.SelectionRevalidationOpaque,
		Original:                    pktInfo.OriginalRecord(),
		FragmentOriginals:           group,
		Data:                        packetData,
		CaptureTime:                 timestamp,
		CaptureLength:               captureLen,
		OriginalLength:              originalLen,
		LinkType:                    pktInfo.LinkType,
		Source: pipeline.SourceProvenance{
			Kind:                    pipeline.SourceLiveCapture,
			NodeID:                  h.config.HunterID,
			CaptureEpoch:            captureEpoch,
			InterfaceName:           pktInfo.Interface,
			ObservationScope:        scope,
			InterfaceIndex:          capture.CaptureInterfaceIndex(pkt),
			CapturePolicyGeneration: capture.CapturePolicyGeneration(pkt),
		},
		// TODO: Add metadata extraction (SIP, RTP, etc.)
	}
}

// ForwardPacketWithMetadata forwards a packet with embedded metadata to the processor
// This is used by TCP SIP handler to forward reassembled packets with extracted metadata
func (h *Hunter) ForwardPacketWithMetadata(packet gopacket.Packet, metadata *data.PacketMetadata, interfaceName string, linkType layers.LinkType) error {
	return h.ForwardPacketWithFilterProvenance(packet, metadata, interfaceName, linkType, nil, nil)
}

// ForwardPacketWithFilterProvenance forwards a packet while retaining the
// origin of each filter match for downstream LI authorization.
func (h *Hunter) ForwardPacketWithFilterProvenance(packet gopacket.Packet, metadata *data.PacketMetadata, interfaceName string, linkType layers.LinkType, directFilterIDs, inheritedFilterIDs []string) error {
	return h.ForwardPacketWithSelectionCheck(packet, metadata, interfaceName, linkType, directFilterIDs, inheritedFilterIDs, nil)
}

// ForwardPacketWithSelectionCheck keeps current source selection attached until
// the lifetime producer accepts this packet into a sealed batch.
func (h *Hunter) ForwardPacketWithSelectionCheck(packet gopacket.Packet, metadata *data.PacketMetadata, interfaceName string, linkType layers.LinkType, directFilterIDs, inheritedFilterIDs []string, selectionCurrent func() bool) error {
	return h.ForwardPacketWithCaptureSelectionProof(packet, metadata, interfaceName, linkType, directFilterIDs, inheritedFilterIDs, nil, selectionCurrent)
}

// ForwardPacketWithCaptureSelectionProof freezes signed media evidence until
// the producer validates the original capture against the installed policy.
func (h *Hunter) ForwardPacketWithCaptureSelectionProof(packet gopacket.Packet, metadata *data.PacketMetadata, interfaceName string, linkType layers.LinkType, directFilterIDs, inheritedFilterIDs []string, proof []byte, selectionCurrent func() bool) error {
	return h.ForwardPacketInfoWithCaptureSelectionProof(capture.PacketInfo{
		Packet: packet, Interface: interfaceName, LinkType: linkType,
	}, metadata, directFilterIDs, inheritedFilterIDs, proof, selectionCurrent)
}

// ForwardPacketInfoWithCaptureSelectionProof retains original file-record facts
// when asynchronous protocol processing forwards a selected capture product.
func (h *Hunter) ForwardPacketInfoWithCaptureSelectionProof(info capture.PacketInfo, metadata *data.PacketMetadata, directFilterIDs, inheritedFilterIDs []string, proof []byte, selectionCurrent func() bool) error {
	return h.forwardPacketInfoWithLocalSelection(info, metadata, directFilterIDs, inheritedFilterIDs, proof, selectionCurrent, nil)
}

func (h *Hunter) forwardPacketInfoWithLocalSelection(info capture.PacketInfo, metadata *data.PacketMetadata, directFilterIDs, inheritedFilterIDs []string, proof []byte, selectionCurrent func() bool, local *pipeline.LocalSelectionProof) error {
	return h.ForwardPacketInfoWithSelectionChecks(info, metadata, directFilterIDs, inheritedFilterIDs, proof, nil, selectionCurrent, local)
}

// ForwardPacketInfoWithSelectionChecks admits the original local association
// once, retaining continuing authority and immutable rule tokens for publication.
func (h *Hunter) ForwardPacketInfoWithSelectionChecks(info capture.PacketInfo, metadata *data.PacketMetadata, directFilterIDs, inheritedFilterIDs []string, proof []byte, association, selectionCurrent func() bool, local *pipeline.LocalSelectionProof) error {
	return h.ForwardPacketInfoWithSelectionChecksContext(nil, info, metadata, directFilterIDs, inheritedFilterIDs, proof, association, selectionCurrent, local, nil)
}

// ForwardPacketInfoWithSelectionChecksContext lets the finite VoIP owner wait
// outside the parser and policy locks with the original association and proof.
func (h *Hunter) ForwardPacketInfoWithSelectionChecksContext(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, directFilterIDs, inheritedFilterIDs []string, proof []byte, association, selectionCurrent func() bool, local *pipeline.LocalSelectionProof, release func()) error {
	return h.forwardPacketInfoWithSelectionChecks(ctx, info, metadata, directFilterIDs, inheritedFilterIDs, proof, association, selectionCurrent, local, release, nil, nil)
}

// PreserveTCPOriginals reports the immutable startup-time choice to the native
// VoIP capture owner.
func (h *Hunter) PreserveTCPOriginals() bool {
	return (h.config.PreserveTCPOriginals || h.config.PreserveFragmentedTCPOriginals) && h.IsOfflineCapture()
}

func (h *Hunter) PreserveFragmentedTCPOriginals() bool {
	return h.config.PreserveFragmentedTCPOriginals
}

func (h *Hunter) PreserveLiveTCPOriginals() bool {
	return h.config.preservesLiveTCPOriginals()
}

// ForwardLiveTCPOriginals consumes the contributor lease on every outcome.
// The queued logical message keeps its own selection checks.
func (h *Hunter) ForwardLiveTCPOriginals(info capture.PacketInfo, metadata *data.PacketMetadata, provenance packetview.LiveTCPProvenance, direct, inherited []string, proof []byte, association, selectionCurrent func() bool, local *pipeline.LocalSelectionProof, releaseOriginals func()) error {
	if h.usingVoIPEventSink() {
		if h.RetainLiveVoIPEventTCPOriginals() && releaseOriginals != nil {
			return h.forwardPacketInfoWithSelectionChecks(h.ctx, info, metadata, direct, inherited, proof, association, selectionCurrent, local, nil, releaseOriginals, &provenance)
		}
		if releaseOriginals != nil {
			releaseOriginals()
		}
		return voip.ErrDetachedPacketSelectionRejected
	}
	fragmentMembers := len(info.TCPOriginalFragmentCompletions)
	if !h.PreserveLiveTCPOriginals() || len(info.TCPOriginals) == 0 || len(info.TCPOriginals) != len(info.TCPOriginalOrdinals) ||
		fragmentMembers != 0 && (!h.PreserveFragmentedTCPOriginals() || fragmentMembers != len(info.TCPOriginals)) ||
		releaseOriginals == nil || info.Provenance != nil || local == nil || len(local.Direct) == 0 ||
		provenance.CaptureEpoch == "" || provenance.CaptureEpoch != info.ObservationScope.CaptureEpoch() {
		if releaseOriginals != nil {
			releaseOriginals()
		}
		return fmt.Errorf("live TCP SIP originals require owned live packet forwarding")
	}
	if h.captureManager == nil || !h.captureManager.LiveFragmentPolicyCurrent(provenance.PolicyGeneration) {
		releaseOriginals()
		info.TCPOriginals, info.TCPOriginalOrdinals = nil, nil
		info.TCPOriginalFragmentCompletions = nil
		return h.ForwardPacketInfoWithSelectionChecks(info, metadata, direct, inherited, proof, association, selectionCurrent, local)
	}
	return h.forwardPacketInfoWithSelectionChecks(nil, info, metadata, direct, inherited, proof, association, selectionCurrent, local, nil, releaseOriginals, &provenance)
}

// ForwardPacketInfoWithTCPOriginalsContext consumes the separate TCP frame
// and selection releases. The frames stay charged after the batch seals.
func (h *Hunter) ForwardPacketInfoWithTCPOriginalsContext(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, directFilterIDs, inheritedFilterIDs []string, proof []byte, association, selectionCurrent func() bool, local *pipeline.LocalSelectionProof, release, releaseOriginals func()) error {
	if h.usingVoIPEventSink() {
		if h.RetainFiniteVoIPEventTCPOriginals() && ctx != nil && releaseOriginals != nil {
			return h.forwardPacketInfoWithSelectionChecks(ctx, info, metadata, directFilterIDs, inheritedFilterIDs, proof, association, selectionCurrent, local, release, releaseOriginals, nil)
		}
		if release != nil {
			release()
		}
		if releaseOriginals != nil {
			releaseOriginals()
		}
		return voip.ErrDetachedPacketSelectionRejected
	}
	fragmentMembers := len(info.TCPOriginalFragmentCompletions)
	if !h.PreserveTCPOriginals() || h.bestEffortReplay == nil && h.packetSpool == nil || ctx == nil || len(info.TCPOriginals) == 0 ||
		len(info.TCPOriginals) != len(info.TCPOriginalOrdinals) || releaseOriginals == nil ||
		fragmentMembers != 0 && (!h.PreserveFragmentedTCPOriginals() || fragmentMembers != len(info.TCPOriginals)) ||
		info.Provenance == nil || !info.Provenance.Derived || local == nil || len(local.Direct) == 0 {
		if release != nil {
			release()
		}
		if releaseOriginals != nil {
			releaseOriginals()
		}
		return fmt.Errorf("TCP SIP originals require owned finite packet forwarding")
	}
	return h.forwardPacketInfoWithSelectionChecks(ctx, info, metadata, directFilterIDs, inheritedFilterIDs, proof, association, selectionCurrent, local, release, releaseOriginals, nil)
}

func (h *Hunter) forwardPacketInfoWithSelectionChecks(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, directFilterIDs, inheritedFilterIDs []string, proof []byte, association, selectionCurrent func() bool, local *pipeline.LocalSelectionProof, release, releaseOriginals func(), liveTCP *packetview.LiveTCPProvenance) error {
	releaseInput := func() {
		if release != nil {
			release()
		}
		if releaseOriginals != nil {
			releaseOriginals()
		}
	}
	if info.Packet == nil {
		releaseInput()
		return fmt.Errorf("cannot forward nil packet")
	}
	if releaseOriginals == nil && (len(info.TCPOriginals) != 0 || len(info.TCPOriginalOrdinals) != 0 || len(info.TCPOriginalFragmentCompletions) != 0) {
		releaseInput()
		return fmt.Errorf("TCP SIP originals require owned packet forwarding")
	}
	if generation := info.FragmentOriginalRecords().PhysicalPolicyGeneration(); generation != 0 &&
		(h.captureManager == nil || !h.captureManager.LiveFragmentPolicyCurrent(generation)) {
		releaseInput()
		return voip.ErrDetachedPacketSelectionRejected
	}

	if h.usingVoIPEventSink() {
		defer releaseInput()
		return h.observeSelectedVoIPEvent(ctx, info, directFilterIDs, inheritedFilterIDs, proof, association, selectionCurrent, local, liveTCP)
	}
	forwardingManager := h.packetProducerForCallback()
	if forwardingManager == nil {
		releaseInput()
		return fmt.Errorf("forwarding manager not initialized")
	}

	stages := pipeline.StageProvenance(0).With(pipeline.StageAnalyzed)
	if len(directFilterIDs) > 0 || len(inheritedFilterIDs) > 0 {
		stages = stages.With(pipeline.StageFiltered)
	}

	envelope := h.convertPacket(info)
	if liveTCP != nil {
		envelope.TCPOriginals = info.TCPOriginals
		envelope.TCPOriginalOrdinals = info.TCPOriginalOrdinals
		envelope.TCPOriginalFragmentCompletions = info.TCPOriginalFragmentCompletions
		envelope.LiveTCPProvenance = liveTCP
		envelope.Source.CaptureEpoch = liveTCP.CaptureEpoch
	}
	if local != nil && local.MultipartSMS != nil {
		group := local.MultipartSMS
		if !group.Retain() {
			releaseInput()
			return voip.ErrDetachedPacketSelectionRejected
		}
		envelope.ReleaseSIPResult = group.Release
	}
	envelope.ReleaseCaptureSelection = release
	envelope.ReleaseRetainedPacket = releaseOriginals
	envelope.LocalSelection = local.Clone()
	envelope.SetCaptureSelectionChecks(association, selectionCurrent)
	envelope.BorrowCaptureSelectionProof(proof)
	envelope.Stages = envelope.Stages | stages
	envelope.DirectMatchedFilterIDs = append([]string(nil), directFilterIDs...)
	envelope.InheritedMatchedFilterIDs = append([]string(nil), inheritedFilterIDs...)
	envelope.MatchedFilterIDs = stableFilterIDUnion(directFilterIDs, inheritedFilterIDs)
	envelope.Source.ObservationDomain, envelope.Source.ObservationDomainKnown = envelope.Source.ObservationScope.ObservationDomain()
	if !envelope.Source.ObservationDomainKnown {
		envelope.Source.ObservationDomain, envelope.Source.ObservationDomainKnown = h.captureObservationDomain(info.Interface)
	}

	if ctx != nil {
		err := forwardingManager.PublishDetachedRetainedPacket(ctx, envelope, metadata)
		if errors.Is(err, forwarding.ErrCaptureProvenance) {
			return errors.Join(voip.ErrDetachedPacketSelectionRejected, err)
		}
		return err
	}
	full, err := forwardingManager.AddObservedPacketWithPreparation(envelope, func() error {
		if err := grpcadapter.SetMetadataWithPool(envelope, metadata, h.forwardingPayloadPool); err != nil {
			return fmt.Errorf("normalize packet metadata: %w", err)
		}
		return nil
	})
	if err != nil {
		if liveTCP != nil || local != nil && local.MultipartSMS != nil {
			envelope.ReleaseForwardingPayload()
		}
		return err
	}
	if full {
		forwardingManager.SendBatch()
	}

	return nil
}

// MarkDisconnected marks the hunter as disconnected and triggers reconnection
// This method is exported so the filter manager can call it when connection is lost
func (h *Hunter) MarkDisconnected() {
	if h.connectionManager != nil {
		h.connectionManager.MarkDisconnected()
	}
}

// GetStatsCollector returns the statistics collector
func (h *Hunter) GetStatsCollector() *stats.Collector {
	return h.statsCollector
}

// GetStatsValues returns current statistics as plain uint64 values
func (h *Hunter) GetStatsValues() (captured, matched, forwarded, dropped, bufferBytes uint64) {
	return h.statsCollector.GetAll()
}

// WithObservedCaptureBoundary retains the capture generation across asynchronous
// protocol parsing before it can mutate sticky selection or media associations.
func (h *Hunter) WithObservedCaptureBoundary(generation uint64, apply func() bool) bool {
	if h.usingVoIPEventSink() {
		h.eventMu.RLock()
		defer h.eventMu.RUnlock()
		source := h.voipEventSource.Load()
		return h.voipEventSourceCurrent(source, generation) && apply()
	}

	producer := h.packetProducerForCallback()
	if producer == nil {
		return false
	}
	return producer.WithObservedCaptureBoundary(generation, apply)
}

func (h *Hunter) packetProducerForCallback() *forwarding.Manager {
	producer := h.reliablePacketProducer()
	if producer != nil || h.bestEffortReplay != nil || h.connectionManager == nil {
		return producer
	}
	return h.connectionManager.GetForwardingManager()
}

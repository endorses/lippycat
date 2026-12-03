//go:build processor || tap || all

// Package processor provides the core processor node implementation for the distributed
// capture system. This file contains the core types, configuration, constructor, and
// basic accessors for the Processor.
//
// File Organization:
//   - processor.go                - Core types, Config, Processor struct, New() constructor
//   - processor_lifecycle.go      - Server lifecycle: Start(), Shutdown(), listener setup
//   - processor_packet_pipeline.go - Packet processing: processBatch(), PCAP coordination
//   - processor_grpc_handlers.go  - gRPC service implementations (21 methods)
//
// The Processor acts as a central aggregation node that:
//   - Accepts connections from multiple hunter nodes
//   - Receives packet streams via gRPC
//   - Performs protocol detection and enrichment
//   - Distributes filters to hunters
//   - Writes packets to PCAP files (unified, per-call, auto-rotating)
//   - Broadcasts packets to TUI subscribers
//   - Forwards packets to upstream processors (hierarchical mode)
package processor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/spf13/viper"
	"google.golang.org/protobuf/proto"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/admissiontelemetry"
	"github.com/endorses/lippycat/internal/pkg/auth"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detectortelemetry"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventcoalesce"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/broadcast"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/failover"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/logstream"
	logrecords "github.com/endorses/lippycat/internal/pkg/logstream/records"
	"github.com/endorses/lippycat/internal/pkg/packetdedup"
	"github.com/endorses/lippycat/internal/pkg/processor/downstream"
	"github.com/endorses/lippycat/internal/pkg/processor/enrichment"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/pkg/processor/flow"
	"github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"github.com/endorses/lippycat/internal/pkg/processor/pcap"
	"github.com/endorses/lippycat/internal/pkg/processor/proxy"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/processor/stats"
	"github.com/endorses/lippycat/internal/pkg/processor/subscriber"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/endorses/lippycat/internal/pkg/vinterface"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"google.golang.org/grpc"
)

// Config contains processor configuration
type Config struct {
	// LearnedAdapters are immutable typed extensions registered before capture starts.
	LearnedAdapters   []core.Adapter
	LearnedRules      *LearnedRulesConfig
	MediaRules        MediaRulesConfig
	PacketDedup       packetdedup.Settings
	PrepareUpstream   func(context.Context, failover.Endpoint) error
	PacketCustody     PacketCustodyConfig
	FilterPolicy      filterpolicy.Config
	LICallCorrelation li.CallCorrelationConfig
	EventAnalysis     *eventconfig.Config
	// HTTPAnalysis is an optional completed-message profile for local HTTP
	// capture. New owns its configuration and port array. A supplied Selector
	// must remain immutable for this processor's lifetime.
	HTTPAnalysis *eventanalysis.HTTPConfig
	// SMTPAnalysis supplies immutable plaintext roles and completed-message selection.
	SMTPAnalysis *eventanalysis.SMTPConfig
	// TLSAnalysis supplies immutable ports for admitted native TLS capture.
	TLSAnalysis *eventanalysis.TLSConfig
	// NativeTCPDNSCompletions installs a local completed-message source for DNS.
	NativeTCPDNSCompletions bool
	// NativeHTTPRequests installs a local completed-request source for HTTP.
	NativeHTTPRequests bool
	// NativeSMTPCompletions installs a local source for verified SMTP DATA cycles.
	NativeSMTPCompletions bool
	// NativeTLSClientHellos installs a local source for selected native hellos.
	NativeTLSClientHellos              bool
	ListenAddr                         string
	ProcessorID                        string
	UpstreamAddr                       string
	RelayOrigins                       map[string][]string // Explicit verified relay identity to authorized origin IDs.
	UpstreamProcessors                 []failover.Endpoint
	UpstreamFailover                   failover.Config
	UpstreamForwardMode                string
	UpstreamEventFallbackToPackets     bool
	UpstreamEventDeliveryProfile       string
	UpstreamEventSpoolDirectory        string
	UpstreamEventSpoolMaxBytes         uint64
	UpstreamEventSpoolMaxAge           time.Duration
	UpstreamEventSpoolExhaustionPolicy string
	UpstreamEventDestination           eventdest.Binding
	UpstreamEventDestinationAccess     destinationaccess.Intent
	MaxHunters                         int  // Maximum concurrent hunter connections (0 = unlimited)
	MaxSubscribers                     int  // Maximum concurrent TUI/monitoring subscribers (0 = unlimited)
	EventAllowSensitiveFields          bool // Permit authenticated event subscribers to request sensitive fields
	EventAllowFileMetadata             bool // Permit authenticated event subscribers to request file metadata (never content)
	WriteFile                          string
	DisplayStats                       bool
	PcapWriterConfig                   *PcapWriterConfig            // Per-call PCAP writing configuration (VoIP)
	AutoRotateConfig                   *AutoRotateConfig            // Auto-rotating PCAP writing configuration (non-VoIP)
	CommandExecutorConfig              *CommandExecutorConfig       // Command execution for PCAP hooks
	CallCompletionMonitorConfig        *CallCompletionMonitorConfig // Call completion monitoring configuration
	TunnelingThreshold                 float64                      // DNS tunneling score threshold (default: 0.7)
	TunnelingDebounce                  time.Duration                // Min time between alerts per domain (default: 5m)
	EnableDetection                    bool                         // Enable centralized protocol detection
	FilterFile                         string                       // Explicit managed snapshot path; empty selects the resolved mode default
	FilterStoreMode                    filtering.StoreMode
	FilterStoreKeys                    securestore.KeyConfig // Key references only; rejected for YAML storage
	// TLS settings
	TLSEnabled    bool   // Enable TLS encryption for gRPC server
	TLSCertFile   string // Path to TLS certificate file
	TLSKeyFile    string // Path to TLS key file
	TLSCAFile     string // Path to CA certificate file (for mutual TLS)
	TLSClientAuth bool   // Require client certificate authentication (mutual TLS)
	// API Key Authentication (for non-mTLS deployments)
	AuthConfig *auth.Config // API key authentication configuration (alternative to mTLS)
	// LI (Lawful Interception) settings - only functional with -tags li build
	LIEnabled                       bool // Enable LI processing
	LITaskFilterDistributionScope   string
	LIDeliveryCaptureSourceMetadata bool
	LIDeliveryTimestampFormat       string
	LIIRIPolicyProfileFile          string
	LIDeliveryMatchedTargetFormat   string
	LIHandover                      li.HandoverConfig
	LIRADIUSScope                   radius.ScopeBinding
	LIRADIUSMACProfile              string
	LIRADIUSCorrelationLifetime     time.Duration
	LIRADIUSCorrelationStateFile    string // Explicit allocator path; encrypted LI state retains its migration-time pin
	LIX1ListenAddr                  string // Address for X1 administration interface (e.g., "0.0.0.0:8443")
	LIX1TLSCertFile                 string // Path to X1 server TLS certificate
	LIX1TLSKeyFile                  string // Path to X1 server TLS key
	LIX1TLSCAFile                   string // Path to CA certificate for X1 client verification (mutual TLS)
	LIADMFEndpoint                  string // ADMF endpoint for X1 notifications (e.g., "https://admf:8443")
	// LI ADMF client (X1 notifications) TLS settings - for connecting to ADMF
	LIADMFTLSCertFile string // Path to client TLS certificate for ADMF notifications (mutual TLS)
	LIADMFTLSKeyFile  string // Path to client TLS key for ADMF notifications
	LIADMFTLSCAFile   string // Path to CA certificate for verifying ADMF server
	LIADMFKeepalive   string // Keepalive interval for ADMF notifications (e.g., "30s", "0" to disable)
	// LI ADMF state sync settings
	LIADMFSyncOnStartup        bool          // Query ADMF for task/destination state on startup
	LIADMFSyncTimeout          time.Duration // Timeout for startup state sync
	LIADMFReconcileInterval    time.Duration // Periodic reconciliation interval (0 = disabled)
	LIADMFCompleteTaskContract bool          // Strict admission; requires a complete-task ADMF contract
	LIStateFile                string        // Explicitly initialized encrypted LI lifecycle snapshot; empty disables persistence
	LIStateKeys                securestore.KeyConfig
	// LI Delivery (X2/X3) TLS settings - mutual TLS is required for delivery
	LIDeliveryTLSCertFile                   string   // Path to client TLS certificate for X2/X3 delivery (mutual TLS)
	LIDeliveryTLSKeyFile                    string   // Path to client TLS key for X2/X3 delivery
	LIDeliveryTLSCAFile                     string   // Path to CA certificate for verifying MDF servers
	LIDeliveryTLSPinnedCert                 []string // Pinned certificate fingerprints for MDF servers (SHA256, hex encoded)
	LIDeliveryQueueSize                     int
	LIDeliveryX2QueueSize                   int
	LIDeliveryX3QueueSize                   int
	LIDeliveryX2QueueBytes                  int64
	LIDeliveryX3QueueBytes                  int64
	LIDeliveryX3MaxAge                      time.Duration
	LIDeliveryMemoryBudgetBytes             int64
	LIDeliveryX2SpoolDir                    string
	LIDeliveryX2SpoolMaxBytes               int64
	LIDeliveryX2SpoolKeyFile                string
	LIDeliveryX2SpoolKeyID                  string
	LIDeliveryX2SpoolLegacyKeyID            string
	LIDeliveryX2SpoolReadKeys               []securestore.KeyRef
	LIDeliveryX2SpoolReplayPolicy           string
	LIDeliveryX2SpoolReplayManifest         string
	LIDeliveryX2SpoolExportManifest         string
	LIDeliveryX3SpoolDir                    string
	LIDeliveryX3SpoolMaxBytes               int64
	LIDeliveryX3SpoolKeyFile                string
	LIDeliveryX3SpoolKeyID                  string
	LIDeliveryX3SpoolReadKeys               []securestore.KeyRef
	LIDeliveryX3SpoolReplayPolicy           string
	LIDeliveryX3SpoolReplayManifest         string
	LIDeliveryX3SpoolExportManifest         string
	LIDeliverySendTimeout                   time.Duration
	LIDeliveryInitialBackoff                time.Duration
	LIDeliveryMaxBackoff                    time.Duration
	LIDeliveryKeepAliveIdle                 time.Duration
	LIDeliveryKeepAliveInterval             time.Duration
	LIDeliveryKeepAliveCount                int
	LIDeliveryX2KeepaliveEnabled            bool
	LIDeliveryX2KeepaliveTimeP1             time.Duration
	LIDeliveryX2KeepaliveTimeP2             time.Duration
	LIDeliveryX3KeepaliveEnabled            bool
	LIDeliveryX3KeepaliveTimeP1             time.Duration
	LIDeliveryX3KeepaliveTimeP2             time.Duration
	LIDeliveryX2AcknowledgeInboundKeepalive bool
	LIDeliveryX3AcknowledgeInboundKeepalive bool
	LIDeliveryShutdownTimeout               time.Duration
	// Virtual interface settings
	VirtualInterface      bool   // Enable virtual network interface
	VirtualInterfaceName  string // Virtual interface name
	VirtualInterfaceType  string // Virtual interface type (tap/tun)
	VifBufferSize         int    // Virtual interface buffer size
	VifNetNS              string // Network namespace for interface isolation
	VifDropPrivilegesUser string // User to drop privileges to after interface creation
	// TLS keylog settings (for decryption support)
	TLSKeylogConfig *TLSKeylogWriterConfig // TLS session key storage and file writing
	EventQueueSize  int
	// EventIngressProfile is "reliable" (WAL + fsync before ACK) or
	// "memory_only" (ACK after queue admission; processor crashes can lose it).
	EventIngressProfile       string
	EventDestinationID        string
	EventIngressWALDirectory  string
	EventIngressWALMaxBytes   int64
	EventIngressMaxBatchBytes int
	LogConfig                 *StructuredLogConfig
	// GracefulShutdownTimeout bounds waiting for clients to close gRPC streams.
	// Zero uses the five-second default.
	GracefulShutdownTimeout time.Duration
}

// ValidateEventDestinationConfig checks logical event custody without opening
// stores or transports. Memory-only legacy ingress remains explicitly unbound.
func ValidateEventDestinationConfig(config Config) error {
	if config.EventIngressProfile == "reliable" && config.EventDestinationID == "" {
		return fmt.Errorf("reliable event ingress requires event_destination_id")
	}
	if config.EventDestinationID != "" {
		if err := eventdest.ValidateDestination(config.EventDestinationID); err != nil {
			return fmt.Errorf("invalid event_destination_id")
		}
		if !config.TLSEnabled || !config.TLSClientAuth {
			return fmt.Errorf("bound event ingress requires verified mutual TLS")
		}
	}
	if err := config.UpstreamEventDestinationAccess.Validate(); err != nil {
		return err
	}
	bound := config.UpstreamEventDestination != (eventdest.Binding{})
	hasUpstream := config.UpstreamAddr != "" || len(config.UpstreamProcessors) != 0
	if config.UpstreamEventDestinationAccess.Explicit && (!bound || !hasUpstream || config.UpstreamForwardMode != "events" || config.UpstreamEventSpoolDirectory == "") {
		return fmt.Errorf("explicit event destination access requires bound event forwarding to a configured upstream with a persistent spool directory")
	}
	if hasUpstream && config.UpstreamForwardMode == "events" && config.UpstreamEventDeliveryProfile != "memory_only" && !bound {
		return fmt.Errorf("reliable upstream events require destination_id and trusted_cert")
	}
	if bound {
		if err := config.UpstreamEventDestination.Validate(); err != nil {
			return fmt.Errorf("invalid upstream event destination binding")
		}
		if !hasUpstream || config.UpstreamForwardMode != "events" {
			return fmt.Errorf("upstream event destination requires event forwarding to a configured upstream")
		}
		if config.UpstreamEventFallbackToPackets {
			return fmt.Errorf("authenticated upstream event destination does not support packet fallback")
		}
		if !config.TLSEnabled || config.TLSCertFile == "" || config.TLSKeyFile == "" {
			return fmt.Errorf("bound upstream events require verified mutual TLS")
		}
	}
	return nil
}

// StructuredLogConfig configures normalized protocol file logs.
type StructuredLogConfig struct {
	Enabled, IncludeHTTPHeaders, IncludeEmailBodyPreview bool
	EmailBodyPreviewMaxBytes                             int // Optional SMTP preview bound; zero retains file-analysis policy.
	Directory, Format, EmitStage, PostRotateCommand      string
	Streams                                              []string
	RotateInterval                                       time.Duration
	QueueSize                                            int
	EventDropPolicy                                      string
	ExtractFiles                                         bool
	ExtractionDirectory                                  string
	FileMaxSize, FileTotalSize                           int64
}

// Processor represents a processor node
type Processor struct {
	callCompositionMu      sync.Mutex
	callProcessingStarted  bool
	preparedCallScopes     atomic.Bool
	preparedLegacyLiveKeys atomic.Bool
	preparedCalls          *preparedCallCapture
	preparedCallsPrivate   bool
	preparedExternalCalls  bool
	preparedSessions       map[currentPacketKey]*preparedCallCapture
	preparedBestEffort     map[bestEffortPreparedKey]*preparedCallCapture
	preparedCallsClosing   bool
	preparedCallsWG        sync.WaitGroup
	mediaControl           *processorMediaControl
	learnedControl         *processorLearnedControl
	packetDuplicates       *packetdedup.Detector
	liHandoverCancel       context.CancelFunc
	liHandoverWG           sync.WaitGroup
	packetCustody          *packetCustody
	bestEffortReplay       bestEffortReplayReceiver
	sharedPolicy           *processorPolicy
	sdpDiagnostics         *processorSDPDiagnostics
	radiusMu               sync.Mutex
	radiusCapture          *radius.CaptureProcessor
	config                 Config

	liveFragmentRelayStreams liveFragmentRelayAdmission
	bestEffortReplayRoutes   bestEffortReplayRelayRegistry

	enrichmentOwnerSequence atomic.Uint64
	// Protocol detector (for centralized detection)
	detector *detector.ScopedSet

	// gRPC server
	grpcServer *grpc.Server
	listener   net.Listener
	listenerMu sync.RWMutex // protects listener access during startup

	// Packet source abstraction (gRPC or local capture)
	packetSource source.PacketSource

	// Filter target abstraction (hunter distribution or local BPF)
	filterTarget filtering.FilterTarget
	// Serializes durable desired-policy commits through target reconciliation.
	filterMutationMu     sync.Mutex
	filterPolicyBlocked  atomic.Bool
	filterReconcileFault error // protected by filterMutationMu

	// Extracted managers
	hunterManager      *hunter.Manager
	hunterMonitor      *hunter.Monitor
	filterManager      *filtering.Manager
	pcapWriter         *pcap.Writer
	flowController     *flow.Controller
	localBatchReportMu sync.Mutex
	localBatchReport   localPacketBatchReport
	statsCollector     *stats.Collector
	subscriberManager  *subscriber.Manager
	upstreamManager    *upstream.Manager
	downstreamManager  *downstream.Manager
	enricher           *enrichment.Enricher
	proxyManager       *proxy.Manager // Manages topology subscriptions and operation proxying

	// Packet counters (shared with stats collector and flow controller)
	packetsReceived             atomic.Uint64
	packetsForwarded            atomic.Uint64
	packetWork                  *packetWorkCounters
	forwardingCounters          *processorcount.ForwardingCountersOwner
	vifInjectionErrors          atomic.Uint64 // Existing error observations; may be per-product or per-batch.
	vifInjectionErrorsSaturated atomic.Bool
	correlatedCallSubscribers   atomic.Int64

	sessionOutputManager *SessionOutputManager
	callLifecycle        *CallLifecycleRegistry
	// afterLIPacket is a test synchronization hook for the coordinated
	// LI/per-call-PCAP admission boundary. Production leaves it nil.
	afterLIPacket func()
	// liPacketAdmissions carries packet-scoped lifecycle leases through the LI
	// manager's synchronous task callback without widening its public API.
	liPacketAdmissions sync.Map // map[*types.PacketDisplay]*CallAdmission

	// Auto-rotate PCAP writer (for non-VoIP traffic)
	autoRotatePcapWriter *AutoRotatePcapWriter

	// Command executor for PCAP hooks
	commandExecutor *CommandExecutor

	// Protocol aggregators
	localCallObserverOwner source.VoIPProcessor
	callAggregator         *voip.CallAggregator // VoIP call state aggregation
	callCorrelator         *CallCorrelator      // Cross-B2BUA call correlation
	noticeCommands         *NoticeCommandSink
	noticeGeneration       string

	// Virtual interface manager
	vifManager vinterface.Manager

	// LI (Lawful Interception) manager
	liManager          *li.Manager
	liStorage          *liStoragePreparation
	radiusLIStats      radiusDeliveryStats
	radiusLILastReport time.Time
	radiusLIMu         sync.Mutex
	radiusLIStopped    bool
	radiusLIAllocator  interface {
		Allocate(*radius.Observation) (uint64, error)
		Close() error
	}

	// TLS keylog writer for session key storage and file output
	tlsKeylogWriter                *TLSKeylogWriter
	eventDispatcher                *events.Dispatcher
	eventBroadcaster               *broadcast.Broadcaster
	eventService                   eventsv1.EventServiceServer
	eventIngress                   *eventIngress
	eventAnalysisMu                sync.RWMutex
	eventAnalysisSubscribers       int
	eventAnalysisClosed            bool
	eventRuntime                   *eventanalysis.Runtime
	finalEventStats                eventanalysis.Stats
	eventAnalysisCountersSaturated atomic.Bool
	localEventAnalysis             bool // Explicit local output requires analysis independently of upstream mode.
	eventProducers                 *events.ProducerSet
	upstreamEventRouter            *upstream.EventRouter
	replayFailureMu                sync.Mutex
	replayFailure                  error
	localPolicyMu                  sync.Mutex
	subscriptionLimit              *subscriptionLimiter
	logSink                        *logstream.Sink

	// Control
	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	shutdownOnce sync.Once
	shutdownErr  error

	// Embed gRPC service implementations
	data.UnimplementedRelayDataServiceServer
	data.UnimplementedReliablePacketServiceServer
	data.UnimplementedDataServiceServer
	management.UnimplementedManagementServiceServer
}

// New creates a new processor instance
func New(config Config) (_ *Processor, constructorErr error) {
	if err := ValidateEventDestinationConfig(config); err != nil {
		return nil, err
	}
	var httpErr error
	config.HTTPAnalysis, httpErr = normalizeHTTPAnalysis(config.HTTPAnalysis)
	if httpErr != nil {
		return nil, httpErr
	}
	var smtpErr error
	config.SMTPAnalysis, smtpErr = normalizeSMTPAnalysis(config.SMTPAnalysis)
	if smtpErr != nil {
		return nil, smtpErr
	}
	if config.SMTPAnalysis != nil && config.HTTPAnalysis != nil {
		return nil, fmt.Errorf("HTTP and SMTP analysis profiles are mutually exclusive")
	}
	if config.TLSAnalysis != nil {
		if config.HTTPAnalysis != nil || config.SMTPAnalysis != nil {
			return nil, fmt.Errorf("TLS analysis is mutually exclusive with HTTP and SMTP profiles")
		}
		if err := config.TLSAnalysis.Validate(); err != nil {
			return nil, fmt.Errorf("TLS analysis configuration: %w", err)
		}
		profile := *config.TLSAnalysis
		profile.Ports = slices.Clone(profile.Ports)
		config.TLSAnalysis = &profile
	}
	if config.LogConfig != nil && config.LogConfig.EmailBodyPreviewMaxBytes < 0 {
		return nil, fmt.Errorf("email body preview limit must be non-negative")
	}
	if err := capture.ValidateIPDefragConfig(); err != nil {
		return nil, err
	}
	detectorLimits, limitsErr := detector.ResolveLimits(viper.GetViper())
	if limitsErr != nil {
		return nil, fmt.Errorf("detector configuration: %w", limitsErr)
	}
	if err := detector.ValidateScopedLimits(detectorLimits); err != nil {
		return nil, fmt.Errorf("detector configuration: %w", err)
	}

	if _, err := validateProcessorSecurityConfig(config); err != nil {
		return nil, err
	}
	if config.LITaskFilterDistributionScope == "" {
		config.LITaskFilterDistributionScope = "distributed"
	}
	if config.LITaskFilterDistributionScope != "distributed" && config.LITaskFilterDistributionScope != "local_only" {
		return nil, fmt.Errorf("invalid LI task filter distribution scope %q", config.LITaskFilterDistributionScope)
	}

	var relayErr error
	config.RelayOrigins, relayErr = normalizeRelayOrigins(config.RelayOrigins)
	if relayErr != nil {
		return nil, fmt.Errorf("relay delegation: %w", relayErr)
	}
	if len(config.UpstreamProcessors) > 0 || config.UpstreamAddr != "" {
		legacy := config.UpstreamAddr
		if len(config.UpstreamProcessors) > 0 {
			legacy = ""
		}
		endpoints, err := failover.NormalizeEndpoints(legacy, config.UpstreamProcessors)
		if err != nil {
			return nil, fmt.Errorf("upstream endpoints: %w", err)
		}
		config.UpstreamProcessors = endpoints
		config.UpstreamAddr = endpoints[0].Address
		config.UpstreamFailover, err = failover.NormalizeConfig(config.UpstreamFailover)
		if err != nil {
			return nil, fmt.Errorf("upstream failover: %w", err)
		}
	}
	legacyDNS := config.EventAnalysis == nil || config.EventAnalysis.DNS == nil
	policy, policyErr := eventconfig.Resolve(config.EventAnalysis)
	if policyErr != nil {
		return nil, fmt.Errorf("event analysis configuration: %w", policyErr)
	}
	config.EventAnalysis = policy
	dnsPolicy := policy.EffectiveDNS()
	hasTunnelingCommand := config.CommandExecutorConfig != nil && config.CommandExecutorConfig.TunnelingCommand != ""
	if hasTunnelingCommand && legacyDNS {
		dnsPolicy.DetectTunneling = true
	}
	if legacyDNS && config.TunnelingThreshold != 0 {
		dnsPolicy.Threshold = config.TunnelingThreshold
	}
	if legacyDNS && config.TunnelingDebounce != 0 {
		dnsPolicy.Debounce = config.TunnelingDebounce
	}
	policy.DNS = &dnsPolicy
	if err := dnsPolicy.Validate(); err != nil {
		return nil, fmt.Errorf("DNS notice policy: %w", err)
	}
	if hasTunnelingCommand && !dnsPolicy.DetectTunneling {
		return nil, fmt.Errorf("tunneling command requires enabled DNS notices")
	}
	if hasTunnelingCommand && config.UpstreamAddr != "" && (config.UpstreamForwardMode != "events" || config.UpstreamEventFallbackToPackets) {
		return nil, fmt.Errorf("tunneling command requires a canonical analysis owner; raw forwarding nodes delegate DNS detection to their upstream")
	}

	if config.ListenAddr == "" {
		return nil, fmt.Errorf("listen address is required")
	}
	// Complete typed publisher validation precedes persistence, policy, receipt
	// custody and runtime owners, including when publication is disabled.
	mediaRules, mediaErr := NormalizeMediaRulesConfig(config.MediaRules, config.ProcessorID)
	if mediaErr != nil {
		return nil, fmt.Errorf("media rules configuration: %w", mediaErr)
	}
	config.MediaRules = mediaRules

	storeConfig, err := filtering.ResolveStoreConfig(filtering.StoreConfig{
		Mode: config.FilterStoreMode, File: config.FilterFile, Keys: config.FilterStoreKeys,
	}, config.LIEnabled)
	if err != nil {
		return nil, fmt.Errorf("resolve managed filter storage: %w", err)
	}
	config.FilterStoreMode, config.FilterFile = storeConfig.Mode, storeConfig.File
	persistence, err := filtering.NewStorePersistence(storeConfig)
	if err != nil {
		return nil, fmt.Errorf("configure managed filter storage: %w", err)
	}
	if err := validateIndependentStorageKeys(config, persistence); err != nil {
		return nil, fmt.Errorf("validate encrypted store keys: %w", err)
	}

	p := &Processor{
		config:         config,
		radiusLIStats:  newRadiusDeliveryStats(config.LIEnabled),
		callAggregator: voip.NewCallAggregator(), // Initialize call aggregator
	}
	p.packetWork = newPacketWorkCounters(&p.packetsReceived, &p.packetsForwarded)
	p.forwardingCounters = processorcount.NewForwardingCounters()
	// Initialize stats collector (needs to be created first as it's used by other managers)
	p.statsCollector = stats.NewCollector(config.ProcessorID, &p.packetsReceived, &p.packetsForwarded)
	p.statsCollector.SetPacketWorkProvider(p.packetWorkSnapshot)

	// Set upstream processor address if configured (for hierarchy visualization)
	if config.UpstreamAddr != "" {
		p.statsCollector.SetUpstreamProcessor(config.UpstreamAddr)
	}

	// Create callback for stats updates (called when hunter health changes)
	onStatsChanged := func() {
		total, healthy, warning, errCount, totalFilters := p.hunterManager.GetHealthStats()
		p.statsCollector.UpdateHealthStats(total, healthy, warning, errCount, totalFilters)
	}

	// Initialize hunter manager
	p.hunterManager = hunter.NewManager(config.ProcessorID, config.MaxHunters, onStatsChanged)
	// Create callbacks for filter manager
	onFilterFailure := func(hunterID string, failed bool) {
		p.hunterManager.UpdateFilterFailure(hunterID, failed)
	}

	// Initialize filter manager
	p.filterManager = filtering.NewManager(config.FilterFile, persistence, p.hunterManager, onFilterFailure, nil)

	// Authenticate the complete policy before constructing any capture, listener,
	// output, or LI runtime. Embedded users receive the same protection as CLI users.
	defer func() {
		if constructorErr != nil {
			constructorErr = errors.Join(constructorErr, p.Shutdown())
		}
	}()
	if err := p.filterManager.Initialize(); err != nil {
		return nil, fmt.Errorf("initialize managed filter storage: %w", err)
	}
	if err := p.initSharedPolicy(); err != nil {
		return nil, fmt.Errorf("initialize shared filter policy: %w", err)
	}
	if err := p.initPacketCustody(); err != nil {
		return nil, fmt.Errorf("initialize raw packet custody: %w", err)
	}
	if err := p.initMediaControl(); err != nil {
		return nil, fmt.Errorf("initialize media control: %w", err)
	}
	if err := p.initLearnedControl(); err != nil {
		return nil, fmt.Errorf("initialize learned control: %w", err)
	}
	p.initLIManager()
	if err := p.prepareLIStorage(); err != nil {
		return nil, err
	}
	authority := config.ProcessorID
	if authority == "" {
		authority = "local"
	}
	noticeProducer, noticeErr := events.NewLiveProducer(authority)
	if noticeErr != nil {
		return nil, fmt.Errorf("initialize notice generation: %w", noticeErr)
	}
	p.noticeGeneration = noticeProducer.SessionID()

	eventQueueSize := config.EventQueueSize
	if eventQueueSize <= 0 {
		eventQueueSize = 20000
	}
	dropPolicy := ""
	if config.LogConfig != nil {
		dropPolicy = config.LogConfig.EventDropPolicy
	}
	eventProducers, err := events.NewLiveProducerSet()
	if err != nil {
		return nil, fmt.Errorf("initialize event identity: %w", err)
	}
	p.eventProducers = eventProducers
	p.eventDispatcher, err = events.NewDispatcher(events.Config{QueueSize: eventQueueSize, SinkQueueSize: eventQueueSize, DropPolicy: events.DropPolicy(dropPolicy), Producer: eventProducers})
	if err != nil {
		return nil, fmt.Errorf("initialize event dispatcher: %w", err)
	}
	p.eventBroadcaster = broadcast.New()
	if err = p.eventDispatcher.Register(p.eventBroadcaster); err != nil {
		return nil, fmt.Errorf("register event broadcaster: %w", err)
	}
	p.subscriptionLimit = newSubscriptionLimiter(config.MaxSubscribers)
	service, err := NewEventService(p.eventBroadcaster, EventSubscriptionPolicy{
		ProcessorNodeID: config.ProcessorID, subscriptionLimit: p.subscriptionLimit,
		AllowSensitiveFields: config.EventAllowSensitiveFields,
		AllowFileMetadata:    config.EventAllowFileMetadata,
	}, EventIngressPolicy{Dispatcher: p.eventDispatcher, Profile: config.EventIngressProfile, DestinationID: config.EventDestinationID, WALDirectory: config.EventIngressWALDirectory, WALMaxBytes: config.EventIngressWALMaxBytes, MaxBatchBytes: config.EventIngressMaxBatchBytes})
	if err != nil {
		return nil, fmt.Errorf("initialize event subscription service: %w", err)
	}
	service.beginSubscription = p.beginEventSubscription
	p.eventService = service
	p.eventIngress = service.ingress
	p.localEventAnalysis = shouldEmitStructuredLogs(config)
	if p.wantsEventAnalysis() {
		if err := p.initializeEventAnalysis(); err != nil {
			return nil, err
		}
	}
	if shouldEmitStructuredLogs(config) {
		logCfg := config.LogConfig
		queueSize := logCfg.QueueSize
		if queueSize <= 0 {
			queueSize = 10000
		}
		format := logstream.Format(logCfg.Format)
		if format == "" {
			format = logstream.FormatTSV
		}
		p.logSink, err = logstream.New(logstream.Config{Directory: logCfg.Directory, Format: format, QueueSize: queueSize, RotateInterval: logCfg.RotateInterval, PostRotate: logstream.CommandHook(logCfg.PostRotateCommand, 30*time.Second)})
		if err != nil {
			return nil, fmt.Errorf("initialize structured log sink: %w", err)
		}
		streams := logCfg.Streams
		if len(streams) == 0 {
			streams = []string{"conn", "dns", "ssl", "http", "smtp", "radius"}
		}
		for _, stream := range streams {
			switch stream {
			case "dhcp":
				err = p.logSink.Register(events.KindDHCP, "dhcp", logrecords.DHCP)
			case "ntp":
				err = p.logSink.Register(events.KindNTP, "ntp", logrecords.NTP)
			case "known_hosts":
				err = p.logSink.Register(events.KindKnownHost, "known_hosts", logrecords.KnownHosts)
			case "known_services":
				err = p.logSink.Register(events.KindKnownService, "known_services", logrecords.KnownServices)
			case "radius":
				err = p.logSink.Register(events.KindRADIUS, "radius", logrecords.RADIUS)
			case "notice":
				err = p.logSink.Register(events.KindNotice, "notice", logrecords.Notice)
			case "ssh":
				err = p.logSink.Register(events.KindSSH, "ssh", logrecords.SSH)
			case "dns":
				err = p.logSink.Register(events.KindDNS, "dns", logrecords.DNS)
			case "smtp":
				err = p.logSink.Register(events.KindSMTP, "smtp", logrecords.SMTP)
			case "ssl":
				err = p.logSink.Register(events.KindTLS, "ssl", logrecords.SSL)
			case "http":
				err = p.logSink.Register(events.KindHTTP, "http", logrecords.HTTP)
			case "conn":
				err = p.logSink.Register(events.KindConn, "conn", logrecords.Conn)
			case "files":
				err = p.logSink.Register(events.KindFileMetadata, "files", logrecords.Files)
			default:
				continue // Later phases own the other documented streams.
			}
			if err != nil {
				return nil, fmt.Errorf("register %s structured log: %w", stream, err)
			}
		}
		coalescedLogs, coalesceErr := eventcoalesce.New(p.logSink, eventcoalesce.Config{})
		if coalesceErr != nil {
			return nil, fmt.Errorf("initialize structured log event coalescer: %w", coalesceErr)
		}
		if err = p.eventDispatcher.Register(coalescedLogs, events.KindDHCP, events.KindNTP, events.KindKnownHost, events.KindKnownService, events.KindRADIUS, events.KindDNS, events.KindSMTP, events.KindTLS, events.KindHTTP, events.KindConn, events.KindFileMetadata, events.KindNotice, events.KindSSH); err != nil {
			return nil, fmt.Errorf("register structured log event sink: %w", err)
		}
	}

	// Initialize protocol detector and enricher if enabled
	if config.EnableDetection {
		var detectorErr error
		p.detector, detectorErr = detector.NewScopedSet(detectorLimits, nil)
		if detectorErr != nil {
			return nil, fmt.Errorf("initialize protocol detector: %w", detectorErr)
		}
		p.enricher = enrichment.NewOwnedEnricher(p.detector)
		logger.Info("Protocol detection enabled on processor")
	}

	// Initialize command executor if configured
	if config.CommandExecutorConfig != nil {
		p.commandExecutor = NewCommandExecutor(config.CommandExecutorConfig)
		if p.commandExecutor.HasPcapCommand() {
			logger.Info("PCAP command hook enabled", "command", config.CommandExecutorConfig.PcapCommand)
		}
		if p.commandExecutor.HasVoipCommand() {
			logger.Info("VoIP command hook enabled", "command", config.CommandExecutorConfig.VoipCommand)
		}
		if p.commandExecutor.HasTunnelingCommand() {
			logger.Info("Tunneling command hook enabled", "command", config.CommandExecutorConfig.TunnelingCommand)
		}
	}

	if p.commandExecutor != nil && p.commandExecutor.HasTunnelingCommand() {
		p.noticeCommands, err = NewNoticeCommandSink(p.commandExecutor, NoticeCommandSinkConfig{AuthorityNodeID: authority, AuthorityGeneration: p.noticeGeneration, QueueSize: 128, MaxIdentities: 65536, MaxOutputBytes: 64 << 10})
		if err != nil {
			return nil, fmt.Errorf("initialize DNS notice command sink: %w", err)
		}
	}

	// A shared call lifecycle is required for every VoIP path, including tap
	// and processor deployments with no per-call output enabled.
	pcapEnabled := config.PcapWriterConfig != nil && config.PcapWriterConfig.Enabled
	// Wire command executor callbacks to PCAP writer config
	if pcapEnabled && p.commandExecutor != nil {
		config.PcapWriterConfig.OnFileClose = p.commandExecutor.OnFileClose()
		config.PcapWriterConfig.OnCallComplete = p.commandExecutor.OnCallComplete()
	}
	manager, err := NewSessionOutputManager(
		config.PcapWriterConfig,
		config.CallCompletionMonitorConfig,
		p.callAggregator,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize session output manager: %w", err)
	}
	p.sessionOutputManager = manager
	if p.packetCustody != nil {
		if err := manager.SetCallIDDisplay(displayScopedCallID); err != nil {
			return nil, fmt.Errorf("configure reliable replay call identity: %w", err)
		}
		p.preparedCallScopes.Store(true)
	}
	p.callLifecycle = manager.lifecycle
	if monitor, ok := manager.monitor.(*CallCompletionMonitor); ok {
		logger.Info("Call completion monitor configured",
			"grace_period", monitor.config.GracePeriod,
			"check_interval", monitor.config.CheckInterval)
	}
	if pcapEnabled {
		logger.Info("Per-call PCAP writing enabled",
			"output_dir", config.PcapWriterConfig.OutputDir,
			"pattern", config.PcapWriterConfig.FilePattern)
	}

	// Initialize auto-rotate PCAP writer if configured
	if config.AutoRotateConfig != nil && config.AutoRotateConfig.Enabled {
		// Wire command executor callback to auto-rotate writer config
		if p.commandExecutor != nil {
			config.AutoRotateConfig.OnFileClose = p.commandExecutor.OnFileClose()
		}
		writer, err := NewAutoRotatePcapWriter(config.AutoRotateConfig)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize auto-rotate PCAP writer: %w", err)
		}
		p.autoRotatePcapWriter = writer
		logger.Info("Auto-rotate PCAP writing enabled",
			"output_dir", config.AutoRotateConfig.OutputDir,
			"pattern", config.AutoRotateConfig.FilePattern,
			"max_idle_time", config.AutoRotateConfig.MaxIdleTime,
			"max_file_size", config.AutoRotateConfig.MaxFileSize)
	}

	// Initialize virtual interface if configured
	if config.VirtualInterface {
		ifaceName := config.VirtualInterfaceName
		if ifaceName == "" {
			ifaceName = "lc0"
		}

		cfg := vinterface.DefaultConfig()
		cfg.Name = ifaceName

		// Apply type from config (default: tap)
		if config.VirtualInterfaceType != "" {
			cfg.Type = config.VirtualInterfaceType
		}

		// Apply buffer size from config (default: 4096)
		if config.VifBufferSize > 0 {
			cfg.BufferSize = config.VifBufferSize
		}

		// Apply network namespace from config (default: empty)
		if config.VifNetNS != "" {
			cfg.NetNS = config.VifNetNS
		}

		// Apply privilege dropping user from config (default: empty)
		if config.VifDropPrivilegesUser != "" {
			cfg.DropPrivilegesUser = config.VifDropPrivilegesUser
		}

		mgr, err := vinterface.NewManager(cfg)
		if err != nil {
			// Don't fail processor startup if virtual interface fails
			// Provide helpful error message for common errors
			if errors.Is(err, vinterface.ErrPermissionDenied) {
				logger.Error("Virtual interface requires elevated privileges",
					"error", err,
					"interface_name", ifaceName,
					"solution", "Run with sudo or add CAP_NET_ADMIN capability")
			} else if errors.Is(err, vinterface.ErrInterfaceExists) {
				logger.Error("Virtual interface already exists",
					"error", err,
					"interface_name", ifaceName,
					"solution", "Delete existing interface or choose a different name with --vif-name")
			} else {
				logger.Error("Failed to create virtual interface manager",
					"error", err,
					"interface_name", ifaceName)
			}
			logger.Warn("Continuing without virtual interface")
		} else {
			p.vifManager = mgr
			logger.Info("Virtual interface initialized", "interface", ifaceName)
		}
	}

	// Initialize TLS keylog writer if configured
	if config.TLSKeylogConfig != nil {
		writer, err := NewTLSKeylogWriter(config.TLSKeylogConfig)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize TLS keylog writer: %w", err)
		}
		p.tlsKeylogWriter = writer
	}

	p.eventIngress.pinRegistration = p.pinEventRegistration
	p.eventIngress.processingBlocked = p.filterProcessingBlocked

	// Initialize hunter monitor (will be started in Start())
	p.hunterMonitor = hunter.NewMonitor(p.hunterManager)

	// Create GRPCSource for distributed mode (default packet source)
	p.packetSource = source.NewGRPCSource(source.GRPCSourceConfig{
		ProcessorID:   config.ProcessorID,
		HunterManager: p.hunterManager,
	})

	// Create HunterTarget for distributed mode (default filter target)
	p.filterTarget = filtering.NewHunterTarget(p.filterManager)

	// Initialize flow controller
	hasUpstream := config.UpstreamAddr != ""
	p.flowController = flow.NewController(hasUpstream)
	p.eventIngress.flowControl = func() int32 { return int32(p.flowController.Determine()) }

	// Initialize subscriber manager
	p.subscriberManager = subscriber.NewManager(config.MaxSubscribers)

	var requiredEventKinds []eventsv1.EventKind
	if config.LogConfig != nil && config.LogConfig.Enabled {
		var requiredErr error
		requiredEventKinds, requiredErr = protoadapter.RequiredKinds(config.LogConfig.Streams)
		if requiredErr != nil {
			return nil, fmt.Errorf("required upstream event kinds: %w", requiredErr)
		}
	}
	requiredEventKinds = protoadapter.RequiredDNSNoticeKinds(requiredEventKinds, config.EventAnalysis.EffectiveDNS().DetectTunneling)
	// Initialize upstream manager if configured
	if config.UpstreamAddr != "" {
		p.upstreamManager = upstream.NewManager(
			upstream.Config{
				RecordPacketHandoff:    p.recordUpstreamPacketHandoff,
				ForwardingCounters:     p.forwardingCounters,
				OnEndpoint:             config.PrepareUpstream,
				InventoryEnabled:       config.EventAnalysis.Inventory.Enabled,
				DNSNoticesEnabled:      config.EventAnalysis.EffectiveDNS().DetectTunneling,
				SSHEnabled:             config.EventAnalysis.EffectiveSSH().Enabled,
				RequiredEventKinds:     requiredEventKinds,
				Address:                "", // Endpoints is the normalized source of truth.
				Endpoints:              append([]failover.Endpoint(nil), config.UpstreamProcessors...),
				Failover:               config.UpstreamFailover,
				TLSEnabled:             config.TLSEnabled,
				TLSCAFile:              config.TLSCAFile,
				TLSCertFile:            config.TLSCertFile,
				TLSKeyFile:             config.TLSKeyFile,
				ProcessorID:            config.ProcessorID,
				ListenAddress:          config.ListenAddr, // Use the listen address so upstream can query back
				ForwardMode:            config.UpstreamForwardMode,
				EventFallbackToPackets: config.UpstreamEventFallbackToPackets,
				EventDestination:       config.UpstreamEventDestination,
			},
			&p.packetsForwarded,
		)
		p.flowController.SetUpstreamQueue(p.upstreamManager.QueueDepth, p.upstreamManager.QueueCapacity)
		if config.UpstreamForwardMode == "events" {
			profile := eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE
			if config.UpstreamEventDeliveryProfile == "memory_only" {
				profile = eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY
			}
			router, routerErr := upstream.NewEventRouter(p.upstreamManager, upstream.EventRouterConfig{
				SpoolDirectory:    config.UpstreamEventSpoolDirectory,
				MaxBytes:          config.UpstreamEventSpoolMaxBytes,
				MaxAge:            config.UpstreamEventSpoolMaxAge,
				Policy:            eventspool.ExhaustionPolicy(config.UpstreamEventSpoolExhaustionPolicy),
				Profile:           profile,
				Destination:       config.UpstreamEventDestination,
				DestinationAccess: config.UpstreamEventDestinationAccess,
			})
			if routerErr != nil {
				return nil, fmt.Errorf("initialize upstream event router: %w", routerErr)
			}
			if err = p.eventDispatcher.Register(router); err != nil {
				return nil, fmt.Errorf("register upstream event router: %w", err)
			}
			p.upstreamEventRouter = router
			p.upstreamManager.SetEventFallbackGuard(router.HasPendingDurableBatches)
		}
	}

	// Initialize downstream manager (always, to track processors forwarding to us)
	p.downstreamManager = downstream.NewManager(
		!config.TLSEnabled, // tlsInsecure = !TLSEnabled
		config.TLSCertFile,
		config.TLSKeyFile,
		config.TLSCAFile,
		false, // tlsSkipVerify
		"",    // tlsServerName
	)

	p.downstreamManager.ConfigurePacketBatchReportOrigins(config.RelayOrigins)

	// Initialize proxy manager for topology subscriptions and operation proxying
	proxyLogger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	p.proxyManager = proxy.NewManager(proxyLogger, config.ProcessorID)

	// Set TLS credentials for token signing if TLS is enabled
	if config.TLSEnabled && config.TLSCertFile != "" && config.TLSKeyFile != "" {
		certPEM, err := os.ReadFile(config.TLSCertFile)
		if err != nil {
			logger.Warn("Failed to read TLS certificate for proxy manager",
				"error", err,
				"cert_file", config.TLSCertFile)
		} else {
			keyPEM, err := os.ReadFile(config.TLSKeyFile)
			if err != nil {
				logger.Warn("Failed to read TLS key for proxy manager",
					"error", err,
					"key_file", config.TLSKeyFile)
			} else {
				p.proxyManager.SetTLSCredentials(certPEM, keyPEM)
				logger.Debug("Proxy manager TLS credentials configured for token signing")
			}
		}
	}

	// Wire up topology event flow: hunter/downstream managers → proxy manager → subscribers
	// This enables real-time topology updates to propagate upstream through the hierarchy
	p.hunterManager.SetTopologyPublisher(p.proxyManager)
	p.downstreamManager.SetTopologyPublisher(p.proxyManager)
	logger.Debug("Topology event flow wired",
		"hunter_manager", "connected",
		"downstream_manager", "connected")

	// Runtime wiring starts workers and publishes LI globals. Keep it after all
	// fallible constructor work and authentication of the configured stores.
	p.callCorrelator = NewCallCorrelator()
	p.initLIRuntime()
	p.sdpDiagnostics = newProcessorSDPDiagnostics()
	p.statsCollector.SetEventLossReportProvider(p.eventLossReportStatus)
	p.statsCollector.SetDNSNoticeProvider(p.dnsNoticeStatusProto)
	p.statsCollector.SetRouteProvider(func() *management.RouteStatus {
		route := &management.RouteStatus{PolicyReady: !p.filterProcessingBlocked()}
		if manager := p.upstreamManager; manager != nil {
			route.Configured = manager.Configured()
			route.Connected = manager.IsConnected()
			route.Endpoint = manager.ActiveAddress()
			route.UpstreamProcessorId = manager.GetUpstreamProcessorID()
			route.QueuedBatches = uint64(manager.QueueDepth())

		}
		// Counts and legacy mirrors use one detached observation. The lifetime
		// belongs to the processor, including periods without an active route.
		route.ForwardingCounters = p.forwardingSnapshot()
		if processorcount.ValidForwarding(route.ForwardingCounters) {
			route.DroppedBatches = route.ForwardingCounters.DroppedBatchAttempts
			route.DroppedPackets = route.ForwardingCounters.DroppedPacketProducts
		}
		return route
	})
	p.statsCollector.SetRawPacketProvider(p.rawPacketStatus)
	p.statsCollector.SetMediaRuleProvider(p.mediaRulesStatusProto)
	p.statsCollector.SetLearnedRuleProvider(p.learnedRulesStatusProto)
	p.statsCollector.SetPacketDuplicateProvider(p.packetDuplicateStatusProto)
	return p, nil
}

func shouldEmitStructuredLogs(config Config) bool {
	if config.LogConfig == nil || !config.LogConfig.Enabled || config.LogConfig.Directory == "" {
		return false
	}
	switch config.LogConfig.EmitStage {
	case "none":
		return false
	case "all":
		return true
	case "", "terminal":
		return config.UpstreamAddr == ""
	default:
		return false
	}
}

// RegisterEventSink subscribes an output-neutral sink and opts into local event
// analysis. It must be called before Start.
func (p *Processor) RegisterEventSink(sink events.Sink, kinds ...events.Kind) error {
	p.eventAnalysisMu.Lock()
	defer p.eventAnalysisMu.Unlock()
	hadRuntime := p.eventRuntime != nil
	if err := p.initializeEventAnalysisLocked(); err != nil {
		return err
	}
	if err := p.eventDispatcher.Register(sink, kinds...); err != nil {
		if !hadRuntime {
			p.eventRuntime.Close()
			p.eventRuntime = nil
		}
		return err
	}
	p.localEventAnalysis = true
	return nil
}

// SetProxyTLSCredentials sets TLS credentials on the proxy manager for authorization token signing.
// This method is primarily used for testing to configure TLS credentials after processor creation.
func (p *Processor) SetProxyTLSCredentials(cert, key []byte) {
	if p.proxyManager != nil {
		p.proxyManager.SetTLSCredentials(cert, key)
	}
}

// GetStats returns current statistics
func (p *Processor) GetStats() stats.Stats {
	return p.statsCollector.Get()
}

// SIPRetryTelemetry exposes bounded retry outcomes for processor and tap.
func (p *Processor) SIPRetryTelemetry() voip.SIPRetryTelemetry {
	if p == nil || p.callAggregator == nil {
		return voip.SIPRetryTelemetry{}
	}
	return p.callAggregator.RetryTelemetry()
}

func (p *Processor) sipRetryTelemetryProto() *management.SIPRetryTelemetry {
	stats := p.SIPRetryTelemetry()
	return &management.SIPRetryTelemetry{
		RetriesSeen: stats.RetriesSeen, RecoveredCalls: stats.RecoveredCalls,
		WindowExpiries: stats.WindowExpiries, RejectedAttempts: stats.RejectedAttempts,
		RejectedMedia: stats.RejectedMedia,
		Counters:      diagnosticMetadata(stats.CounterEpoch, stats.CountersSaturated),
	}
}

// SetPacketSource sets the packet source for the processor.
// This allows overriding the default GRPCSource for standalone/tap mode.
// Must be called before Start().
func (p *Processor) SetPacketSource(packetSource source.PacketSource) {
	p.eventAnalysisMu.Lock()
	p.packetSource = packetSource
	p.bindLocalEventClockLocked()
	p.eventAnalysisMu.Unlock()
	if localSource, ok := packetSource.(*source.LocalSource); ok {
		localSource.SetPacketDemand(p.needsPacketProcessing)
		localSource.SetRetainFragmentOriginals(p.config.WriteFile != "" || p.sessionOutputManager != nil && p.sessionOutputManager.writer != nil || p.autoRotatePcapWriter != nil)
	}
	p.RefreshLocalCallLifecycleObserver()
}

// RefreshLocalCallLifecycleObserver binds a newly installed native owner before
// capture admission. Replay compositions call it only after the old pass joins.
func (p *Processor) RefreshLocalCallLifecycleObserver() {
	if p.sessionOutputManager == nil {
		return
	}
	if localSource, ok := p.packetSource.(*source.LocalSource); ok {
		if owner := localSource.GetVoIPProcessor(); owner != nil {
			if owner == p.localCallObserverOwner {
				return
			}
			if owner.CheckedFileCorrelationEnabled() {
				// The native association has its own replay deadline. Grouped
				// writers retain their packet-driven completion and pass EOF.
				p.localCallObserverOwner = owner
				return
			}
			if localSource.IsFiniteReplay() || owner.LiveCorrelationIsolationEnabled() {
				observer := replayCallObserver{p: p, local: localSource}
				owner.AddLifecycleObserver(observer)
				if monitor, ok := p.sessionOutputManager.monitor.(*CallCompletionMonitor); ok && !localSource.IsFiniteReplay() {
					owner.SetLiveCompletionHandler(monitor.config.GracePeriod, observer.OnCallEnded)
				} else {
					owner.SetCompletionHandler(observer.OnCallEnded)
				}
			} else {
				owner.AddLifecycleObserver(p.sessionOutputManager)
				owner.SetCompletionHandler(p.sessionOutputManager.OnCallEnded)
			}
			p.localCallObserverOwner = owner
		}
	}

}

// AllowsCheckedFileVoIPCorrelation selects ordinary native tap ownership from
// the resolved runtime configuration.
func (p *Processor) AllowsCheckedFileVoIPCorrelation() bool {
	return !p.isLIEnabled() && !p.config.LIEnabled && !p.config.LIHandover.Enabled
}

// SetFilterTarget sets the filter target for the processor.
// This allows overriding the default HunterTarget for standalone/tap mode.
// Must be called before Start().
func (p *Processor) SetFilterTarget(target filtering.FilterTarget) {
	p.filterTarget = target
	if localTarget, ok := target.(*filtering.LocalTarget); ok {
		if _, local := p.packetSource.(*source.LocalSource); local {
			localTarget.SetCoordinator(p)
		}
	}
}

// ReconcileLocalFilterChange establishes a capture and producer-session
// boundary before a tap applies a durably committed desired policy change.
func (p *Processor) ReconcileLocalFilterChange(change filtering.LocalFilterChange) error {
	return p.reconcileLocalFilterChange(change, nil)
}

func (p *Processor) ReconcilePreparedLocalFilterChange(change filtering.LocalFilterChange, prepared sharedfilter.PreparedApplicationPolicy) error {
	if prepared == nil {
		return errors.New("local prepared policy is missing")
	}
	return p.reconcileLocalFilterChange(change, prepared)
}

func (p *Processor) reconcileLocalFilterChange(change filtering.LocalFilterChange, prepared sharedfilter.PreparedApplicationPolicy) error {
	p.localPolicyMu.Lock()
	defer p.localPolicyMu.Unlock()
	localSource, ok := p.packetSource.(*source.LocalSource)
	if !ok {
		return fmt.Errorf("local filter boundary requires a local packet source")
	}
	localTarget, ok := p.filterTarget.(*filtering.LocalTarget)
	if !ok {
		return fmt.Errorf("local filter boundary requires a local filter target")
	}
	ctx := p.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	boundaryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if baseline, ok := prepared.(sharedfilter.PreparedApplicationPolicyBaseline); ok {
		if err := baseline.ValidateBaseline(); err != nil {
			return err
		}
	}
	var rotation *events.PreparedProducerRotation
	if p.config.UpstreamForwardMode == "events" {
		var err error
		rotation, err = p.eventProducers.PrepareRotation(p.config.ProcessorID)
		if err != nil {
			return fmt.Errorf("prepare event producer rotation: %w", err)
		}
		defer rotation.Abort()
	}
	applicationPublished := false
	err := localSource.ApplyCapturePolicyBoundary(boundaryCtx, change.Next.BPFExpression, change.Next.CapturePredicate, func() error {
		if err := p.resetEventAnalysis(); err != nil {
			return fmt.Errorf("reset event analysis: %w", err)
		}
		if p.eventDispatcher != nil {
			if err := p.eventDispatcher.Flush(boundaryCtx); err != nil {
				return fmt.Errorf("flush old event session: %w", err)
			}
		}
		if rotation != nil && p.upstreamEventRouter != nil {
			if err := p.upstreamEventRouter.DrainAndRetire(boundaryCtx, p.config.ProcessorID, rotation.PreviousSessionID()); err != nil {
				return err
			}
		}

		var err error
		if prepared != nil {
			err = localTarget.ApplyPreparedApplicationPolicy(change.Next, prepared)
		} else {
			err = localTarget.ApplyApplicationPolicy(change.Next)
		}
		applicationPublished = err == nil || sharedfilter.IsPolicyPublished(err)
		if err != nil {
			return err
		}
		if rotation != nil {
			if err := rotation.Commit(); err != nil {
				return fmt.Errorf("publish event producer rotation: %w", err)
			}
		}
		return nil
	})
	if err != nil && applicationPublished && !sharedfilter.IsPolicyPublished(err) {
		err = &sharedfilter.PolicyPublicationError{Err: err}
	}
	if err != nil && p.cancel != nil {
		p.cancel() // fail closed: never continue a semantically mixed tap session
	}
	return err
}

// PublishLocalFilterMetadata updates current matcher references after semantic
// equality has been established, preserving capture and protocol owner lifetime.
func (p *Processor) PublishLocalFilterMetadata(policy filtering.LocalFilterPolicy) error {
	p.localPolicyMu.Lock()
	defer p.localPolicyMu.Unlock()
	target, ok := p.filterTarget.(*filtering.LocalTarget)
	if !ok {
		return fmt.Errorf("local metadata publication requires a local filter target")
	}
	return target.ApplyEquivalentApplicationPolicy(policy)
}

// PublishPreparedLocalFilterMetadata consumes the same target-owned matcher
// candidate without replacing capture or protocol owners.
func (p *Processor) PublishPreparedLocalFilterMetadata(policy filtering.LocalFilterPolicy, prepared sharedfilter.PreparedApplicationPolicy) error {
	p.localPolicyMu.Lock()
	defer p.localPolicyMu.Unlock()
	target, ok := p.filterTarget.(*filtering.LocalTarget)
	if !ok {
		return errors.New("local metadata publication requires a local filter target")
	}
	return target.ApplyPreparedEquivalentApplicationPolicy(policy, prepared)
}

// IsLocalMode returns true if the processor is using a local packet source
// rather than receiving packets from hunters via gRPC.
func (p *Processor) IsLocalMode() bool {
	_, isLocal := p.packetSource.(*source.LocalSource)
	return isLocal
}

// GetCaptureInterfaces returns the interfaces being captured if in local mode.
// Returns nil if not in local mode (i.e., receiving from hunters via gRPC).
func (p *Processor) GetCaptureInterfaces() []string {
	if localSource, ok := p.packetSource.(*source.LocalSource); ok {
		return localSource.Interfaces()
	}
	return nil
}

// GetTLSKeylogWriter returns the TLS keylog writer if configured.
// This allows TUI/display components to access session keys for decryption.
func (p *Processor) GetTLSKeylogWriter() *TLSKeylogWriter {
	return p.tlsKeylogWriter
}

// GetSuspiciousDomains returns domains with high DNS tunneling scores.
// Findings remain isolated by capture source, epoch and interface scope.
// Threshold is the minimum score (0.0-1.0) for a domain to be considered suspicious.
// Limit is the maximum number of domains to return, sorted by score descending.
// Returns nil if DNS tunneling detection is not enabled.
func (p *Processor) GetSuspiciousDomains(threshold float64, limit int) []dns.TunnelingReport {
	p.eventAnalysisMu.RLock()
	defer p.eventAnalysisMu.RUnlock()
	if p.eventRuntime == nil {
		return nil
	}
	return p.eventRuntime.SuspiciousDomains(threshold, limit)
}

// SynthesizeVirtualHunter creates a synthetic ConnectedHunter representing
// the local capture for TAP nodes. Returns nil if not in local mode.
// This allows TAP node capture statistics to be displayed in the TUI
// using the existing hunter infrastructure.
func (p *Processor) SynthesizeVirtualHunter() *management.ConnectedHunter {
	localSource, ok := p.packetSource.(*source.LocalSource)
	if !ok {
		return nil
	}

	stats := localSource.Stats()
	eventRuntimeStats := p.eventAnalysisStats()
	var eventDispatcherStats events.Stats
	if p.eventDispatcher != nil {
		eventDispatcherStats = p.eventDispatcher.Stats()
	}
	if eventDispatcherStats.CountersSaturated || eventRuntimeStats.OwnedCountersSaturated || eventRuntimeStats.RetentionCountersSaturated || eventRuntimeStats.AssociationCountersSaturated || p.eventAnalysisCountersSaturated.Load() {
		localSource.MarkCountersSaturated()
		stats.CountersSaturated = true
	}
	upstreamLosses := p.forwardingEventLosses()
	if upstreamLosses.CountersSaturated {
		localSource.MarkCountersSaturated()
		stats.CountersSaturated = true
	}
	sum := func(values ...uint64) uint64 {
		total, overflow := counterutil.Sum(values...)
		if overflow {
			localSource.MarkCountersSaturated()
			stats.CountersSaturated = true
		}
		return total
	}
	captureLosses := sum(stats.CaptureBufferRegularDrops, stats.CaptureBufferSIPDrops, upstreamLosses.Capture)
	analysisLosses := sum(eventRuntimeStats.Invalid, eventRuntimeStats.Dropped, eventRuntimeStats.ReassemblyEvicted, eventRuntimeStats.ReassemblyRejected, eventRuntimeStats.ReassemblyAborts, upstreamLosses.Analysis)
	queueLosses := sum(eventDispatcherStats.Dropped, eventDispatcherStats.SinkDropped, upstreamLosses.Queue)
	var selectionRevalidationRejected *uint64
	if stats.SelectionRevalidationRejectedPacketProductsKnown {
		selectionRevalidationRejected = proto.Uint64(stats.SelectionRevalidationRejectedPacketProducts)
	}
	var queuedBoundaryRefused *uint64
	if stats.QueuedBoundaryRefusedPacketProductsKnown {
		queuedBoundaryRefused = proto.Uint64(stats.QueuedBoundaryRefusedPacketProducts)
	}
	var countersSaturated *bool
	if stats.CountersSaturatedKnown {
		countersSaturated = proto.Bool(stats.CountersSaturated)
	}
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "localhost"
	}

	// Calculate connected duration from start time
	durationNs := time.Now().UnixNano() - stats.StartTime.UnixNano()
	durationSec := uint64(durationNs / 1e9) // #nosec G115

	// Build capabilities based on protocol mode
	caps := &management.HunterCapabilities{}
	switch localSource.GetProtocolMode() {
	case "voip":
		caps.FilterTypes = []string{"sip_user", "phone_number", "call_id", "codec", "sip_uri"}
	case "dns":
		caps.FilterTypes = []string{"dns_domain"}
	case "email":
		caps.FilterTypes = []string{"email_address", "email_subject"}
	case "http":
		caps.FilterTypes = []string{"http_host", "http_path"}
	case "tls":
		caps.FilterTypes = []string{"tls_sni", "tls_ja3", "tls_ja3s", "tls_ja4"}
	default: // "generic"
		caps.FilterTypes = []string{"bpf", "ip_address"}
	}

	if localSource.SupportsRADIUS() {
		caps.RadiusFilterVersion = 1
		caps.FilterTypes = append(caps.FilterTypes, "radius_username", "radius_mac", "radius_attribute", "radius_compound")
	}

	// Get active filter count
	var activeFilters uint32
	if p.filterTarget != nil {
		activeFilters = uint32(len(p.filterTarget.GetActiveFilters())) // #nosec G115
	}
	pcapStats := p.sessionOutputManager.Telemetry()

	status := management.HunterStatus_STATUS_WARNING
	if localSource.CaptureReady() && !p.filterProcessingBlocked() {
		status = management.HunterStatus_STATUS_HEALTHY
	}
	return &management.ConnectedHunter{
		HunterId:             p.config.ProcessorID + "-local",
		SourceStatsReported:  proto.Bool(true),
		Hostname:             hostname,
		Status:               status,
		ConnectedDurationSec: durationSec,
		LastHeartbeatNs:      time.Now().UnixNano(),
		Stats: &management.HunterStats{RtpEbpf: admissiontelemetry.ToProtoPointer(stats.MediaAdmission),
			CounterEpoch: stats.CounterEpoch, CountersSaturated: countersSaturated,
			PacketsCaptured: stats.PacketsCaptured,
			ForwardingMetadataEncodingErrorPacketProducts:   stats.ForwardingMetadataEncodingErrorPacketProducts,
			NativeOriginalConversionFailedAttempts:          stats.NativeOriginalConversionFailedAttempts,
			NativeSipMetadataRetentionRefusedPacketProducts: stats.NativeSIPMetadataRetentionRefusedPacketProducts,
			ApplicationFilterRejectedPacketProducts:         stats.ApplicationFilterRejectedPacketProducts,

			// Local capture has no forwarding hop, so matched == forwarded.
			PacketsMatched:                              stats.PacketsForwarded,
			PacketsForwarded:                            stats.PacketsForwarded,
			PacketsDropped:                              stats.PacketsDropped,
			CaptureBufferRegularDrops:                   stats.CaptureBufferRegularDrops,
			CaptureBufferSipDrops:                       stats.CaptureBufferSIPDrops,
			CaptureBufferSipDemotions:                   stats.CaptureBufferSIPDemotions,
			BatchChannelDrops:                           stats.BatchChannelDrops,
			BatchQueueRefusedPacketProducts:             proto.Uint64(stats.BatchQueueRefusedPacketProducts),
			ForwardingPayloadRefusedPacketProducts:      stats.ForwardingPayloadRefusedPacketProducts,
			ForwardingMetadataRefusedPacketProducts:     stats.ForwardingMetadataRefusedPacketProducts,
			SelectedPacketProducts:                      proto.Uint64(stats.SelectedPacketProducts),
			CaptureQueueRetiredPacketProducts:           proto.Uint64(stats.CaptureQueueRetiredPacketProducts),
			SelectionRevalidationRejectedPacketProducts: selectionRevalidationRejected,
			PrequeueBoundaryRefusedPacketProducts:       stats.PrequeueBoundaryRefusedPacketProducts,
			NativeAnalysisLostOriginalRecords:           stats.NativeAnalysisLostOriginalRecords,
			QueuedBoundaryRefusedPacketProducts:         queuedBoundaryRefused,
			ShutdownDiscardedPacketProducts:             stats.ShutdownDiscardedPacketProducts,
			RetirementDiscards:                          proto.Uint64(stats.RetirementDiscards),
			CaptureBufferRegularLen:                     stats.CaptureBufferRegularLen,
			CaptureBufferRegularCapacity:                stats.CaptureBufferRegularCapacity,
			CaptureBufferSipLen:                         stats.CaptureBufferSIPLen,
			CaptureBufferSipCapacity:                    stats.CaptureBufferSIPCapacity,
			CaptureBufferOutputLen:                      stats.CaptureBufferOutputLen,
			CaptureBufferOutputCapacity:                 stats.CaptureBufferOutputCapacity,
			ActiveFilters:                               activeFilters,
			CpuPercent:                                  float32(stats.CPUPercent),
			CpuCapacityCores:                            stats.CPUCapacityCores,
			MetricsSampleTimeNs:                         stats.MetricsSampleTimeNS,
			MemoryRssBytes:                              stats.MemoryRSSBytes,
			MemoryLimitBytes:                            stats.MemoryLimitBytes,
			MemoryRssAvailable:                          stats.MemoryRSSAvailable,
			MemoryLimitState:                            management.MemoryLimitState(stats.MemoryLimitState),
			RtpOwnershipUnresolved:                      stats.RTPOwnershipUnresolved,
			RtpOwnershipAmbiguous:                       stats.RTPOwnershipAmbiguous,
			IdentityInheritanceSuppressed:               stats.IdentityInheritanceSuppressed,
			CaptureLosses:                               captureLosses,
			AnalysisLosses:                              analysisLosses,
			QueueLosses:                                 queueLosses,
			UnsupportedKindLosses:                       upstreamLosses.UnsupportedKind,
			TransportLosses:                             upstreamLosses.Transport,
			TcpEstablishedIdleRetentions:                stats.TCPEstablishedIdleRetentions,
			TcpPreRearmDiscardedChunks:                  stats.TCPPreRearmDiscardedChunks,
			TcpRearmRejectedChunks:                      stats.TCPRearmRejectedChunks,
			TcpRearmKeepaliveChunks:                     stats.TCPRearmKeepaliveChunks,
			TcpOrphanControls:                           stats.TCPOrphanControls,
			TcpAcceptRejectedControls:                   stats.TCPAcceptRejectedControls,
			TcpReplacementDroppedBytes:                  stats.TCPReplacementDroppedBytes,
			TcpCounters:                                 processorcount.CloneMetadata(stats.TCPCounters),
			PacketQueues:                                types.ClonePacketQueueTelemetry(stats.PacketQueues),
			Fragments:                                   types.CloneFragmentTelemetry(stats.Fragments),
			Detector:                                    detectortelemetry.Snapshot(p.detector),
			PcapWriter:                                  pcapTelemetryProto(pcapStats),
		},
		Interfaces:   localSource.Interfaces(),
		Capabilities: caps,
	}
}

func (p *Processor) pcapWriterTelemetryProto() *management.PcapWriterTelemetry {
	return pcapTelemetryProto(p.sessionOutputManager.Telemetry())
}

func pcapTelemetryProto(stats PcapWriterTelemetry) *management.PcapWriterTelemetry {
	return &management.PcapWriterTelemetry{
		ActiveWriters:              stats.ActiveWriters,
		Tombstones:                 stats.Tombstones,
		ProtocolFinalizations:      stats.ProtocolFinalizations,
		IdleFinalizations:          stats.IdleFinalizations,
		CapacityFinalizations:      stats.CapacityFinalizations,
		ManualFinalizations:        stats.ManualFinalizations,
		SuppressedLatePackets:      stats.SuppressedLatePackets,
		TombstoneCapacityEvictions: stats.TombstoneCapacityEvictions,
		FilenameCollisions:         stats.FilenameCollisions,
		CallbackFailures:           stats.CallbackFailures,
		WriterCounters:             diagnosticMetadata(stats.CounterEpoch, stats.CountersSaturated),
		LifecycleCounters:          diagnosticMetadata(stats.LifecycleCounterEpoch, stats.LifecycleCountersSaturated),
	}
}

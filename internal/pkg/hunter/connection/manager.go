//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/eventloss"
	"github.com/endorses/lippycat/internal/pkg/eventregistration"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/failover"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/filterregistration"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/endorses/lippycat/internal/pkg/tlsutil"
	"github.com/endorses/lippycat/internal/pkg/version"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/protobuf/proto"
)

// Config contains connection manager configuration
type Config struct {
	// PreparePacketAccess captures one raw stream's access owner before readiness.
	// Factory/commit callbacks must not reenter manager locks or wait for workers
	// that may need them. Authenticate runs outside ownership locks.
	PreparePacketAccess func(data.DataService_StreamPacketsClient) (PacketAccessAttempt, error)
	// PacketAccessReady runs after readiness and access publication, outside
	// ownership locks and before policy or forwarding setup. It may construct
	// deferred local analysis, but must honor the bounded setup context.
	PacketAccessReady func(context.Context) error
	// PrepareEventAccess captures a producer's durable access decision before
	// authenticating its stream. Hooks must not acquire source/policy locks or
	// replace the forwarder; the connection owner invokes them while pinned.
	PrepareEventAccess func(*eventforwarding.Client) (EventAccessAttempt, error)
	// HasTerminalFault observes the run owner without mutating its state.
	HasTerminalFault func() bool
	// HasSourceFault reports finite input failure while accepted output drains.
	HasSourceFault func() bool
	// PacketPassRetryAllowed restricts payload-only recovery to sealed custody.
	PacketPassRetryAllowed func() bool
	PacketPassRetryTimeout time.Duration
	// RetainedOutputOnly reconnects custody without configuring a capture source.
	RetainedOutputOnly bool
	// CaptureAuthorityAllowed is a pure current-eligibility observation, not
	// capture admission. A false result is a recoverable health warning.
	CaptureAuthorityAllowed func(time.Time) bool
	// CaptureActivated observes source activation without waiting on source
	// lifecycle locks. Nil preserves the contract of connection-only embedders.
	CaptureActivated func() bool
	// CaptureCompleted observes final source completion without changing ownership.
	CaptureCompleted func() bool
	// OnTerminalError must return promptly without joining connection workers.
	OnTerminalError  func(error)
	ProcessorAddr    string
	Processors       []failover.Endpoint
	Failover         failover.Config
	OnEndpoint       func(context.Context, failover.Endpoint) error
	OpenMediaRules   func(lifetimeCtx, setupCtx context.Context, conn grpc.ClientConnInterface) (func() error, error)
	OpenPacketStream func(lifetimeCtx, setupCtx context.Context, conn grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error)
	// PreserveFragmentOriginals requires every finite replay destination to select the original-fragment profile.
	PreserveFragmentOriginals bool
	// PreserveTCPOriginals requires the authenticated finite TCP replay profile,
	// including recovery from previously prepared reliable storage.
	PreserveTCPOriginals bool
	// PreserveFragmentedTCPOriginals selects the TCP sidecar with IP fragment membership.
	PreserveFragmentedTCPOriginals bool
	// PreserveLiveTCPOriginals requires authenticated live packet readiness.
	PreserveLiveTCPOriginals bool
	// PreserveLiveFragmentOriginals requires the authenticated live packet profile.
	PreserveLiveFragmentOriginals bool
	// BestEffortReplayIdentity requires explicit file provenance on the ordinary
	// packet stream. The producer supplies the current pass's transport labels,
	// which this stream keeps fixed once it opens.
	BestEffortReplayIdentity func() (packetwire.BestEffortReplayIdentity, error)
	HunterID                 string
	APIKey                   string // Optional processor credential; never include in diagnostics.
	Interfaces               []string
	BufferSize               int
	BatchSize                int
	BatchTimeout             time.Duration
	SlowInterval             time.Duration
	VoIPMode                 bool // Determines filter capabilities advertised to processor (legacy)
	// Filter capabilities advertised to processor
	InventoryEnabled     bool
	DNSNoticesEnabled    bool
	IncludeHTTPHeaders   bool // Fixed sensitive enrichment declaration for this run.
	SSHEnabled           bool
	RADIUSIngress        bool     // Observation-aware capture and provenance transport are installed.
	HTTPSelection        bool     // Concrete completed HTTP selection is installed; generic defaults remain false.
	SupportedFilterTypes []string // If set, overrides VoIPMode-based defaults
	// TLS settings
	TLSEnabled            bool
	TLSCertFile           string
	TLSKeyFile            string
	TLSCAFile             string
	TLSSkipVerify         bool
	TLSServerNameOverride string
	// Reconnection
	MaxReconnectAttempts   int
	ForwardMode            string
	EventFallbackToPackets bool
	RequiredEventKinds     []eventsv1.EventKind
	EventSpoolMaxBytes     uint64
	EventSpoolMaxAge       time.Duration
}

// EventAccessAttempt belongs to one stream authentication attempt. Accepted runs
// after verified Open and local setup release; Rejected receives only a sealed
// authorization failure from that same verified stream.
type EventAccessAttempt struct {
	Accepted func() error
	Rejected func(destinationaccess.Reason) error
}

// StatsCollector interface for statistics access
type StatsCollector interface {
	GetCaptured() uint64
	GetForwarded() uint64
	GetMatched() uint64
	GetDropped() uint64
	GetAll() (captured, matched, forwarded, dropped, bufferBytes uint64)
	ToProto(activeFilters uint32) *management.HunterStats
}

// FilterManager interface for filter management
type FilterManager interface {
	GetFilterCount() int
	SetInitialFilters(filters []*management.Filter) error
	ApplyPendingInitial()
	Subscribe(ctx, connCtx context.Context, mgmtClient management.ManagementServiceClient)
}

// CaptureManager interface for capture management
type CaptureManager interface {
	GetPacketBuffer() *capture.PacketBuffer
}

// ForwardingManagerFactory creates forwarding managers for new connections
type ForwardingManagerFactory interface {
	CreateForwardingManager(connCtx context.Context, stream data.DataService_StreamPacketsClient) *forwarding.Manager
}

// CheckedForwardingManagerFactory reports construction failure before a route
// can publish its producer or apply pending capture policy. Legacy factories
// remain supported, with their returned owner's initialization error checked.
type CheckedForwardingManagerFactory interface {
	CreateForwardingManagerChecked(connCtx context.Context, stream data.DataService_StreamPacketsClient) (*forwarding.Manager, error)
}

// Manager handles processor connection lifecycle
type Manager struct {
	config Config

	// Public client/sender snapshots are protected across generation replacement.
	clientsMu sync.RWMutex

	// gRPC connections
	dataConn       *grpc.ClientConn
	managementConn *grpc.ClientConn
	dataClient     data.DataServiceClient
	mgmtClient     management.ManagementServiceClient
	eventClient    eventsv1.EventServiceClient

	// Packet streaming
	packetOperationMu       sync.Mutex
	packetTransitionMu      sync.Mutex
	packetTransitionVersion atomic.Uint64
	packetMu                sync.Mutex
	packetPass              *packetPass
	stream                  data.DataService_StreamPacketsClient
	streamMu                sync.Mutex
	packetStreamOwner       *packetStreamOwner

	// Managers
	statsCollector     StatsCollector
	filterManager      FilterManager
	captureManager     CaptureManager
	forwardingFactory  ForwardingManagerFactory
	forwardingManager  *forwarding.Manager
	flowControlHandler func(*data.StreamControl)
	eventForwarder     *eventforwarding.Client
	eventForwarderMu   sync.RWMutex
	acceptedPayload    atomic.Int32
	acceptedMode       management.ForwardingMode
	packetModeAccepted bool // Sticky registration choice, owned by the connection manager.
	modeReady          chan management.ForwardingMode
	startupError       chan error

	statusMu                sync.RWMutex
	status                  Status
	endpoint                failover.Endpoint
	setupCtx                context.Context
	registrationAdmissionMu sync.Mutex
	hadReadyRegistration    atomic.Bool
	registration            *management.RegistrationResponse
	heartbeatGeneration     []byte
	heartbeatMu             sync.Mutex
	heartbeatLane           *heartbeatLane
	heartbeatChanged        chan struct{}
	firstControl            *data.StreamControl

	candidateKinds   []eventsv1.EventKind
	eventSetupCommit func() error
	mediaRulesRun    func() error

	// Reconnection
	reconnectAttempts int
	reconnecting      bool
	reconnectMu       sync.Mutex

	// Control
	ctx                context.Context
	cancel             context.CancelFunc
	connCtx            context.Context
	connCancel         context.CancelFunc
	connWg             sync.WaitGroup
	generation         atomic.Uint64
	finalStatus        atomic.Pointer[finalStatusOwner]
	setupOwner         atomic.Pointer[connectionSetupOwner]
	sourceCtx          context.Context
	sourceMu           sync.Mutex
	sourceQuiescing    bool
	sourceSetupActive  bool
	sourceSetupOwner   *connectionSetupOwner // sourceMu; initial setup sentinel
	activeHeartbeat    atomic.Pointer[heartbeatLane]
	sourceGeneration   context.Context
	sourceCancel       context.CancelFunc
	sourceUnlink       func() bool
	sourceWg           sync.WaitGroup
	sourceJoined       chan struct{}
	forwardingPolicyMu sync.Mutex // pins a forwarding generation across policy/source boundaries

	// Transport test seams. Production uses the default dialer and shutdown path.
	dialClient func(string, ...grpc.DialOption) (*grpc.ClientConn, error)
	// Test clock, set before workers start; nil preserves the production ticker.
	heartbeatTicks      <-chan time.Time
	forwardingExitGrace time.Duration
	closeDataTransport  func() error
}

func (m *Manager) SetEventForwarder(client *eventforwarding.Client) {
	m.eventForwarderMu.Lock()
	defer m.eventForwarderMu.Unlock()
	m.eventForwarder = client
}

func (m *Manager) getEventForwarder() *eventforwarding.Client {
	m.eventForwarderMu.RLock()
	defer m.eventForwarderMu.RUnlock()
	return m.eventForwarder
}

const defaultForwardingExitGrace = time.Second

// New creates a new connection manager
func New(
	config Config,
	statsCollector StatsCollector,
	filterManager FilterManager,
	captureManager CaptureManager,
	forwardingFactory ForwardingManagerFactory,
	flowControlHandler func(*data.StreamControl),
) *Manager {

	return &Manager{
		config:             config,
		statsCollector:     statsCollector,
		filterManager:      filterManager,
		captureManager:     captureManager,
		forwardingFactory:  forwardingFactory,
		flowControlHandler: flowControlHandler,
		reconnectAttempts:  0,
		reconnecting:       false,
		modeReady:          make(chan management.ForwardingMode, 1),
		startupError:       make(chan error, 1),
	}
}

func (m *Manager) WaitAcceptedMode(ctx context.Context) (management.ForwardingMode, error) {
	select {
	case mode := <-m.modeReady:
		return mode, nil
	case err := <-m.startupError:
		return 0, err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// Start begins connection management
func (m *Manager) Start(ctx context.Context, wg *sync.WaitGroup) {
	m.StartWithSourceContext(ctx, ctx, wg)
}

// StartWithSourceContext separates source workers from the control lifetime so
// a final status can be acknowledged after source ownership has been joined.
func (m *Manager) StartWithSourceContext(controlCtx, sourceCtx context.Context, wg *sync.WaitGroup) {
	m.ctx, m.cancel = context.WithCancel(controlCtx)
	m.sourceCtx = sourceCtx
	wg.Add(1)
	go m.connectionManager(wg)
}

// Stop stops the connection manager
func (m *Manager) Stop() {
	if m.cancel != nil {
		m.cancel()
	}
}

// GetMgmtClient returns the management client
func (m *Manager) GetMgmtClient() management.ManagementServiceClient {
	m.clientsMu.RLock()
	defer m.clientsMu.RUnlock()
	return m.mgmtClient
}

// GetDataClient returns the data client
func (m *Manager) GetDataClient() data.DataServiceClient {
	m.clientsMu.RLock()
	defer m.clientsMu.RUnlock()
	return m.dataClient
}

// GetStream returns the current stream
func (m *Manager) GetStream() data.DataService_StreamPacketsClient {
	m.streamMu.Lock()
	defer m.streamMu.Unlock()
	return m.stream
}

// GetForwardingManager returns the current forwarding manager (nil if not connected)
func (m *Manager) GetForwardingManager() *forwarding.Manager {
	m.clientsMu.RLock()
	defer m.clientsMu.RUnlock()
	return m.forwardingManager
}

// WithForwardingManager pins the current packet producer until operation returns.
// Construction, retirement and successor publication use the same gate;
// callbacks never run under clientsMu. With no route, operation receives nil so
// an unstarted fallback stays serialized with factory configuration snapshots.
// The generation context cancels drains if this route ends.
func (m *Manager) WithForwardingManager(operation func(context.Context, *forwarding.Manager) error) (bool, error) {
	m.forwardingPolicyMu.Lock()
	defer m.forwardingPolicyMu.Unlock()
	m.clientsMu.RLock()
	forwarder := m.forwardingManager
	m.clientsMu.RUnlock()
	if forwarder == nil {
		ctx := m.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		return false, operation(ctx, nil)
	}
	m.reconnectMu.Lock()
	ctx := m.connCtx
	m.reconnectMu.Unlock()
	if sourceCtx := m.sourceContext(); sourceCtx != nil {
		ctx = sourceCtx
	}
	if ctx == nil || ctx.Err() != nil {
		return true, errors.New("packet forwarding generation is no longer available")
	}
	return true, operation(ctx, forwarder)
}

// MarkDisconnected marks the connection as disconnected and triggers reconnection
func (m *Manager) MarkDisconnected() {
	m.markSourceGenerationDisconnected(m.generation.Load())
}

// markGenerationDisconnected cancels only the connection generation which
// observed the failure. A late callback from an old sender must never tear
// down its successor.
func (m *Manager) markGenerationDisconnected(generation uint64) {
	m.reconnectMu.Lock()

	logger.Debug("MarkDisconnected() called", "already_reconnecting", m.reconnecting)

	if generation != m.generation.Load() || m.reconnecting {
		// Already reconnecting
		logger.Debug("MarkDisconnected: already reconnecting, ignoring")
		m.reconnectMu.Unlock()
		return
	}

	// A pinned replay or sealed sender can recover only its payload stream.
	// Reopening the registration would give its capture a fresh authority lifetime.
	if !m.setupFenced() && m.hasReadyBestEffortReplay() {
		m.reconnecting = true
		m.reconnectMu.Unlock()
		m.publishTerminal(errors.New("authenticated registration lost during best-effort replay"))
		return
	}
	if !m.setupFenced() && m.config.PacketPassRetryAllowed != nil && m.config.PacketPassRetryAllowed() {
		m.reconnecting = true
		m.reconnectMu.Unlock()
		m.publishTerminal(errors.New("authenticated registration lost during sealed packet retirement"))
		return
	}
	m.reconnecting = true
	cancel := m.connCancel
	m.reconnectMu.Unlock()
	logger.Warn("Connection lost, will attempt reconnection")
	if cancel != nil {
		cancel()
	}
}

// Status is a race-safe snapshot of endpoint selection, independent of legacy
// scalar configuration. Candidate addresses are copied on every read.
type Status struct {
	Candidates             []failover.Endpoint
	ActiveEndpoint         string
	AttemptEndpoint        string
	State                  string
	Reason                 string
	LastConnected          time.Time
	Failovers              uint64
	FailoverCountSaturated bool
}

func (m *Manager) Status() Status {
	m.statusMu.RLock()
	defer m.statusMu.RUnlock()
	snapshot := m.status
	snapshot.Candidates = append([]failover.Endpoint(nil), snapshot.Candidates...)
	return snapshot
}

// connectionManager is the sole owner of transport generations and selection.
func (m *Manager) connectionManager(wg *sync.WaitGroup) {
	defer wg.Done()
	defer func() {
		m.markStopping()
		m.cleanup()
		m.markStopped()
	}()
	endpoints, err := failover.NormalizeEndpoints(m.config.ProcessorAddr, m.config.Processors)
	if err != nil {
		m.failStartup(err)
		return
	}
	cfg, err := failover.NormalizeConfig(m.config.Failover)
	if err != nil {
		m.failStartup(err)
		return
	}
	if len(endpoints) == 0 {
		m.failStartup(errors.New("at least one processor is required"))
		return
	}
	if err := ValidateSecurityConfig(m.config); err != nil {
		m.failStartup(err)
		return
	}
	m.statusMu.Lock()
	m.status.Candidates = append([]failover.Endpoint(nil), endpoints...)
	m.statusMu.Unlock()
	selector := failover.NewSelector(endpoints, cfg)
	var previous string
	for m.ctx.Err() == nil {
		if m.finalStatus.Load() != nil {
			<-m.ctx.Done()
			return
		}
		if err := m.packetRegistrationRenewalError(); err != nil {
			m.publishTerminal(err)
			return
		}
		endpoint, index, wait := selector.Next(time.Now())
		if wait > 0 {
			m.setCooldownSelection()
			timer := time.NewTimer(wait)
			select {
			case <-m.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		m.packetMu.Lock()
		if m.packetPass != nil {
			m.packetPass.cancel()
			m.packetPass = nil
		}
		m.packetMu.Unlock()
		m.registration = nil
		m.heartbeatGeneration = nil
		m.endpoint = endpoint
		m.setSelection("connecting", endpoint.Address, "attempting processor")
		m.reconnectMu.Lock()
		m.connCtx, m.connCancel = context.WithCancel(m.ctx)
		m.reconnecting = false
		generation := m.generation.Add(1)
		m.reconnectMu.Unlock()
		if !m.beginSourceSetup() {
			<-m.ctx.Done()
			return
		}
		attemptCtx, cancelAttempt := context.WithTimeout(m.sourceContext(), cfg.AttemptTimeout)
		m.setupCtx = attemptCtx
		var err error
		if m.config.OnEndpoint != nil {
			err = m.config.OnEndpoint(attemptCtx, endpoint)
		}
		if err == nil {
			err = m.connectAndRegister()
		}
		cancelAttempt()
		m.setupCtx = nil
		if err != nil {
			stop := m.recordAttemptFailure(endpoint.Address, err)
			m.cleanup()
			selector.Failed(index, time.Now())
			logger.Warn("Processor connection attempt failed", "processor", endpoint.Address, "error", err)
			if stop {
				return
			}
			continue
		}

		if m.finalStatus.Load() != nil {
			m.cleanup()
			continue
		}
		if m.acceptedMode == management.ForwardingMode_FORWARDING_MODE_PACKETS {
			m.forwardingPolicyMu.Lock()
			forwarder, err := m.createForwardingManager(m.packetContext(), m.stream)
			if err != nil {
				m.forwardingPolicyMu.Unlock()
				stop := m.recordAttemptFailure(endpoint.Address, err)
				// A checked factory may return an unpublished sender with its
				// error. It must join before retiring this transport's payload.
				m.cleanupWithForwarder(forwarder)
				selector.Failed(index, time.Now())
				logger.Warn("Forwarding manager construction failed", "processor", endpoint.Address, "error", err)
				if stop {
					return
				}
				continue
			}
			packetOwner := m.packetPassSnapshot()
			forwarder.SetDisconnectCallback(func() {
				m.markPacketPassDisconnected(packetOwner, generation)
			})
			m.clientsMu.Lock()
			m.forwardingManager = forwarder
			m.clientsMu.Unlock()
			if m.firstControl != nil {
				forwarder.HandleFlowControl(m.firstControl)
			}
			m.firstControl = nil
			// The old-policy consumer must run while pending policy drains source
			// admission. The network sender remains gated until publication succeeds.
			m.launchPacketWorker(func() {
				var worker sync.WaitGroup
				worker.Add(1)
				forwarder.ForwardPackets(&worker)
			})
			m.forwardingPolicyMu.Unlock()
			m.launchPacketWorker(m.handleStreamControl)
		}
		var startHistoricalReplay func() error
		if m.acceptedMode == management.ForwardingMode_FORWARDING_MODE_EVENTS && m.eventSetupCommit != nil {
			oldForwarder := m.getEventForwarder()
			commitHistorical := m.eventSetupCommit
			generationCtx := m.connCtx
			startHistoricalReplay = func() error {
				if generationCtx.Err() != nil || m.generation.Load() != generation || m.getEventForwarder() != oldForwarder {
					return errors.New("historical event replay generation or producer changed")
				}
				return commitHistorical()
			}
		}
		if !m.config.RetainedOutputOnly {
			var pendingErr error
			if policy, ok := m.filterManager.(interface{ ApplyPendingInitialWithHistoricalReplay(func() error) error }); ok {
				pendingErr = policy.ApplyPendingInitialWithHistoricalReplay(startHistoricalReplay)
			} else if policy, ok := m.filterManager.(interface{ ApplyPendingInitialE() error }); ok {
				pendingErr = policy.ApplyPendingInitialE()
			} else {
				m.filterManager.ApplyPendingInitial()
			}
			if pendingErr != nil {
				stop := m.recordAttemptFailure(endpoint.Address, pendingErr)
				logger.Error("Failed to apply processor policy", "processor", endpoint.Address, "error", pendingErr)
				m.cleanup()
				selector.Failed(index, time.Now())
				if stop {
					return
				}
				continue
			}
			// Successful policy rotation may deliberately replace the producer and
			// cancel this generation. Reconnect that route without publishing it ready.
			if m.connCtx.Err() != nil {
				m.cleanup()
				selector.Connected(index)
				selector.Disconnected(index)
				continue
			}
			if m.eventSetupCommit != nil {
				if err := m.eventSetupCommit(); err != nil {
					stop := m.recordAttemptFailure(endpoint.Address, err)
					logger.Error("Failed to commit event ingress readiness", "error", err)
					m.cleanup()
					selector.Failed(index, time.Now())
					if stop {
						return
					}
					continue
				}
			}
		}

		// Install all accepted control owners before publishing readiness. The
		// setup slot's commit orders this exact route against BeginDrain.
		if run := m.mediaRulesRun; run != nil {
			sourceCtx := m.sourceContext()
			m.launchSourceWorker(func() {
				ctx := sourceCtx
				if err := run(); err != nil && ctx.Err() == nil {
					logger.Error("Temporary media rule subscription failed", "error", err)
					m.markSourceGenerationDisconnected(generation)
				}
			})
		}
		if !m.config.RetainedOutputOnly {
			m.startFilterSubscription()
		}
		m.connWg.Add(1)
		heartbeatOwner := m.snapshotHeartbeatOwner()
		go m.sendHeartbeatsFor(heartbeatOwner)
		if !m.finishSourceSetup() || m.sourceContext().Err() != nil || m.connCtx.Err() != nil {
			m.cleanup()
			continue
		}
		var replayForwarder *forwarding.Manager
		if m.acceptedMode == management.ForwardingMode_FORWARDING_MODE_PACKETS {
			forwarder := m.GetForwardingManager()
			if m.config.BestEffortReplayIdentity == nil {
				forwarder.ReleaseAdmission()
			} else {
				replayForwarder = forwarder
			}
		}
		selector.Connected(index)
		m.reconnectAttempts = 0
		m.reconnectMu.Lock()
		m.reconnecting = false
		m.reconnectMu.Unlock()
		m.statusMu.Lock()
		if previous != "" && previous != endpoint.Address {
			var overflow bool
			m.status.Failovers, overflow = counterutil.Sum(m.status.Failovers, 1)
			m.status.FailoverCountSaturated = m.status.FailoverCountSaturated || overflow
		}
		previous = endpoint.Address
		m.status.ActiveEndpoint = endpoint.Address
		m.status.State = "connected"
		m.status.Reason = "registration and ingress ready"
		m.status.LastConnected = time.Now()
		m.statusMu.Unlock()
		m.hadReadyRegistration.Store(true)
		if replayForwarder != nil {
			// A payload attempt must see the fence against renewing this
			// registration, even if the disconnect races ready publication.
			replayForwarder.ReleaseAdmission()
		}
		m.publishAcceptedMode()
		m.monitorConnection()
		m.cleanup()
		m.statusMu.Lock()
		m.status.ActiveEndpoint = ""
		m.statusMu.Unlock()
		selector.Disconnected(index)
	}
}

func (m *Manager) createForwardingManager(ctx context.Context, stream data.DataService_StreamPacketsClient) (*forwarding.Manager, error) {
	if m.forwardingFactory == nil {
		return nil, errors.New("packet forwarding manager factory is required")
	}
	var owner *forwarding.Manager
	var err error
	if checked, ok := m.forwardingFactory.(CheckedForwardingManagerFactory); ok {
		owner, err = checked.CreateForwardingManagerChecked(ctx, stream)
	} else {
		owner = m.forwardingFactory.CreateForwardingManager(ctx, stream)
	}
	if err != nil {
		return owner, fmt.Errorf("construct packet forwarding manager: %w", err)
	}
	if owner == nil {
		return nil, errors.New("packet forwarding manager factory returned no owner")
	}
	if err := owner.InitError(); err != nil {
		return owner, fmt.Errorf("initialize packet forwarding manager: %w", err)
	}
	return owner, nil
}

func (m *Manager) failStartup(err error) {
	m.publishTerminal(err)
	logger.Error("Processor connection configuration failed", "error", err)
}

func (m *Manager) setSelection(state, endpoint, reason string) {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	if m.status.State == "terminal" {
		return
	}
	m.status.State, m.status.AttemptEndpoint, m.status.Reason = state, endpoint, reason
}

// A cooldown is the durable observation window for the last failed attempt.
// Replacing its reason immediately makes capability/authorization failures
// visible only for the few instructions between retrying and waiting.
func (m *Manager) setCooldownSelection() {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	if m.status.State == "terminal" {
		return
	}
	reason := "all processors cooling down"
	if m.status.State == "retrying" && m.status.Reason != "" {
		reason += ": " + m.status.Reason
	} else if m.status.State == "waiting" && m.status.Reason != "" {
		reason = m.status.Reason
	}
	m.status.State, m.status.AttemptEndpoint, m.status.ActiveEndpoint, m.status.Reason = "waiting", "", "", reason
}

func (m *Manager) publishAcceptedMode() {
	if m.acceptedMode == management.ForwardingMode_FORWARDING_MODE_PACKETS {
		m.packetModeAccepted = true
	}
	m.acceptedPayload.Store(int32(m.acceptedMode))
	select {
	case m.modeReady <- m.acceptedMode:
	default:
	}
}

// connectAndRegister bounds setup independently from its long-lived streams.
func (m *Manager) connectAndRegister() error {
	if m.setupFenced() {
		return ErrConnectionDraining
	}
	if err := m.connectToProcessor(); err != nil {
		return fmt.Errorf("connect processor: %w", err)
	}
	if m.finalStatus.Load() != nil {
		return context.Canceled
	}
	if err := m.register(); err != nil {
		return err
	}
	if m.finalStatus.Load() != nil {
		return context.Canceled
	}
	m.setSelection("negotiating", m.endpoint.Address, "negotiating ingress and policy")
	if m.acceptedMode == management.ForwardingMode_FORWARDING_MODE_PACKETS {
		if err := m.startStreaming(); err != nil {
			return err
		}
		if m.config.PacketAccessReady != nil && !m.config.RetainedOutputOnly {
			setup := m.registrationContext()
			if err := m.boundedSetup(func() error { return m.config.PacketAccessReady(setup) }); err != nil {
				return fmt.Errorf("prepare packet production after destination access: %w", err)
			}
		}
	} else {
		if err := m.startEventStreaming(); err != nil {
			return err
		}
	}
	if m.config.RetainedOutputOnly {
		return nil
	}
	if policy, ok := m.filterManager.(interface {
		InitializePolicy(context.Context, grpc.ClientConnInterface) error
	}); ok {
		if err := policy.InitializePolicy(m.registrationContext(), m.managementConn); err != nil {
			return fmt.Errorf("initialize processor policy: %w", err)
		}
	}
	if err := m.filterManager.SetInitialFilters(m.registration.GetFilters()); err != nil {
		return fmt.Errorf("apply initial processor filters: %w", err)
	}
	if m.config.OpenMediaRules != nil {
		run, err := m.config.OpenMediaRules(m.sourceContext(), m.registrationContext(), m.managementConn)
		if err != nil {
			return fmt.Errorf("initialize temporary media rules: %w", err)
		}
		m.mediaRulesRun = run
	}
	return nil
}

// dialOptions supplies the shared transport and RPC policy for each generation.
func (m *Manager) dialOptions() ([]grpc.DialOption, error) {
	if err := ValidateSecurityConfig(m.config); err != nil {
		return nil, err
	}

	// Create custom dialer with TCP keepalive
	// This provides defense-in-depth with gRPC keepalive
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 10 * time.Second, // TCP keepalive every 10s
		Control: func(network, address string, c syscall.RawConn) error {
			var opErr error
			err := c.Control(func(fd uintptr) {
				// Enable TCP keepalive at socket level
				opErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1)
				if opErr != nil {
					return
				}
				// TCP_KEEPIDLE: 10s before first probe
				opErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE, 10)
				if opErr != nil {
					return
				}
				// TCP_KEEPINTVL: 5s between probes
				opErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL, 5)
				if opErr != nil {
					return
				}
				// TCP_KEEPCNT: 3 probes before giving up
				opErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT, 3)
			})
			if err != nil {
				return err
			}
			return opErr
		},
	}

	opts := []grpc.DialOption{
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(constants.MaxGRPCMessageSize)),
		// Use custom dialer with TCP keepalive
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", addr)
		}),
		// Configure keepalive to survive long network interruptions (e.g., laptop standby)
		// More lenient settings to handle temporary network disruptions
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                30 * time.Second, // Send ping every 30s (less aggressive)
			Timeout:             20 * time.Second, // Wait 20s for ping ack (tolerate delays)
			PermitWithoutStream: true,             // Send pings even without active streams
		}),
	}

	// Configure TLS or insecure credentials
	if m.config.TLSEnabled {
		tlsCreds, err := m.buildTLSCredentials()
		if err != nil {
			return nil, fmt.Errorf("failed to build TLS credentials: %w", err)
		}
		opts = append(opts, grpc.WithTransportCredentials(tlsCreds))
		logger.Info("Using TLS for gRPC connection", "skip_verify", m.config.TLSSkipVerify)
	} else {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
		logger.Warn("Using insecure gRPC connection (no TLS)",
			"security_risk", "packet data transmitted in cleartext")
	}

	if m.config.APIKey != "" {
		opts = append(opts, grpc.WithPerRPCCredentials(apiKeyCredentials{key: m.config.APIKey}))
	}

	return opts, nil
}

// connectToProcessor establishes gRPC connections.
func (m *Manager) connectToProcessor() error {
	opts, err := m.dialOptions()
	if err != nil {
		return err
	}
	dial := grpc.NewClient
	if m.dialClient != nil {
		dial = m.dialClient
	}
	logger.Info("Connecting to processor", "addr", m.endpointAddress())

	// Connect data channel
	dataConn, err := dial(m.endpointAddress(), append(opts, signedwire.ClientOption())...)
	if err != nil {
		return fmt.Errorf("failed to dial processor data: %w", err)
	}
	m.dataConn = dataConn
	m.clientsMu.Lock()
	m.dataClient = data.NewDataServiceClient(dataConn)
	m.eventClient = eventsv1.NewEventServiceClient(dataConn)
	m.clientsMu.Unlock()

	// Connect management channel (same address for now, different service)
	mgmtConn, err := dial(m.endpointAddress(), append(opts, signedwire.ClientOption())...)
	if err != nil {
		if closeErr := dataConn.Close(); closeErr != nil {
			logger.Error("Failed to close data connection during error cleanup", "error", closeErr, "processor", m.config.ProcessorAddr)
		}
		return fmt.Errorf("failed to dial processor management: %w", err)
	}
	m.managementConn = mgmtConn
	m.clientsMu.Lock()
	m.mgmtClient = management.NewManagementServiceClient(mgmtConn)
	m.clientsMu.Unlock()

	logger.Info("Connected to processor", "addr", m.endpointAddress(), "tls", m.config.TLSEnabled,
		"tcp_keepalive", "enabled")
	return nil
}

// buildTLSCredentials creates TLS credentials for gRPC client
func (m *Manager) buildTLSCredentials() (credentials.TransportCredentials, error) {
	return tlsutil.BuildClientCredentials(tlsutil.ClientConfig{
		CAFile:             m.config.TLSCAFile,
		CertFile:           m.config.TLSCertFile,
		KeyFile:            m.config.TLSKeyFile,
		SkipVerify:         m.config.TLSSkipVerify,
		ServerNameOverride: m.endpointServerName(),
	})
}

func (m *Manager) endpointAddress() string {
	if m.endpoint.Address != "" {
		return m.endpoint.Address
	}
	return m.config.ProcessorAddr
}
func (m *Manager) endpointServerName() string {
	if m.endpoint.TLSServerName != "" {
		return m.endpoint.TLSServerName
	}
	return m.config.TLSServerNameOverride
}
func (m *Manager) registrationContext() context.Context {
	if m.setupCtx != nil {
		return m.setupCtx
	}
	return m.ctx
}

// register registers hunter with processor
func (m *Manager) register() error {
	if m.setupFenced() {
		return ErrConnectionDraining
	}
	forwardMode := m.config.ForwardMode
	// An accepted packet fallback stays active on subsequent registrations.
	// Keep Config immutable while packet pass workers read it.
	if m.packetModeAccepted {
		forwardMode = "packets"
	}
	if m.config.PreserveFragmentOriginals && m.config.OpenPacketStream == nil && (!m.config.VoIPMode || m.config.BestEffortReplayIdentity == nil) {
		return packetwire.ErrFragmentOriginalsUnsupported
	}
	tcpOriginalsVersion := m.config.offlineTCPOriginalsVersion()
	liveTCPOriginalsVersion := m.config.liveTCPOriginalsVersion()
	if liveTCPOriginalsVersion == packetwire.LiveTCPFragmentOriginalsVersion &&
		(tcpOriginalsVersion != 0 || m.config.PreserveFragmentOriginals || m.config.PreserveLiveFragmentOriginals) {
		return packetwire.ErrLiveTCPOriginalsUnsupported
	}
	if tcpOriginalsVersion == packetwire.OfflineTCPFragmentOriginalsVersion && m.config.OpenPacketStream != nil &&
		(m.config.PreserveFragmentOriginals || m.config.PreserveLiveFragmentOriginals) {
		return packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	if tcpOriginalsVersion != 0 && (m.config.OpenPacketStream == nil && (!m.config.VoIPMode || m.config.BestEffortReplayIdentity == nil ||
		m.config.PreserveFragmentOriginals || m.config.PreserveLiveFragmentOriginals || m.config.PreserveLiveTCPOriginals) || m.config.EventFallbackToPackets ||
		forwardMode != "" && forwardMode != "packets" || !m.config.TLSEnabled || m.config.TLSSkipVerify ||
		m.config.TLSCertFile == "" || m.config.TLSKeyFile == "") {
		return packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	if m.config.PreserveLiveTCPOriginals && (m.config.BestEffortReplayIdentity != nil || m.config.OpenPacketStream == nil &&
		(!m.config.VoIPMode || m.config.PreserveFragmentOriginals || m.config.PreserveLiveFragmentOriginals || tcpOriginalsVersion != 0) || m.config.EventFallbackToPackets ||
		forwardMode != "" && forwardMode != "packets" || !m.config.TLSEnabled || m.config.TLSSkipVerify ||
		m.config.TLSCertFile == "" || m.config.TLSKeyFile == "") {
		return packetwire.ErrLiveTCPOriginalsUnsupported
	}
	if m.config.PreserveLiveFragmentOriginals {
		if m.config.BestEffortReplayIdentity != nil || forwardMode != "" && forwardMode != "packets" ||
			!m.config.TLSEnabled || m.config.TLSSkipVerify || m.config.TLSCertFile == "" || m.config.TLSKeyFile == "" {
			return packetwire.ErrLiveFragmentOriginalsUnsupported
		}
		if m.config.OpenPacketStream == nil && (!m.config.VoIPMode || m.config.PreserveFragmentOriginals) {
			return packetwire.ErrLiveFragmentOriginalsUnsupported
		}
	}
	if m.config.BestEffortReplayIdentity != nil && (m.config.OpenPacketStream != nil || forwardMode == "events") {
		return errors.New("best-effort replay requires ordinary packet transport")
	}
	m.packetMu.Lock()
	if m.packetPass != nil {
		m.packetPass.cancel()
		m.packetPass = nil
	}
	m.packetMu.Unlock()
	m.registration = nil
	m.heartbeatGeneration = nil
	logger.Info("Registering with processor", "hunter_id", m.config.HunterID)

	// Get local IP address - prefer the capture interface IP
	hostname := getInterfaceIP(m.config.Interfaces)
	logger.Info("Detected IP from capture interface", "ip", hostname)

	if hostname == "" {
		// Fallback to connection-based detection
		hostname = getConnectionLocalIPContext(m.registrationContext(), m.managementConn)
		logger.Info("Using connection local IP", "ip", hostname)
	}

	if hostname == "" {
		logger.Warn("Failed to detect local IP, using hunter ID as hostname")
		hostname = m.config.HunterID // Final fallback to hunter ID
	}

	// Use the same concrete catalog as matching and signed-policy validation.
	filterTypes := sharedfilter.CaptureFilterCatalogWithHTTP(m.config.SupportedFilterTypes, m.config.VoIPMode, m.config.RADIUSIngress, true, m.config.HTTPSelection)

	requestedMode := management.ForwardingMode_FORWARDING_MODE_PACKETS
	if forwardMode == "events" {
		requestedMode = management.ForwardingMode_FORWARDING_MODE_EVENTS
	}
	var radiusVersion uint32
	if m.config.RADIUSIngress {
		radiusVersion = 1
	}

	features := []string{"tcp_reassembly", "connection_tracking", "file_metadata"}
	if m.config.SSHEnabled {
		features = append(features, protoadapter.SSHProductionFeature)
	}
	if m.config.DNSNoticesEnabled {
		features = append(features, protoadapter.DNSNoticeProductionFeature)
	}
	if m.config.InventoryEnabled {
		features = append(features, protoadapter.InventoryProductionFeature)
	}
	req := &management.HunterRegistration{
		PacketStreamRegistrationVersion: streamregistration.Version,
		FilterSubscriptionVersion:       filterregistration.Version,
		HeartbeatGenerationVersion:      heartbeat.Version,
		RawLinkTypeBits:                 packetwire.FullLinkTypeBits,
		PacketViewProfile:               packetwire.OriginalPacketViewProfile,
		OfflineProvenanceVersion:        packetwire.OfflineProvenanceVersion,
		HunterId:                        m.config.HunterID,
		Hostname:                        hostname,
		Interfaces:                      m.config.Interfaces,
		Version:                         version.GetVersion(),
		Capabilities: &management.HunterCapabilities{
			FilterTypes:         filterTypes,
			RadiusFilterVersion: radiusVersion,
			MaxBufferSize:       uint64(m.config.BufferSize * 2048), // #nosec G115 - Assume 2KB avg packet
			GpuAcceleration:     false,                              // TODO: detect GPU
			AfXdp:               false,                              // TODO: detect AF_XDP
		},
		EventForwarding: &management.EventForwardingCapabilities{
			EventStreamRegistrationVersion: eventregistration.Version,
			LossReportVersion:              eventloss.Version,
			RequestedMode:                  requestedMode, EventApiMajors: []uint32{1},
			EventKinds: protoadapter.SupportedKindIDs(m.config.InventoryEnabled), SemanticProfileRevision: 1,
			StatefulAnalysisFeatures: features,
			SensitiveEnrichment:      m.config.IncludeHTTPHeaders,
			MaxSpoolBytes:            m.config.EventSpoolMaxBytes, MaxSpoolAgeSeconds: uint64(max(m.config.EventSpoolMaxAge/time.Second, 0)),
			AllowPacketFallback: m.config.EventFallbackToPackets,
		},
	}

	if m.config.PreserveFragmentOriginals {
		req.FragmentOriginalsVersion = packetwire.FragmentOriginalsVersion
		req.FragmentViewRecipeVersion = packetwire.FragmentViewRecipeVersion
		req.ReliableFragmentReplay = m.config.OpenPacketStream != nil
	}
	if tcpOriginalsVersion != 0 {
		req.OfflineTcpOriginalsVersion = tcpOriginalsVersion
		req.ReliableOfflineTcpOriginals = m.config.OpenPacketStream != nil
	}
	if liveTCPOriginalsVersion != 0 {
		req.LiveTcpOriginalsVersion = liveTCPOriginalsVersion
		req.ReliableLiveTcpCapture = m.config.OpenPacketStream != nil
		if !req.ReliableLiveTcpCapture || liveTCPOriginalsVersion == packetwire.LiveTCPFragmentOriginalsVersion {
			req.OfflineProvenanceVersion = 0
		}
	}
	if m.config.PreserveLiveFragmentOriginals {
		req.LiveFragmentOriginalsVersion = packetwire.LiveFragmentOriginalsVersion
		req.ReliableLiveFragmentCapture = m.config.OpenPacketStream != nil
		if !req.ReliableLiveFragmentCapture {
			req.OfflineProvenanceVersion = 0
		}
	}
	if err := m.lockRegistrationAdmission(m.registrationContext()); err != nil {
		return err
	}
	if m.setupFenced() {
		m.registrationAdmissionMu.Unlock()
		return ErrConnectionDraining
	}
	if err := m.packetRegistrationRenewalError(); err != nil {
		m.registrationAdmissionMu.Unlock()
		return err
	}
	resp, err := m.mgmtClient.RegisterHunter(m.registrationContext(), req)
	m.registrationAdmissionMu.Unlock()
	if err != nil {
		return fmt.Errorf("registration failed: %w", err)
	}

	if !resp.Accepted {
		return fmt.Errorf("registration rejected: %s", resp.Error)
	}
	if err := filterregistration.ValidateSelection(resp.GetFilterSubscriptionVersion(), resp.GetFilterSubscriptionGeneration()); err != nil {
		return fmt.Errorf("registration filter subscription selection: %w", err)
	}
	if err := heartbeat.ValidateSelection(resp.GetHeartbeatGenerationVersion(), resp.GetHeartbeatGeneration()); err != nil {
		return fmt.Errorf("registration heartbeat generation selection: %w", err)
	}
	if resp.GetHeartbeatGenerationVersion() == 0 {
		logger.Warn("Processor selected legacy heartbeat compatibility; registration generation fencing unavailable")
	}
	if _, err := packetwire.ValidateLinkTypeSelection(packetwire.FullLinkTypeBits, resp.RawLinkTypeBits); err != nil {
		return fmt.Errorf("registration raw link-type selection: %w", err)
	}
	if _, err := packetwire.ValidatePacketViewSelection(packetwire.OriginalPacketViewProfile, resp.PacketViewProfile); err != nil {
		return fmt.Errorf("registration packet view selection: %w", err)
	}
	if _, err := packetwire.ValidateOfflineProvenanceSelection(packetwire.OfflineProvenanceVersion, resp.OfflineProvenanceVersion); err != nil {
		return fmt.Errorf("registration file provenance selection: %w", err)
	}
	if resp.FragmentOriginalsVersion != req.FragmentOriginalsVersion {
		return fmt.Errorf("registration fragment originals selection %d for offer %d: %w", resp.FragmentOriginalsVersion, req.FragmentOriginalsVersion, packetwire.ErrFragmentOriginalsUnsupported)
	}
	if resp.OfflineTcpOriginalsVersion != req.OfflineTcpOriginalsVersion || req.OfflineTcpOriginalsVersion != 0 &&
		(resp.GetPacketStreamRegistrationVersion() != streamregistration.Version || resp.PacketViewProfile != packetwire.OriginalPacketViewProfile ||
			resp.OfflineProvenanceVersion != packetwire.OfflineProvenanceVersion || resp.GetAcceptedForwardingMode() != management.ForwardingMode_FORWARDING_MODE_PACKETS) {
		return fmt.Errorf("registration TCP originals selection %d for offer %d: %w", resp.OfflineTcpOriginalsVersion, req.OfflineTcpOriginalsVersion, packetwire.ErrOfflineTCPOriginalsUnsupported)
	}
	if resp.LiveTcpOriginalsVersion != req.LiveTcpOriginalsVersion || req.LiveTcpOriginalsVersion != 0 &&
		(resp.GetPacketStreamRegistrationVersion() != streamregistration.Version || resp.PacketViewProfile != packetwire.OriginalPacketViewProfile ||
			!req.ReliableLiveTcpCapture && resp.OfflineProvenanceVersion != 0 || resp.GetAcceptedForwardingMode() != management.ForwardingMode_FORWARDING_MODE_PACKETS) {
		return fmt.Errorf("registration live TCP originals selection: %w", packetwire.ErrLiveTCPOriginalsUnsupported)
	}
	if resp.FragmentViewRecipeVersion > req.FragmentViewRecipeVersion {
		return fmt.Errorf("registration fragment view recipe selection %d exceeds offer %d: %w", resp.FragmentViewRecipeVersion, req.FragmentViewRecipeVersion, packetwire.ErrFragmentViewRecipeUnsupported)
	}
	if m.config.OpenPacketStream != nil && resp.FragmentViewRecipeVersion != req.FragmentViewRecipeVersion {
		return fmt.Errorf("reliable registration did not confirm the stored fragment view recipe: %w", packetwire.ErrFragmentViewRecipeUnsupported)
	}
	if resp.LiveFragmentOriginalsVersion != req.LiveFragmentOriginalsVersion || req.LiveFragmentOriginalsVersion != 0 &&
		(resp.GetPacketStreamRegistrationVersion() != streamregistration.Version || resp.PacketViewProfile != packetwire.OriginalPacketViewProfile ||
			!req.ReliableLiveFragmentCapture && resp.OfflineProvenanceVersion != 0 || resp.GetAcceptedForwardingMode() != management.ForwardingMode_FORWARDING_MODE_PACKETS) {
		return fmt.Errorf("registration live fragment originals selection: %w", packetwire.ErrLiveFragmentOriginalsUnsupported)
	}
	if resp.OfflineProvenanceVersion != 0 && resp.PacketViewProfile != packetwire.OriginalPacketViewProfile {
		return errors.New("registration file provenance requires original packet views")
	}
	if m.config.BestEffortReplayIdentity != nil && resp.OfflineProvenanceVersion != packetwire.OfflineProvenanceVersion {
		return fmt.Errorf("best-effort replay registration: %w", packetwire.ErrOfflineProvenanceUnsupported)
	}
	if err := eventloss.ValidateSelection(resp.GetLossReportVersion(), resp.GetLossReportGeneration()); err != nil {
		return fmt.Errorf("registration loss reporting selection: %w", err)
	}
	// A missing assignment is the legacy request-identity contract. A different
	// assignment cannot rename capture or retained work already owned locally.
	if resp.AssignedId != "" && resp.AssignedId != m.config.HunterID {
		return errors.New("registration assigned an incompatible hunter identity")
	}
	accepted := resp.GetAcceptedForwardingMode()
	if err := streamregistration.Packet.ValidateSelection(resp.GetPacketStreamRegistrationVersion(), resp.GetPacketStreamGeneration(), accepted == management.ForwardingMode_FORWARDING_MODE_PACKETS); err != nil {
		return fmt.Errorf("registration packet stream selection: %w", err)
	}
	if accepted == management.ForwardingMode_FORWARDING_MODE_UNSPECIFIED {
		accepted = management.ForwardingMode_FORWARDING_MODE_PACKETS
	}
	if err := eventregistration.ValidateSelection(resp.GetEventStreamRegistrationVersion(), resp.GetEventStreamGeneration(), accepted == management.ForwardingMode_FORWARDING_MODE_EVENTS && requestedMode == accepted); err != nil {
		return fmt.Errorf("registration event stream selection: %w", err)
	}
	if m.config.BestEffortReplayIdentity != nil && accepted != management.ForwardingMode_FORWARDING_MODE_PACKETS {
		return errors.New("best-effort replay requires a packet-mode registration")
	}
	if resp.GetLossReportVersion() != 0 && accepted != management.ForwardingMode_FORWARDING_MODE_EVENTS {
		return errors.New("registration selected independent loss reporting without event forwarding")
	}
	if requestedMode == management.ForwardingMode_FORWARDING_MODE_EVENTS && accepted != requestedMode && !m.config.EventFallbackToPackets {
		return fmt.Errorf("registration rejected requested event forwarding profile: processor selected %s", accepted)
	}
	if requestedMode == management.ForwardingMode_FORWARDING_MODE_EVENTS && accepted == management.ForwardingMode_FORWARDING_MODE_PACKETS {
		if forwarder := m.getEventForwarder(); forwarder != nil && forwarder.HasPending() {
			return errors.New("registration selected packet fallback while recovered event batches remain unacknowledged")
		}
	}
	if accepted == management.ForwardingMode_FORWARDING_MODE_EVENTS {
		if err := validateAcceptedEventProfile(resp, protoadapter.RequiredDNSNoticeKinds(m.config.RequiredEventKinds, m.config.DNSNoticesEnabled)...); err != nil {
			return fmt.Errorf("registration accepted an insufficient event forwarding profile: %w", err)
		}
		if resp.GetLossReportVersion() == 0 {
			logger.Warn("Processor selected legacy event loss reporting; PAUSE holds retained loss-only carriers")
		}
	}
	if accepted == management.ForwardingMode_FORWARDING_MODE_EVENTS && m.getEventForwarder() == nil {
		return fmt.Errorf("registration selected event forwarding without an event runtime")
	}
	if accepted == management.ForwardingMode_FORWARDING_MODE_EVENTS {
		var kinds []eventsv1.EventKind
		for _, kind := range resp.GetAcceptedEventKinds() {
			kinds = append(kinds, eventsv1.EventKind(kind))
		}
		m.candidateKinds = kinds
		if m.setupCtx == nil {
			if err := m.getEventForwarder().SetAcceptedKinds(kinds); err != nil {
				return fmt.Errorf("apply accepted event kinds: %w", err)
			}
		} else if err := m.getEventForwarder().ValidateAcceptedKinds(kinds); err != nil {
			return fmt.Errorf("validate accepted event kinds: %w", err)
		}
	}
	m.acceptedMode = accepted

	logger.Info("Registration accepted",
		"assigned_id", resp.AssignedId,
		"initial_filters", len(resp.Filters), "forwarding_mode", accepted, "forwarding_notice", resp.GetForwardingNotice())

	m.registration = resp
	m.heartbeatGeneration = append([]byte(nil), resp.GetHeartbeatGeneration()...)
	// Direct register calls in compatibility tests have no setup transaction.
	// Production publishes only after bounded ingress readiness and policy setup.
	if m.setupCtx == nil && !m.config.RetainedOutputOnly && m.config.BestEffortReplayIdentity == nil {
		if err := m.filterManager.SetInitialFilters(resp.Filters); err != nil {
			return fmt.Errorf("apply initial processor filters: %w", err)
		}
		m.publishAcceptedMode()
	}

	return nil
}

func validateAcceptedEventProfile(resp *management.RegistrationResponse, extraRequired ...eventsv1.EventKind) error {
	if resp.GetAcceptedEventApiMajor() != 1 {
		return fmt.Errorf("unsupported event API major %d", resp.GetAcceptedEventApiMajor())
	}
	if resp.GetAcceptedSemanticProfileRevision() != 1 {
		return fmt.Errorf("unsupported semantic profile revision %d", resp.GetAcceptedSemanticProfileRevision())
	}

	acceptedKinds := make(map[int32]struct{}, len(resp.GetAcceptedEventKinds()))
	for _, kind := range resp.GetAcceptedEventKinds() {
		acceptedKinds[kind] = struct{}{}
	}
	requiredKinds := []int32{1, 2, 3, 4, 5, 6, 7}
	for _, kind := range extraRequired {
		requiredKinds = append(requiredKinds, int32(kind))
	}
	for _, required := range requiredKinds {
		if _, ok := acceptedKinds[required]; !ok {
			return fmt.Errorf("required event kind %d was not accepted", required)
		}
	}
	return nil
}

// boundedSetup runs an operation on the generation's stream context, while
// cancelling the entire generation if its separate setup budget expires.
func (m *Manager) boundedSetup(operation func() error) error {
	if m.setupCtx == nil {
		return operation()
	}
	done := make(chan error, 1)
	if !m.launchSourceWorker(func() { done <- operation() }) {
		return context.Canceled
	}
	select {
	case err := <-done:
		return err
	case <-m.setupCtx.Done():
		m.connCancel()
		return m.setupCtx.Err()
	}
}

func validatePacketControl(control *data.StreamControl) error {
	if control == nil || control.Error != "" || control.FlowControl < data.FlowControl_FLOW_CONTINUE || control.FlowControl > data.FlowControl_FLOW_RESUME {
		return errors.New("processor rejected packet ingress or sent invalid flow control")
	}
	return nil
}

// startStreaming verifies admission with a zero-packet, sequence-zero control
// probe. This sends no captured traffic and never enters forwarding statistics.
// Legacy packet peers ACK ordinary empty batches, so no new RPC is required.
func (m *Manager) startStreaming() error {
	// Capture before boundedSetup can return and cleanup can clear the field.
	conn, setup := m.dataConn, m.registrationContext()
	return m.boundedSetup(func() error { return m.startStreamingOnConnection(setup, conn) })
}

// startStreamingWithSetup keeps a replacement operation deadline separate from
// the accepted stream lifetime. The source registration setup context is never
// overwritten by a subsequent finite pass.
func (m *Manager) startStreamingWithSetup(setup context.Context) error {
	// Replacement callers hold packetOperationMu, excluding transport cleanup.
	return m.startStreamingOnConnection(setup, m.dataConn)
}

func (m *Manager) startStreamingOnConnection(setup context.Context, dataConn *grpc.ClientConn) error {
	if m.setupFenced() {
		return ErrConnectionDraining
	}
	if err := setup.Err(); err != nil {
		return err
	}
	lifetime := streamregistration.Packet.WithGeneration(m.packetContext(), m.registration.GetPacketStreamGeneration())
	pass := m.packetPassSnapshot()
	m.packetMu.Lock()
	identity := pass.replayIdentity
	m.packetMu.Unlock()
	probe, replay, err := m.packetStreamProbe(identity)
	if err != nil {
		return err
	}
	var stream data.DataService_StreamPacketsClient
	var abortReplay context.CancelFunc
	replayReady := false
	if replay != nil {
		// Cancel an interrupted replay RPC independently so its control
		// worker can still retire the parent packet pass on transport failure.
		lifetime, abortReplay = context.WithCancel(lifetime)
		defer func() {
			if !replayReady {
				abortReplay()
			}
		}()
	}
	if m.config.OpenPacketStream != nil {
		stream, err = m.config.OpenPacketStream(lifetime, setup, dataConn)
	} else {
		stream, err = m.dataClient.StreamPackets(lifetime)
	}
	if err != nil {
		return fmt.Errorf("create packet stream: %w", err)
	}
	m.packetMu.Lock()
	pass.stream = stream
	m.packetMu.Unlock()
	m.streamMu.Lock()
	m.stream = stream
	m.packetStreamOwner = &packetStreamOwner{}
	m.streamMu.Unlock()
	access, err := m.preparePacketAccess(setup, dataConn)
	if err != nil {
		return err
	}
	if err := stream.Send(probe); err != nil {
		return fmt.Errorf("probe packet ingress: %w", err)
	}
	control, err := stream.Recv()
	if err != nil {
		return fmt.Errorf("packet ingress readiness: %w", err)
	}
	if err := validatePacketControl(control); err != nil {
		return err
	}
	if streamregistration.Packet.Required(lifetime) {
		if control.AckSequence != 0 {
			return errors.New("packet ingress readiness must acknowledge only the empty probe")
		}
		if err := streamregistration.Packet.VerifyStream(lifetime, stream); err != nil {
			return fmt.Errorf("packet ingress readiness: %w", err)
		}
	}
	bits, err := packetwire.ValidateLinkTypeSelection(m.registration.GetRawLinkTypeBits(), control.RawLinkTypeBits)
	if err != nil {
		return fmt.Errorf("packet readiness raw link-type selection: %w", err)
	}
	registeredBits, err := packetwire.NormalizeLinkTypeBits(m.registration.GetRawLinkTypeBits())
	if err != nil {
		return err
	}
	if m.config.OpenPacketStream == nil && bits != registeredBits {
		return errors.New("packet readiness changed registration raw link-type selection")
	}
	profile, err := packetwire.ValidatePacketViewSelection(m.registration.GetPacketViewProfile(), control.PacketViewProfile)
	if err != nil {
		return fmt.Errorf("packet readiness view selection: %w", err)
	}
	if m.config.OpenPacketStream == nil && profile != m.registration.GetPacketViewProfile() {
		return errors.New("packet readiness changed registration packet view selection")
	}
	if _, err := packetwire.ValidateOfflineProvenanceSelection(m.registration.GetOfflineProvenanceVersion(), control.OfflineProvenanceVersion); err != nil {
		return fmt.Errorf("packet readiness file provenance selection: %w", err)
	}
	var requiredFragments uint32
	if m.config.PreserveFragmentOriginals {
		requiredFragments = packetwire.FragmentOriginalsVersion
	}
	if control.FragmentOriginalsVersion != requiredFragments || m.registration.GetFragmentOriginalsVersion() != requiredFragments || requiredFragments != 0 && replay == nil && m.config.OpenPacketStream == nil {
		return fmt.Errorf("packet readiness fragment originals selection: %w", packetwire.ErrFragmentOriginalsUnsupported)
	}
	if control.FragmentViewRecipeVersion != m.registration.GetFragmentViewRecipeVersion() || control.FragmentViewRecipeVersion > packetwire.FragmentViewRecipeVersion || control.FragmentViewRecipeVersion != 0 && requiredFragments == 0 {
		return fmt.Errorf("packet readiness fragment view recipe selection: %w", packetwire.ErrFragmentViewRecipeUnsupported)
	}
	requiredTCPOriginals := m.config.offlineTCPOriginalsVersion()
	if control.OfflineTcpOriginalsVersion != requiredTCPOriginals || m.registration.GetOfflineTcpOriginalsVersion() != requiredTCPOriginals ||
		requiredTCPOriginals != 0 && (replay == nil && m.config.OpenPacketStream == nil || !streamregistration.Packet.Required(lifetime) || profile != packetwire.OriginalPacketViewProfile) {
		return fmt.Errorf("packet readiness TCP originals selection: %w", packetwire.ErrOfflineTCPOriginalsUnsupported)
	}
	liveFragments := m.registration.GetLiveFragmentOriginalsVersion()
	if control.LiveFragmentOriginalsVersion != liveFragments || liveFragments != 0 &&
		(!m.config.PreserveLiveFragmentOriginals || liveFragments != packetwire.LiveFragmentOriginalsVersion || !streamregistration.Packet.Required(lifetime) ||
			replay != nil || profile != packetwire.OriginalPacketViewProfile || len(control.LearnedEvidenceVersions) != 0) {
		return fmt.Errorf("packet readiness live fragment originals selection: %w", packetwire.ErrLiveFragmentOriginalsUnsupported)
	}
	liveTCP := m.registration.GetLiveTcpOriginalsVersion()
	if control.LiveTcpOriginalsVersion != liveTCP || liveTCP != 0 &&
		(liveTCP != m.config.liveTCPOriginalsVersion() || !streamregistration.Packet.Required(lifetime) ||
			replay != nil || profile != packetwire.OriginalPacketViewProfile || len(control.LearnedEvidenceVersions) != 0 ||
			len(control.ProtoReflect().GetUnknown()) != 0) {
		return fmt.Errorf("packet readiness live TCP originals selection: %w", packetwire.ErrLiveTCPOriginalsUnsupported)
	}
	if replay != nil {
		if control.OfflineProvenanceVersion != packetwire.OfflineProvenanceVersion {
			return fmt.Errorf("best-effort replay readiness: %w", packetwire.ErrOfflineProvenanceUnsupported)
		}
		if err := validateBestEffortReplayControl(control); err != nil {
			return err
		}
		if control.AckSequence != 0 {
			return errors.New("best-effort replay readiness must acknowledge only the empty probe")
		}
	} else if control.OfflineProvenanceVersion != 0 && (m.config.OpenPacketStream == nil || profile != packetwire.OriginalPacketViewProfile) {
		return errors.New("file provenance requires negotiated replay transport and original packet views")
	}
	if replay == nil && m.config.OpenPacketStream == nil {
		m.streamMu.Lock()
		if liveFragments != 0 || liveTCP != 0 {
			m.stream = &liveOriginalsStream{DataService_StreamPacketsClient: stream, bits: bits, tcpVersion: liveTCP}
		} else {
			m.stream = learnedwire.NewPacketStream(stream, control.GetLearnedEvidenceVersions(), bits, profile)
		}
		m.streamMu.Unlock()
	}
	if err := m.authenticatePacketAccess(setup, access); err != nil {
		return err
	}
	if replay != nil {
		owned := &bestEffortReplayStream{
			PacketStream:               learnedwire.NewPacketStream(stream, nil, bits, profile),
			fragmentOriginalsVersion:   control.FragmentOriginalsVersion,
			fragmentViewRecipeVersion:  control.FragmentViewRecipeVersion,
			offlineTCPOriginalsVersion: control.OfflineTcpOriginalsVersion,
			hunterID:                   m.config.HunterID, identity: *replay, rpcCtx: lifetime, abort: abortReplay,
			recvDone: make(chan struct{}),
		}
		m.packetMu.Lock()
		pass.stream = owned
		pass.replayIdentity = replay
		m.packetMu.Unlock()
		m.streamMu.Lock()
		m.stream = owned
		m.streamMu.Unlock()
		replayReady = true
	}
	m.firstControl = control
	return nil
}

func (m *Manager) startEventStreaming() error {
	if m.setupFenced() {
		return ErrConnectionDraining
	}
	ctx, cancel := context.WithCancel(m.sourceContext())
	forwarder := m.getEventForwarder()
	if forwarder == nil {
		cancel()
		return errors.New("event stream requires a producer forwarder")
	}
	connectionCtx := m.sourceContext()
	generation := m.generation.Load()
	var access EventAccessAttempt
	if m.config.PrepareEventAccess != nil {
		err := m.withCurrentEventProducer(connectionCtx, generation, forwarder, func() error {
			var err error
			access, err = m.config.PrepareEventAccess(forwarder)
			return err
		})
		if err != nil {
			cancel()
			m.eventAccessFailure(err)
			return fmt.Errorf("prepare event destination access: %w", err)
		}
	}
	if binding := forwarder.Destination(); binding != (eventdest.Binding{}) {
		bound, err := eventdest.WithBinding(ctx, binding)
		if err != nil {
			cancel()
			return err
		}
		ctx = bound
	}
	ctx = eventregistration.WithGeneration(ctx, m.registration.GetEventStreamGeneration())
	stream, err := m.eventClient.StreamEvents(ctx)
	if err != nil {
		cancel()
		return fmt.Errorf("create event stream: %w", err)
	}
	ready := make(chan struct{})
	proceed := make(chan struct{})
	committed := make(chan error, 1)
	exited := make(chan error, 1)
	var reporter eventforwarding.LossReporter
	if m.registration.GetLossReportVersion() == eventloss.Version {
		reporter = eventloss.Reporter(m.mgmtClient, m.config.HunterID, m.registration.GetLossReportGeneration(), uint32(forwarder.IngressProfile()))
	}
	kinds := append([]eventsv1.EventKind(nil), m.candidateKinds...)
	if !m.launchSourceWorker(func() {
		err := forwarder.ServeNegotiatedWithLossReporter(ctx, stream, cancel, kinds, func() error {
			close(ready)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-proceed:
			}
			var accessErr error
			err := m.withCurrentEventProducer(connectionCtx, generation, forwarder, func() error {
				if access.Accepted != nil {
					accessErr = access.Accepted()
					if accessErr != nil {
						return accessErr
					}
				}
				return forwarder.SetAcceptedKinds(kinds)
			})
			m.eventAccessFailure(accessErr)
			committed <- err
			return err
		}, reporter)
		err = m.handleEventAccessRejection(connectionCtx, generation, forwarder, access, err)
		exited <- err
		if connectionCtx.Err() == nil {
			m.markSourceGenerationDisconnected(generation)
		}
	}) {
		cancel()
		return context.Canceled
	}
	select {
	case <-ready:
		var commitOnce sync.Once
		var commitErr error
		m.eventSetupCommit = func() error {
			commitOnce.Do(func() {
				// Bind admission to the producer actually captured by Serve,
				// rather than a later connection-loop pointer snapshot. Hold
				// the producer lock through release so replacement cannot race
				// this identity check and open a stale producer's stream.
				m.eventForwarderMu.RLock()
				if ctx.Err() != nil || m.generation.Load() != generation || m.eventForwarder != forwarder {
					m.eventForwarderMu.RUnlock()
					commitErr = errors.New("event ingress setup generation or producer changed")
					return
				}
				close(proceed)
				m.eventForwarderMu.RUnlock()
				select {
				case commitErr = <-committed:
				case commitErr = <-exited:
				case <-ctx.Done():
					commitErr = ctx.Err()
				}
			})
			return commitErr
		}
		return nil
	case err := <-exited:
		cancel()
		if err == nil {
			return errors.New("event stream ended during setup")
		}
		return err
	case <-m.registrationContext().Done():
		cancel()
		return m.registrationContext().Err()
	}
}

// withCurrentEventProducer pins both producer identity and connection generation
// through a durable access decision. Hooks use their own storage locks and must
// not enter Hunter's source or policy publication boundary.
func (m *Manager) withCurrentEventProducer(ctx context.Context, generation uint64, forwarder *eventforwarding.Client, apply func() error) error {
	m.eventForwarderMu.RLock()
	defer m.eventForwarderMu.RUnlock()
	m.reconnectMu.Lock()
	defer m.reconnectMu.Unlock()
	if ctx == nil || ctx.Err() != nil || m.generation.Load() != generation || m.eventForwarder != forwarder || m.reconnecting {
		return context.Canceled
	}
	return apply()
}

func (m *Manager) eventAccessFailure(err error) {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, destinationaccess.ErrStateChanged) {
		return
	}
	m.publishTerminal(fmt.Errorf("event destination access failed: %w", err))
}

func (m *Manager) handleEventAccessRejection(ctx context.Context, generation uint64, forwarder *eventforwarding.Client, access EventAccessAttempt, streamErr error) error {
	reason, authenticated := eventforwarding.AuthenticatedRejectionReason(streamErr)
	if !authenticated || access.Rejected == nil {
		return streamErr
	}
	invoked := false
	err := m.withCurrentEventProducer(ctx, generation, forwarder, func() error {
		invoked = true
		// Serve has already canceled and joined this payload RPC. Settle its
		// durable decision before waking setup or disconnecting the generation.
		return access.Rejected(reason)
	})
	if !invoked {
		return streamErr
	}
	m.eventAccessFailure(err)
	return errors.Join(streamErr, err)
}

// handleStreamControl receives flow control messages from processor
func (m *Manager) handleStreamControl() {
	pass := m.packetPassSnapshot()
	ctx := m.sourceContext()
	if pass != nil {
		ctx = pass.ctx
	}
	generation := m.generation.Load()
	logger.Debug("handleStreamControl goroutine starting")
	defer logger.Debug("handleStreamControl goroutine exiting")
	defer func() {
		if r := recover(); r != nil {
			logger.Error("Recovered from panic in handleStreamControl", "panic", r)
		}
	}()

	m.streamMu.Lock()
	stream := m.stream
	m.streamMu.Unlock()

	if stream == nil {
		logger.Error("Stream not available for control messages")
		return
	}

	for {
		// Check context before each Recv to avoid blocking on closed stream
		select {
		case <-m.ctx.Done():
			logger.Debug("handleStreamControl: context cancelled, exiting")
			return
		case <-ctx.Done():
			logger.Debug("handleStreamControl: connection context cancelled, exiting")
			return
		default:
		}

		ctrl, err := stream.Recv()
		if err == io.EOF {
			if replay, ok := stream.(*bestEffortReplayStream); ok && replay.replayEOFConfirmed() {
				return
			}
			logger.Info("Stream closed by processor")
			m.markPacketPassDisconnected(pass, generation)
			return
		}
		if err != nil {
			// Check if we're shutting down
			if m.ctx.Err() != nil || ctx.Err() != nil {
				// Context canceled, normal shutdown
				logger.Debug("handleStreamControl: error during shutdown, exiting gracefully", "error", err)
				return
			}
			logger.Error("Stream control error", "error", err)
			m.markPacketPassDisconnected(pass, generation)
			return
		}

		if err := validatePacketControl(ctrl); err != nil {
			logger.Error("Invalid packet stream control", "error", err)
			m.markPacketPassDisconnected(pass, generation)
			return
		}
		if ctrl.LiveFragmentOriginalsVersion != 0 {
			logger.Error("Processor changed live fragment negotiation after readiness")
			m.markPacketPassDisconnected(pass, generation)
			return
		}
		if ctrl.OfflineTcpOriginalsVersion != 0 || ctrl.LiveTcpOriginalsVersion != 0 {
			logger.Error("Processor changed TCP originals negotiation after readiness")
			m.markPacketPassDisconnected(pass, generation)
			return
		}
		logger.Debug("Received flow control",
			"ack_sequence", ctrl.AckSequence,
			"flow_control", ctrl.FlowControl)

		if ctx.Err() != nil || !m.currentPacketPass(pass) {
			return
		}
		// Delegate to flow control handler (hunter → forwarding manager)
		if m.flowControlHandler != nil {
			m.flowControlHandler(ctrl)
		} else if forwarder := m.GetForwardingManager(); forwarder != nil {
			forwarder.HandleFlowControl(ctrl)
		}
	}
}

// Capture the management client and the selected registration before scheduling
// the worker. Only the direct filter request uses the local registration value.
func (m *Manager) startFilterSubscription() {
	source := m.sourceContext()
	registration := filterregistration.WithGeneration(source, m.registration.GetFilterSubscriptionGeneration())
	client := m.mgmtClient
	m.launchSourceWorker(func() { m.filterManager.Subscribe(source, registration, client) })
}

// heartbeatOwner is immutable registration identity for one worker.
type heartbeatOwner struct {
	ctx        context.Context
	client     management.ManagementServiceClient
	generation uint64
	hunterID   string
	token      []byte
}

// snapshotHeartbeatOwner runs under the connection owner's serialized setup,
// before launching the worker. No heartbeat can adopt a successor registration.
func (m *Manager) snapshotHeartbeatOwner() heartbeatOwner {
	return heartbeatOwner{
		ctx: m.connCtx, client: m.mgmtClient, generation: m.generation.Load(),
		hunterID: m.config.HunterID, token: append([]byte(nil), m.heartbeatGeneration...),
	}
}

// sendHeartbeats preserves the direct-worker test seam. Production snapshots
// ownership before goroutine launch with sendHeartbeatsFor.
func (m *Manager) sendHeartbeats() {
	m.sendHeartbeatsFor(m.snapshotHeartbeatOwner())
}

// calculateStatus determines hunter health status
func (m *Manager) calculateStatus() management.HunterStatus {
	// Independent terminal/source faults outrank graceful stopping and every
	// recoverable route/authorization state.
	state := m.Status().State
	if state == "terminal" || m.config.HasTerminalFault != nil && m.config.HasTerminalFault() || m.config.HasSourceFault != nil && m.config.HasSourceFault() {
		return management.HunterStatus_STATUS_ERROR
	}
	if state == "stopping" || state == "stopped" || m.setupOwner.Load() == fencedConnectionSetup || m.ctx != nil && m.ctx.Err() != nil || m.config.CaptureCompleted != nil && m.config.CaptureCompleted() {
		return management.HunterStatus_STATUS_STOPPING
	}
	// Registration/transport setup alone is not readiness. Unknown and absent
	// owner state stay degraded instead of manufacturing a healthy source.
	if m.ctx == nil || state != "connected" {
		return management.HunterStatus_STATUS_WARNING
	}
	// Source and transport ownership retire independently. The last connected
	// selection can remain visible while its workers join, including a heartbeat
	// which is still receiving acknowledgements. That does not make the retired
	// forwarding generation ready again.
	m.reconnectMu.Lock()
	routeRetired := m.reconnecting || m.connCtx != nil && m.connCtx.Err() != nil
	m.reconnectMu.Unlock()
	if routeRetired {
		return management.HunterStatus_STATUS_WARNING
	}
	if m.config.CaptureActivated != nil && !m.config.CaptureActivated() {
		return management.HunterStatus_STATUS_WARNING
	}
	if m.config.CaptureAuthorityAllowed != nil && !m.config.CaptureAuthorityAllowed(time.Now()) {
		return management.HunterStatus_STATUS_WARNING
	}

	// Check buffer usage
	if m.captureManager != nil && m.captureManager.GetPacketBuffer() != nil {
		buffer := m.captureManager.GetPacketBuffer()
		snapshot := buffer.Snapshot()
		bufferUsage := snapshot.TotalLength()
		bufferCapacity := snapshot.TotalCapacity()

		if bufferCapacity > 0 && floorPercentExceeds(uint64(bufferUsage), uint64(bufferCapacity), 80) {
			return management.HunterStatus_STATUS_WARNING
		}
	}

	// Preserve the legacy warning heuristic: cumulative reported drops divided
	// by original capture records. These populations may differ or overlap; this
	// is not a unique source-packet loss rate. Keep the existing floored >10 rule.
	if m.statsCollector != nil {
		captured := m.statsCollector.GetCaptured()
		if floorPercentExceeds(m.statsCollector.GetDropped(), captured, 10) {
			return management.HunterStatus_STATUS_WARNING
		}
	}

	return management.HunterStatus_STATUS_HEALTHY
}

// floorPercentExceeds compares floor(numerator*100/denominator) with the
// existing integer threshold without overflowing either product. A missing
// denominator preserves the prior unavailable-ratio behavior.
func floorPercentExceeds(numerator, denominator uint64, threshold uint8) bool {
	if denominator == 0 {
		return false
	}
	nh, nl := bits.Mul64(numerator, 100)
	dh, dl := bits.Mul64(denominator, uint64(threshold)+1)
	return nh > dh || nh == dh && nl >= dl
}

// monitorConnection monitors for disconnections
func (m *Manager) monitorConnection() {
	// Check frequently for faster reconnection (100ms polling)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-m.ctx.Done():
			return
		case <-m.connCtx.Done():
			return

		case <-ticker.C:
			// Check if we need to reconnect
			m.reconnectMu.Lock()
			needsReconnect := m.reconnecting
			m.reconnectMu.Unlock()

			if needsReconnect {
				// Return to let connectionManager retry
				return
			}
		}
	}
}

// cleanup closes connections.
func (m *Manager) cleanup() { m.cleanupWithForwarder(nil) }

// cleanupWithForwarder also owns a checked factory's unpublished error result.
// Passing it as cleanup input never publishes or admits that refused route.
func (m *Manager) cleanupWithForwarder(unpublished *forwarding.Manager) {
	m.finishSourceSetup()
	m.sourceMu.Lock()
	if m.sourceCancel != nil {
		m.sourceCancel()
	}
	if m.sourceUnlink != nil {
		m.sourceUnlink()
		m.sourceUnlink = nil
	}
	m.sourceMu.Unlock()
	if m.ctx != nil && m.ctx.Err() != nil {
		m.markStopping()
	}
	if policy, ok := m.filterManager.(interface{ PolicyDisconnected() }); ok {
		policy.PolicyDisconnected()
	}
	// Cancel connection-scoped context to signal all goroutines to exit
	if m.connCancel != nil {
		m.connCancel()
	}

	// A finite replacement owns the payload fields until its canceled setup or
	// sender join returns. Never close or clear those fields concurrently.
	m.packetOperationMu.Lock()
	// Closing management transport releases stream receivers, including partial setup.
	if m.managementConn != nil {
		if err := m.managementConn.Close(); err != nil {
			logger.Error("Close management transport", "error", err)
		}
		m.managementConn = nil
	}
	owners := [2]*forwarding.Manager{m.forwardingManager, unpublished}
	if owners[1] == owners[0] {
		owners[1] = nil
	}
	for _, owner := range owners {
		if owner == nil {
			continue
		}
		grace := m.forwardingExitGrace
		if grace <= 0 {
			grace = defaultForwardingExitGrace
		}
		senderDone := make(chan struct{})
		go func(manager *forwarding.Manager) {
			manager.Wait()
			close(senderDone)
		}(owner)

		select {
		case <-senderDone:
		case <-time.After(grace):
			logger.Warn("Forwarding sender did not exit after cancellation; forcing data transport closed")
			if err := m.forceCloseDataTransport(); err != nil {
				logger.Error("Failed to force data transport closed", "error", err, "processor", m.config.ProcessorAddr)
			}
			// Do not permit creation of a successor while the old generation still
			// owns Send/CloseSend. Closing a gRPC ClientConn unblocks its streams.
			<-senderDone
		}
	}

	if m.dataConn != nil {
		if err := m.dataConn.Close(); err != nil {
			logger.Error("Close data transport", "error", err)
		}
		m.dataConn = nil
	}
	// Never let a successor reuse the waitgroup or transport fields while a
	// predecessor still owns them. Cancellation and transport closure unblock RPCs.
	m.connWg.Wait()
	m.sourceWg.Wait()
	m.sourceMu.Lock()
	joined := m.sourceJoined
	m.sourceMu.Unlock()
	if joined != nil {
		<-joined
	}
	// Initial bounded setup is a source worker and may finish publishing its
	// exact pass during cancellation. All such workers are now joined; the
	// operation lock excludes any successor until this owner is retired.
	m.retirePacketPass(m.packetPassSnapshot())
	m.forwardingPolicyMu.Lock()
	if installed := owners[0]; installed != nil {
		if err := installed.Close(); err != nil {
			logger.Error("Close retired forwarding manager", "error", err, "processor", m.config.ProcessorAddr)
		}
	}
	m.packetMu.Lock()
	if m.packetPass != nil {
		m.packetPass.cancel()
		m.packetPass = nil
	}
	m.packetMu.Unlock()
	m.registration = nil
	m.heartbeatGeneration = nil
	m.clientsMu.Lock()
	m.forwardingManager = nil
	m.dataClient = nil
	m.mgmtClient = nil
	m.eventClient = nil
	m.clientsMu.Unlock()
	m.forwardingPolicyMu.Unlock()
	m.eventSetupCommit = nil
	m.mediaRulesRun = nil
	m.candidateKinds = nil
	m.firstControl = nil
	m.streamMu.Lock()
	m.stream = nil
	m.packetStreamOwner = nil
	m.streamMu.Unlock()
	m.packetOperationMu.Unlock()
	// Preserve the checked factory error-result cleanup boundary: caller-owned
	// release hooks may reenter admission after this route has been cleared.
	if refused := owners[1]; refused != nil {
		if err := refused.Close(); err != nil {
			logger.Error("Close refused forwarding manager", "error", err, "processor", m.config.ProcessorAddr)
		}
	}
}

func (m *Manager) forceCloseDataTransport() error {
	if m.closeDataTransport != nil {
		return m.closeDataTransport()
	}
	if m.dataConn != nil {
		conn := m.dataConn
		m.dataConn = nil // cleanup must not close and report the same transport twice
		return conn.Close()
	}
	return nil
}

// getConnectionLocalIP returns the local IP address used for the gRPC connection
func getConnectionLocalIP(conn *grpc.ClientConn) string {
	return getConnectionLocalIPContext(context.Background(), conn)
}

func getConnectionLocalIPContext(ctx context.Context, conn *grpc.ClientConn) string {
	if conn == nil {
		logger.Debug("getConnectionLocalIP: conn is nil")
		return ""
	}

	// Parse the target address to determine what we're connecting to
	target := conn.Target()
	logger.Debug("getConnectionLocalIP: target", "target", target)

	host, port, err := net.SplitHostPort(target)
	if err != nil {
		logger.Debug("getConnectionLocalIP: failed to split host:port, using target as host", "error", err)
		host = target
		port = "1"
	}
	if port == "" {
		port = "1"
	}

	// Check if the target is a loopback address
	resolvedIPs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err == nil && len(resolvedIPs) > 0 {
		targetIP := resolvedIPs[0].IP
		logger.Debug("getConnectionLocalIP: resolved target", "host", host, "ip", targetIP.String())

		if targetIP.IsLoopback() {
			logger.Debug("getConnectionLocalIP: target is loopback, finding non-loopback IP")
			return getFirstNonLoopbackIP()
		}
	}

	dialAddr := net.JoinHostPort(host, port)
	logger.Debug("getConnectionLocalIP: dialing UDP", "addr", dialAddr)

	// Dial a temporary UDP connection to see which local IP would be used
	udpConn, err := (&net.Dialer{}).DialContext(ctx, "udp", dialAddr)
	if err != nil {
		logger.Debug("getConnectionLocalIP: failed to dial UDP", "error", err)
		return ""
	}
	defer udpConn.Close()

	localAddr := udpConn.LocalAddr().(*net.UDPAddr)
	ip := localAddr.IP.String()

	if localAddr.IP.IsLoopback() {
		logger.Debug("getConnectionLocalIP: got loopback IP, finding non-loopback IP")
		return getFirstNonLoopbackIP()
	}

	logger.Debug("getConnectionLocalIP: detected IP", "ip", ip)
	return ip
}

// getFirstNonLoopbackIP returns the first non-loopback IPv4 address
func getFirstNonLoopbackIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		logger.Debug("getFirstNonLoopbackIP: failed to get interfaces", "error", err)
		return ""
	}

	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				logger.Debug("getFirstNonLoopbackIP: found IPv4", "ip", ipnet.IP.String())
				return ipnet.IP.String()
			}
		}
	}

	logger.Debug("getFirstNonLoopbackIP: no non-loopback IPv4 found")
	return ""
}

// getInterfaceIP returns the IP address of the capture interface
func getInterfaceIP(interfaces []string) string {
	if len(interfaces) == 0 {
		logger.Debug("getInterfaceIP: no interfaces specified")
		return ""
	}

	if len(interfaces) > 1 || interfaces[0] == "any" {
		logger.Debug("getInterfaceIP: multiple interfaces or 'any', using first non-loopback IP")
		return getFirstNonLoopbackIP()
	}

	ifaceName := interfaces[0]
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		logger.Debug("getInterfaceIP: failed to get interface", "interface", ifaceName, "error", err)
		return ""
	}

	addrs, err := iface.Addrs()
	if err != nil {
		logger.Debug("getInterfaceIP: failed to get interface addresses", "interface", ifaceName, "error", err)
		return ""
	}

	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			if ipnet.IP.To4() != nil {
				logger.Debug("getInterfaceIP: found IPv4 on interface", "interface", ifaceName, "ip", ipnet.IP.String())
				return ipnet.IP.String()
			}
		}
	}

	logger.Debug("getInterfaceIP: no IPv4 found on interface", "interface", ifaceName)
	return ""
}

func applyCaptureBufferStats(stats *management.HunterStats, buffer *capture.PacketBuffer) {
	if stats == nil || buffer == nil {
		return
	}
	applyCaptureBufferObservation(stats, capture.ObserveBuffer(buffer))
}

func applyCaptureBufferObservation(stats *management.HunterStats, observation capture.BufferObservation) {
	applyCaptureBufferGauges(stats, observation.Queue)
	stats.CaptureQueueRetiredPacketProducts = proto.Uint64(observation.RetiredPacketProducts)
	stats.CaptureBufferRegularDrops = observation.RegularDropped
	stats.CaptureBufferSipDrops = observation.SIPDropped
	stats.CaptureBufferSipDemotions = observation.SIPDemoted
	var overflow bool
	stats.PacketsDropped, overflow = counterutil.Sum(stats.CaptureBufferRegularDrops, stats.CaptureBufferSipDrops, stats.BatchChannelDrops, stats.GetRetirementDiscards())
	if overflow || observation.Saturated {
		stats.CountersSaturated = proto.Bool(true)
	}
}

func applyCaptureBufferGauges(stats *management.HunterStats, snapshot capture.PacketBufferSnapshot) {
	stats.CaptureBufferRegularLen = uint64(snapshot.RegularLength)        // #nosec G115 -- channel lengths cannot be negative
	stats.CaptureBufferRegularCapacity = uint64(snapshot.RegularCapacity) // #nosec G115 -- channel capacities cannot be negative
	stats.CaptureBufferSipLen = uint64(snapshot.SIPLength)                // #nosec G115 -- channel lengths cannot be negative
	stats.CaptureBufferSipCapacity = uint64(snapshot.SIPCapacity)         // #nosec G115 -- channel capacities cannot be negative
	stats.CaptureBufferOutputLen = uint64(snapshot.OutputLength)          // #nosec G115 -- channel lengths cannot be negative
	stats.CaptureBufferOutputCapacity = uint64(snapshot.OutputCapacity)   // #nosec G115 -- channel capacities cannot be negative
}

// publishTerminal preserves a run-owned connection failure before waking any
// cancellation observer. Candidate rejection alone never enters this path.
func (m *Manager) publishTerminal(err error) {
	if err == nil {
		return
	}
	m.statusMu.Lock()
	if m.status.State == "terminal" {
		m.statusMu.Unlock()
		return
	}
	m.status.State, m.status.Reason = "terminal", err.Error()
	m.status.ActiveEndpoint, m.status.AttemptEndpoint = "", ""
	m.statusMu.Unlock()
	if m.config.OnTerminalError != nil {
		m.config.OnTerminalError(err)
	}
	select {
	case m.startupError <- err:
	default:
	}
	if m.cancel != nil {
		m.cancel()
	}
}
func (m *Manager) recordAttemptFailure(endpoint string, err error) bool {
	if m.ctx.Err() != nil {
		return true
	}
	m.reconnectAttempts++
	if m.config.MaxReconnectAttempts > 0 && m.reconnectAttempts >= m.config.MaxReconnectAttempts {
		m.publishTerminal(fmt.Errorf("processor reconnect attempts exhausted after %d failures: %w", m.reconnectAttempts, err))
		return true
	}
	m.setSelection("retrying", endpoint, err.Error())
	return false
}
func (m *Manager) markStopping() {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	if m.status.State == "terminal" {
		return
	}
	m.status.State, m.status.Reason = "stopping", "connection manager stopping"
	m.status.ActiveEndpoint, m.status.AttemptEndpoint = "", ""
}

func (m *Manager) markStopped() {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	if m.status.State == "terminal" {
		return
	}
	m.status.State, m.status.Reason = "stopped", "connection manager stopped"
	m.status.ActiveEndpoint, m.status.AttemptEndpoint = "", ""
}

// AcceptedForwardingMode observes the last accepted payload profile without
// consuming its one-shot readiness notification or reinterpreting configuration.
func (m *Manager) AcceptedForwardingMode() management.ForwardingMode {
	return management.ForwardingMode(m.acceptedPayload.Load())
}

//go:build li

// Package li provides ETSI X1/X2/X3 lawful interception support for lippycat.
package li

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/endorses/lippycat/api/gen/management"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/li/iripolicy"
	"github.com/endorses/lippycat/internal/pkg/li/x1"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// X1ClientConfig holds configuration for the X1 client (ADMF notifications).
// These are separate from X1ServerConfig used for the X1 server.
type X1ClientConfig struct {
	// TLSCertFile is the path to the client TLS certificate for mutual TLS with ADMF.
	TLSCertFile string

	// TLSKeyFile is the path to the client TLS private key.
	TLSKeyFile string

	// TLSCAFile is the path to the CA certificate for ADMF server verification.
	TLSCAFile string

	// KeepaliveInterval is the interval for sending keepalive messages to ADMF.
	// Set to 0 to disable keepalive.
	KeepaliveInterval time.Duration
}

// ManagerConfig holds configuration for the LI Manager.
type ManagerConfig struct {
	IRIProfile               iripolicy.Profile
	IRIPolicyProfileRevision string
	// TaskFilterDistributionScope is distributed (default) or local_only.
	TaskFilterDistributionScope string

	// Enabled controls whether LI processing is active.
	Enabled bool

	// X1ListenAddr is the address for the X1 administration interface.
	// Format: "host:port" (e.g., "0.0.0.0:8443")
	X1ListenAddr string

	// X1TLSCertFile is the path to the X1 server TLS certificate.
	X1TLSCertFile string

	// X1TLSKeyFile is the path to the X1 server TLS key.
	X1TLSKeyFile string

	// X1TLSCAFile is the path to the CA certificate for X1 client verification (mutual TLS).
	X1TLSCAFile string

	// ADMFEndpoint is the address of the ADMF for X1 notifications.
	// Format: "https://host:port"
	ADMFEndpoint string

	// NEIdentifier is the network element identifier for X1 responses.
	// Defaults to hostname if empty.
	NEIdentifier string

	// X1Client contains configuration for the X1 client (ADMF notifications).
	X1Client X1ClientConfig

	// FilterPusher integrates with the processor's filter management system.
	FilterPusher FilterPusher

	// SyncOnStartup enables querying the ADMF for task/destination state on startup.
	// When true, the manager will call GetAllDetails to restore state after restart.
	SyncOnStartup bool

	// ADMFCompleteTaskContract enables strict admission of ADMF snapshot tasks.
	// Enable only after establishing complete mediation definitions and repairing
	// existing unknown-window tasks. Read at startup; false preserves compatibility.
	ADMFCompleteTaskContract bool

	// SyncTimeout is the timeout for the startup state sync operation.
	// Defaults to 30s if zero.
	SyncTimeout time.Duration

	// ReconcileInterval is the interval for periodic state reconciliation with ADMF.
	// Set to 0 to disable periodic reconciliation.
	ReconcileInterval time.Duration

	// ReconcileOrphanPolls is how many consecutive reconciliation polls must
	// agree a task is gone from the ADMF before it is torn down. Defaults to
	// defaultReconcileOrphanPolls.
	ReconcileOrphanPolls int

	// TombstoneRetention controls operational retention of deactivated tasks.
	// Zero uses 24 hours. Audit logging remains independent of this registry data.
	TombstoneRetention time.Duration
	// LifecycleInterval controls pending promotion and tombstone maintenance.
	// Zero uses 100 milliseconds.
	LifecycleInterval time.Duration

	// StateFile selects a preinitialized encrypted administrative store. Empty
	// disables persistence; runtime never imports JSON or initializes a store.
	StateFile string
	StateKeys securestore.KeyConfig
	// RADIUSCorrelationStateFile explicitly pins the preexisting reservation
	// allocator. It must match the encrypted snapshot pin when state is enabled.
	RADIUSCorrelationStateFile string

	// RADIUSScope binds X1 targets to an explicitly configured dedicated POI.
	// It is deployment policy, never inferred from an administrative line value.
	RADIUSScope      radius.ScopeBinding
	RADIUSMACProfile string
}

// defaultReconcileOrphanPolls trades one reconcile interval of over-collection
// for immunity to single-poll flukes.
const defaultReconcileOrphanPolls = 2

// PacketProcessor is the callback for processing matched packets.
// Called when a packet matches an active intercept task.
type PacketProcessor func(task *InterceptTask, pkt *types.PacketDisplay)

// PacketBatchProcessor receives one active-task snapshot after provenance checks.
// Its caller holds no registry locks; ordinary per-task admission remains required.
type PacketBatchProcessor func(tasks []*InterceptTask, pkt *types.PacketDisplay)

// Manager coordinates all LI components.
//
// It aggregates:
//   - Registry: task and destination storage
//   - FilterManager: XID-to-filter mapping
//   - X1Server: administration interface for ADMF communication
//   - X1Client: ADMF notification sender (keepalive, error reports)
//   - (Future) DestinationManager: X2/X3 delivery connections
//
// The Manager is the main entry point for LI operations in the processor.
type Manager struct {
	processingDiagnostics managerDiagnosticOwner
	inheritedDiagnostics  managerDiagnosticOwner
	startupDiagnostics    managerDiagnosticOwner
	snapshotDiagnostics   managerDiagnosticOwner
	definitionDiagnostics managerDiagnosticOwner
	iriMu                 sync.RWMutex
	iriObjects            []iripolicy.Object
	iriConfirmed          map[uuid.UUID]bool
	iriCompiled           map[uuid.UUID]iriCompiledTask
	iriSnapshotBlocked    map[uuid.UUID]bool
	onIRIPolicyChanged    func(*InterceptTask) error
	conflictReportMu      sync.Mutex
	conflictReports       map[uuid.UUID]*conflictReportState
	conflictReportWake    chan struct{}
	conflictReportStarted bool
	// Optional test seams are installed before concurrent use.
	conflictReportSend     func(context.Context, uuid.UUID, string) error
	snapshotWaitHook       func()
	iriSnapshotAppliedHook func()
	definitionRepairs      atomic.Uint64
	callbackMu             sync.RWMutex
	onTaskModified         func(previous *InterceptTask)
	onTaskConflict         func(previous *InterceptTask) error
	onCommittedTask        func(current *InterceptTask)
	stopOnce               sync.Once
	stopped                atomic.Bool
	mu                     sync.RWMutex
	// snapshotMu orders complete ADMF snapshots with X1 mutations.
	// Inner administrative transactions, filter cleanup and delivery callbacks
	// retain adminMu, lifecycleMu, then short registry/filter lock ordering.
	// Callbacks may read but must not mutate administration.
	snapshotMu     sync.Mutex
	replayMu       sync.RWMutex
	startupStatus  atomic.Pointer[StartupSyncStatus]
	snapshotStatus atomic.Pointer[SnapshotSyncStatus]
	recoveryCtx    context.Context
	recoveryCancel context.CancelFunc
	adminMu        sync.Mutex
	lifecycleMu    sync.RWMutex
	// destinationMu serializes registry changes with delivery callbacks. Callbacks
	// may read manager state but must not recursively mutate destinations.
	destinationMu        sync.Mutex
	stateStore           administrativeStateStore
	stateTelemetry       atomic.Pointer[EncryptedStateStore]
	startedLifecycle     atomic.Bool
	preparedState        *StateSnapshot
	statePath            string
	stateID              uuid.UUID
	stateIdentity        atomic.Pointer[administrativeIdentity]
	radiusCorrelationPin string
	stateReady           atomic.Bool
	stateFault           atomic.Pointer[administrativeFault]
	stateIntents         []*StateIntent
	stateRevocations     []*StateRevocation
	stateCleanup         map[uuid.UUID][]string
	durableRevoker       DurableRevoker

	config   ManagerConfig
	registry *Registry
	filters  *FilterManager

	// x1Client sends notifications to ADMF.
	x1Client *x1.Client

	// x1Server is the X1 administration interface server.
	x1Server *x1.Server

	// x1ServerCtx controls the X1 server lifecycle.
	x1ServerCtx    context.Context
	x1ServerCancel context.CancelFunc

	// onPacketMatch is called when a packet matches an intercept task.
	// This allows the processor to handle X2/X3 delivery.
	onPacketMatch      atomic.Pointer[packetProcessorHolder]
	onPacketBatchMatch atomic.Pointer[packetBatchProcessorHolder]
	onRADIUSMatch      atomic.Pointer[radiusProcessorHolder]

	// onDestinationCreated is called when a new destination is created via X1.
	// This allows the processor to bridge destinations to the delivery manager.
	onDestinationCreated  func(dest *Destination)
	onDestinationModified func(dest *Destination)
	onDestinationRemoved  func(did uuid.UUID)

	// stats tracks LI processing statistics.
	stats managerAtomicStats

	// orphanStreak counts consecutive polls in which a local task was absent
	// from the ADMF response.
	orphanMu        sync.Mutex
	orphanStreak    map[uuid.UUID]int
	persistedActive map[uuid.UUID]*InterceptTask
	// persistenceCandidates retains unconfirmed definitions across interrupted
	// startups. Protected by adminMu after restore, unlike persistedActive
	// which remains immutable evidence for replay authorization.
	persistenceCandidates map[uuid.UUID]*InterceptTask
	replayConfirmed       map[uuid.UUID]uint64
	commitActivation      func(uuid.UUID, time.Time) error

	// stopChan signals shutdown.
	stopChan chan struct{}
	wg       sync.WaitGroup
}

type packetProcessorHolder struct{ fn PacketProcessor }
type packetBatchProcessorHolder struct{ fn PacketBatchProcessor }

type radiusProcessorHolder struct {
	fn func(*InterceptTask, *radius.Observation)
}

// SetRADIUSPacketProcessor installs the dedicated raw RADIUS delivery callback.
// Observations remain separate from public packet presentation metadata.
func (m *Manager) SetRADIUSPacketProcessor(fn func(*InterceptTask, *radius.Observation)) {
	if fn == nil {
		m.onRADIUSMatch.Store(nil)
		return
	}
	m.onRADIUSMatch.Store(&radiusProcessorHolder{fn: fn})
}

type managerAtomicStats struct {
	radiusStaleReferences       atomic.Uint64
	packetsProcessed            atomic.Uint64
	packetsMatched              atomic.Uint64
	matchErrors                 atomic.Uint64
	rejectedCombinations        atomic.Uint64
	inheritedProvenanceRejected atomic.Uint64
	// Dormant legacy fields: no production recording sites or qualified owner.
	x2EventsSent atomic.Uint64
	x3EventsSent atomic.Uint64
}

// ManagerStats contains LI processing statistics.
type ManagerStats struct {
	// Five active processing totals share this Manager lifetime. Generic matches
	// count once per input; RADIUS matches count distinct admitted tasks per input.
	ProcessingCounterEpoch      string
	ProcessingCountersSaturated bool
	InheritedCounterEpoch       string
	InheritedCountersSaturated  bool
	IRIPolicy                   IRIPolicyStats
	Definitions                 DefinitionStats
	StartupSync                 StartupSyncStatus
	SnapshotSync                SnapshotSyncStatus
	// RADIUSStaleReferences counts rejected task owner references at admission.
	RADIUSStaleReferences       uint64
	PacketsProcessed            uint64
	PacketsMatched              uint64
	MatchErrors                 uint64
	RejectedCombinations        uint64
	InheritedProvenanceRejected uint64
	// Dormant legacy fields, excluded from ProcessingCounterEpoch qualification.
	X2EventsSent uint64
	X3EventsSent uint64
}

// PacketFilterProvenance preserves why a packet matched while crossing the LI
// trust boundary. AuthoritativeCallID must be populated only by the exact-media
// endpoint resolver; an RTP packet's display Call-ID is not proof by itself.
type PacketFilterProvenance struct {
	// CaptureAuthority has already been authenticated by the signed-policy
	// ingress. It binds reused filter IDs to their captured activation generation.
	CaptureAuthority *HandoverAuthority
	// RADIUS is a byte-validated capture observation. RADIUSTrusted is set only
	// by an ingress that establishes the capture source, never from wire fields.
	RADIUS              *radius.Observation
	RADIUSTrusted       bool
	DirectFilterIDs     []string
	InheritedFilterIDs  []string
	AuthoritativeCallID string
	// InheritedFromCallID identifies the single cache entry from which all
	// inherited IDs were loaded. It must equal AuthoritativeCallID for RTP.
	InheritedFromCallID string
}

// TaskAdmission serializes one irreversible delivery acceptance step with task
// deactivation. Callers must Release it promptly and must not hold it across
// encoding, network I/O, or callbacks.
type TaskAdmission struct {
	manager *Manager
	once    sync.Once
}

// Release ends the protected acceptance step.
func (a *TaskAdmission) Release() {
	if a == nil || a.manager == nil {
		return
	}
	a.once.Do(a.manager.lifecycleMu.RUnlock)
}

// AcquireTaskAdmission validates an immutable activation generation and holds a
// read admission barrier. Deactivation and reactivation take the corresponding
// write barrier, so they cannot cross the caller's irreversible enqueue step.
func (m *Manager) AcquireTaskAdmission(xid uuid.UUID, generation uint64) (*TaskAdmission, bool) {
	if generation == 0 {
		return nil, false
	}
	m.lifecycleMu.RLock()
	if !m.administrativeAdmissionReady() {
		m.lifecycleMu.RUnlock()
		return nil, false
	}
	task, err := m.registry.GetTaskDetails(xid)
	if err != nil || !task.IsActive() || task.IsExpired() || task.ActivationGeneration != generation {
		m.lifecycleMu.RUnlock()
		return nil, false
	}
	m.iriMu.RLock()
	policySnapshotBlocked := m.iriSnapshotBlocked[xid]
	m.iriMu.RUnlock()
	if policySnapshotBlocked {
		m.lifecycleMu.RUnlock()
		return nil, false
	}
	return &TaskAdmission{manager: m}, true
}

// NewManager creates a new LI Manager.
//
// The deactivationCallback is called when a task is implicitly deactivated
// (e.g., EndTime expiration). This is used to notify ADMF via X1.
func NewManager(config ManagerConfig, deactivationCallback DeactivationCallback) *Manager {
	config.IRIProfile = cloneIRIProfile(config.IRIProfile)
	recoveryCtx, recoveryCancel := context.WithCancel(context.Background())
	m := &Manager{
		processingDiagnostics: newManagerDiagnosticOwner(),
		inheritedDiagnostics:  newManagerDiagnosticOwner(),
		startupDiagnostics:    newManagerDiagnosticOwner(),
		snapshotDiagnostics:   newManagerDiagnosticOwner(),
		definitionDiagnostics: newManagerDiagnosticOwner(),
		recoveryCtx:           recoveryCtx,
		recoveryCancel:        recoveryCancel,
		config:                config,
		filters:               NewFilterManager(config.FilterPusher),
		stopChan:              make(chan struct{}),
		orphanStreak:          make(map[uuid.UUID]int),
		persistedActive:       make(map[uuid.UUID]*InterceptTask),
		persistenceCandidates: make(map[uuid.UUID]*InterceptTask),
		replayConfirmed:       make(map[uuid.UUID]uint64),
		stateIntents:          []*StateIntent{},
		stateRevocations:      []*StateRevocation{},
		stateCleanup:          make(map[uuid.UUID][]string),
	}

	m.filters.distributionScope = config.TaskFilterDistributionScope

	// Create X1 client if ADMF endpoint is configured.
	// This is used to send notifications (keepalive, errors, etc.) to the ADMF.
	if config.ADMFEndpoint != "" {
		x1ClientConfig := x1.ClientConfig{
			ADMFEndpoint:      config.ADMFEndpoint,
			NEIdentifier:      config.NEIdentifier,
			TLSCertFile:       config.X1Client.TLSCertFile,
			TLSKeyFile:        config.X1Client.TLSKeyFile,
			TLSCAFile:         config.X1Client.TLSCAFile,
			KeepaliveInterval: config.X1Client.KeepaliveInterval,
		}

		client, err := x1.NewClient(x1ClientConfig)
		if err != nil {
			logger.Warn("X1 client creation failed, ADMF notifications disabled",
				"error", err,
				"admf_endpoint", config.ADMFEndpoint,
			)
		} else {
			m.x1Client = client
		}
	}

	// Create deactivation callback that reports to ADMF and then calls user callback.
	internalCallback := func(task *InterceptTask, reason DeactivationReason) {
		m.clearConflictReport(task.XID)
		// Report implicit deactivation to ADMF via X1 client.
		if m.x1Client != nil && reason != DeactivationReasonADMF {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()

				reasonStr := reason.String()
				if reason == DeactivationReasonExpired {
					reasonStr = "Task EndTime reached"
				} else if reason == DeactivationReasonFault {
					reasonStr = task.LastError
					if reasonStr == "" {
						reasonStr = "Task terminated due to fault"
					}
				}

				var reportErr error
				if reason == DeactivationReasonFault {
					reportErr = m.x1Client.ReportTaskTerminatingFault(ctx, task.XID, x1.ErrorCodeGenericError, reasonStr)
				} else {
					reportErr = m.x1Client.ReportTaskImplicitDeactivation(ctx, task.XID, reasonStr)
				}
				if reportErr != nil {
					logger.Error("Failed to report task deactivation to ADMF",
						"xid", task.XID,
						"reason", reason,
						"error", reportErr,
					)
				}
			}()
		}

		// Call user's callback if provided.
		if deactivationCallback != nil {
			deactivationCallback(task, reason)
		}
	}

	m.registry = NewRegistry(internalCallback)
	m.registry.onExpiration = m.expireAdministrativeTask
	m.commitActivation = m.registry.commitActivation

	// Create X1 server if TLS is configured.
	if config.X1ListenAddr != "" && config.X1TLSCertFile != "" && config.X1TLSKeyFile != "" {
		x1Config := x1.ServerConfig{
			ListenAddr:   config.X1ListenAddr,
			TLSCertFile:  config.X1TLSCertFile,
			TLSKeyFile:   config.X1TLSKeyFile,
			TLSCAFile:    config.X1TLSCAFile,
			NEIdentifier: config.NEIdentifier,
		}
		// Wire ADMF identifier learning: when the server receives a request
		// from the ADMF, pass the identifier to the client for outbound messages.
		if m.x1Client != nil {
			x1Config.OnADMFIdentified = m.x1Client.SetADMFIdentifier
		}
		// Create adapters that implement x1.DestinationManager and x1.TaskManager.
		destAdapter := &managerDestinationAdapter{m: m}
		taskAdapter := &managerTaskAdapter{m: m}
		m.x1Server = x1.NewServer(x1Config, destAdapter, taskAdapter)
	}

	return m
}

// Start begins LI Manager operation.
//
// This starts the registry's expiration checker and any other
// background goroutines needed for LI processing.
func (m *Manager) Start() (result error) {
	m.startedLifecycle.Store(true)
	defer func() {
		if result != nil {
			m.adminMu.Lock()
			result = errors.Join(result, m.closeAdministrativeStateLocked())
			m.adminMu.Unlock()
		}
	}()
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.config.Enabled {
		logger.Info("LI Manager disabled")
		return nil
	}
	if err := m.ValidateConfiguration(); err != nil {
		return err
	}
	if err := m.restorePersistedState(); err != nil {
		return fmt.Errorf("restore LI state (interception remains disarmed): %w", err)
	}
	if err := m.validateStrictTransition(); err != nil {
		return err
	}
	// Verify the configured store is writable before starting any listener or
	// lifecycle goroutine. A persistence fault must fail closed.
	if err := m.persistState(); err != nil {
		return fmt.Errorf("initialize LI state persistence (interception remains disarmed): %w", err)
	}

	// Bind and start X1 before launching lifecycle workers. Listener or TLS
	// startup failures must leave the manager entirely unstarted.
	if m.x1Server != nil {
		serverCtx, serverCancel := context.WithCancel(context.Background())
		ready := make(chan error, 1)
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			if err := m.x1Server.StartReady(serverCtx, ready); err != nil {
				logger.Error("X1 server error", "error", err)
			}
		}()
		if err := <-ready; err != nil {
			serverCancel()
			m.wg.Wait()
			return fmt.Errorf("start X1 server: %w", err)
		}
		m.x1ServerCtx, m.x1ServerCancel = serverCtx, serverCancel
		logger.Info("X1 server started", "addr", m.x1Server.Addr())
	} else if m.config.X1ListenAddr != "" {
		logger.Warn("X1 server not started: TLS certificate not configured",
			"addr", m.config.X1ListenAddr,
			"hint", "provide --li-x1-tls-cert and --li-x1-tls-key",
		)
	}

	// Start lifecycle management only after the authenticated administration
	// listener is ready.
	m.registry.Start()
	m.wg.Add(1)
	go m.runLifecycleMaintenance()

	// Start X1 client if configured (for ADMF notifications).
	if m.x1Client != nil {
		m.x1Client.Start()

		// Send startup notification to ADMF.
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			ctx, cancel := context.WithTimeout(m.recoveryCtx, m.syncAttemptTimeout())
			defer cancel()
			if err := m.x1Client.ReportStartup(ctx); err != nil {
				logger.Warn("Failed to send startup notification to ADMF",
					"error", err,
					"admf", m.config.ADMFEndpoint,
				)
			}
		}()

		logger.Info("X1 client started", "admf_endpoint", m.config.ADMFEndpoint)
	}

	// Sync state from ADMF on startup if configured.
	if m.config.SyncOnStartup && m.x1Client != nil {
		if m.attemptStartupSync() {
			m.wg.Add(1)
			go m.retryStartupSync()
		}
	}

	if err := m.administrativeError(); err != nil {
		return err
	}
	// Start periodic reconciliation if configured.
	if m.config.ReconcileInterval > 0 && m.x1Client != nil {
		m.wg.Add(1)
		go m.startReconciliation()
	}

	logger.Info("LI Manager started",
		"x1_listen", m.config.X1ListenAddr,
		"admf_endpoint", m.config.ADMFEndpoint,
	)
	return nil
}

// ValidateConfiguration checks security-sensitive LI configuration before any
// listener or background worker is started.
func (m *Manager) ValidateConfiguration() error {
	if _, err := sharedfilter.ParseDistributionScope(m.config.TaskFilterDistributionScope); err != nil {
		return err
	}
	configured := m.config.X1ListenAddr != "" || m.config.X1TLSCertFile != "" ||
		m.config.X1TLSKeyFile != "" || m.config.X1TLSCAFile != ""
	if !configured {
		return nil
	}
	if m.config.X1ListenAddr == "" || m.config.X1TLSCertFile == "" ||
		m.config.X1TLSKeyFile == "" || m.config.X1TLSCAFile == "" {
		return errors.New("incomplete X1 configuration: listen address, server certificate, server key, and client CA are all required")
	}
	if m.x1Server == nil {
		return errors.New("X1 server was not constructed from the configured authenticated listener")
	}
	if err := m.x1Server.ValidateConfiguration(); err != nil {
		return fmt.Errorf("validate X1 server configuration: %w", err)
	}
	return nil
}

// Stop halts LI Manager operation.
func (m *Manager) Stop() { m.stopOnce.Do(m.stop) }

func (m *Manager) stop() {
	m.stopped.Store(true)
	m.recoveryCancel()
	m.stopConflictReports()
	m.mu.Lock()
	defer m.mu.Unlock()

	// Send shutdown notification to ADMF before stopping X1 client.
	if m.x1Client != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := m.x1Client.ReportShutdown(ctx); err != nil {
			logger.Warn("Failed to send shutdown notification to ADMF",
				"error", err,
				"admf", m.config.ADMFEndpoint,
			)
		}
		cancel()
	}

	// Stop X1 server.
	if m.x1ServerCancel != nil {
		m.x1ServerCancel()
	}
	if m.x1Server != nil {
		if err := m.x1Server.Shutdown(); err != nil {
			logger.Error("X1 server shutdown error", "error", err)
		}
	}

	// Stop X1 client.
	if m.x1Client != nil {
		m.x1Client.Stop()
	}

	close(m.stopChan)
	m.registry.Stop()
	m.wg.Wait()
	m.adminMu.Lock()
	if err := m.closeAdministrativeStateLocked(); err != nil {
		logger.Error("Close LI state store failed", "error", err)
	}
	m.adminMu.Unlock()

	processing := m.processingCounterSnapshot()
	version := uint32(0)
	if processing.CounterEpoch != "" {
		version = 1
	}
	logger.Info("LI Manager stopped",
		"counter_version", version, "counter_epoch", processing.CounterEpoch, "counters_saturated", processing.CountersSaturated,
		"radius_stale_references", processing.RADIUSStaleReferences,
		"packets_processed", processing.PacketsProcessed,
		"packets_matched", processing.PacketsMatched,
	)
}

// syncStateFromADMF queries the ADMF for all tasks and destinations,
// and restores them into the local registry. This is used on startup
// to recover state after a restart without waiting for ADMF to re-push.
func (m *Manager) syncStateFromADMF(ctx context.Context) error {
	m.snapshotMu.Lock()
	defer m.snapshotMu.Unlock()
	return m.syncStateFromADMFLocked(ctx)
}

func (m *Manager) syncStateFromADMFLocked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	resp, err := m.x1Client.GetAllDetails(ctx)
	if err != nil {
		m.recordSnapshotRequestFailure(err, "startup")
		// Unsupported is a terminal capability outcome, not a recovered snapshot.
		var admfErr *x1.ADMFError
		if errors.As(err, &admfErr) && admfErr.IsUnsupportedOperation() {
			logger.Warn("ADMF does not support GetAllDetails, skipping state sync",
				"admf", m.config.ADMFEndpoint,
			)
			return errStartupSyncUnsupported
		}
		return fmt.Errorf("get all details from ADMF: %w", err)
	}

	snapshot, taskCount, destCount := m.applyADMFSnapshotEntries(resp, true)
	defer m.publishSnapshotStatus(snapshot, "startup")

	// The ADMF defines what may be armed. Merging additively lets state that no
	// ADMF ever authorised survive on disk and be re-armed every restart, so
	// drop whatever the ADMF did not return.
	removedTasks := m.removeOrphanedTasks(snapshot, false)
	removedDestinations := m.removeOrphanedDestinations(snapshot)
	removedFilters := m.removeOrphanedLIFilters(snapshot)
	if snapshot.tasksComplete() && !snapshot.status.TaskOrphanRemovalSuppressed {
		m.adminMu.Lock()
		for xid := range m.persistenceCandidates {
			if !snapshot.tasks[xid] {
				delete(m.persistenceCandidates, xid)
			}
		}
		err := m.persistStateLocked()
		m.adminMu.Unlock()
		if err != nil {
			snapshot.fail("snapshot", "persistence_failed", -1, uuid.Nil)
			return fmt.Errorf("persist startup reconciliation: %w", err)
		}
	}

	if snapshot.status.TotalFailures > 0 {
		return &incompleteStartupSnapshot{taskFailures: snapshot.convErrors, destinationFailures: snapshot.destinationConvErrors, genericObjectFailures: snapshot.iriConvErrors}
	}

	logger.Info("ADMF state sync complete",
		"tasks", taskCount,
		"destinations", destCount,
		"task_errors", snapshot.convErrors,
		"destination_errors", snapshot.destinationConvErrors,
		"orphan_tasks_removed", removedTasks,
		"orphan_destinations_removed", removedDestinations,
		"orphan_filters_removed", removedFilters,
	)

	return nil
}

// activateStartupTask preserves an unchanged persisted activation only while
// holding the same lifecycle barrier as normal activation. All other activations
// must advance the durable watermark, including when ADMF never confirms a task.
func (m *Manager) activateStartupTask(task *InterceptTask) error {
	m.adminMu.Lock()
	defer m.adminMu.Unlock()
	if err := m.ensureAdministrativeStateLocked(); err != nil {
		return err
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	bound, err := m.bindIRIPolicyTaskLocked(task)
	if err != nil {
		return err
	}
	task = bound
	if m.stateStore != nil {
		return m.activatePersistentTaskLocked(task, true)
	}
	if restored := m.persistedActive[task.XID]; restored != nil {
		generation := restored.ActivationGeneration
		m.registry.seedGeneration(task.XID, generation)
		if !IsRADIUSTask(task) && generation > 0 && equivalentTaskDefinition(restored, task) {
			m.registry.mu.Lock()
			if _, exists := m.registry.tasks[task.XID]; !exists && m.registry.generations[task.XID] == generation {
				m.registry.generations[task.XID]--
			}
			m.registry.mu.Unlock()
			// Restore the watermark even if validation or filter activation fails.
			defer m.registry.seedGeneration(task.XID, generation)
		}
	}
	return m.activateTask(task)
}

func (m *Manager) removeOrphanedDestinations(snapshot *admfSnapshot) int {
	if !snapshot.destinationsComplete() || !snapshot.tasksComplete() {
		snapshot.status.DestinationOrphanRemovalSuppressed = true
		return 0
	}
	local := m.ListDestinations()
	slices.SortFunc(local, func(a, b *Destination) int { return strings.Compare(a.DID.String(), b.DID.String()) })
	if len(local) > 0 && len(snapshot.destinations) == 0 {
		snapshot.status.DestinationOrphanRemovalSuppressed = true
		return 0
	}
	// Retained tasks, including unconfirmed persisted candidates and tasks
	// awaiting their absence threshold, may still own destination references.
	referenced := snapshot.referencedDestinations
	retain := func(task *InterceptTask) {
		if task.Status == TaskStatusActive || task.Status == TaskStatusPending || task.Status == TaskStatusSuspended || task.Definition.Candidate {
			for _, did := range task.DestinationIDs {
				referenced[did] = true
			}
		}
	}
	m.registry.ListTasks(func(task *InterceptTask) bool { retain(task); return true })
	m.adminMu.Lock()
	for _, task := range m.persistenceCandidates {
		retain(task)
	}
	m.adminMu.Unlock()
	removed := 0
	for _, dest := range local {
		if snapshot.destinations[dest.DID] {
			continue
		}
		if referenced[dest.DID] {
			snapshot.status.DestinationOrphanRemovalSuppressed = true
			continue
		}
		if err := m.RemoveDestination(dest.DID); err != nil {
			snapshot.fail("destination", "removal_failed", -1, dest.DID)
			continue
		}
		removed++
	}
	return removed
}

// removeOrphanedTasks deactivates local tasks the ADMF no longer has, so a lost
// DeactivateTask cannot leave an intercept running without authorisation.
//
// requireStreak makes N consecutive polls agree before acting; startup passes
// false because its local state came off disk and was never ADMF-checked.
// A GetAllDetails failure never reaches here — callers return first.
func (m *Manager) removeOrphanedTasks(snapshot *admfSnapshot, requireStreak bool) int {
	if !snapshot.tasksComplete() {
		snapshot.status.TaskOrphanRemovalSuppressed = true
		m.clearOrphanStreaks()
		return 0
	}

	// Collect before deactivating: ListTasks holds the registry read lock for
	// the callback, and DeactivateTask takes the write lock.
	var orphans []uuid.UUID
	m.registry.ListTasks(func(task *InterceptTask) bool {
		if task.Status != TaskStatusActive && task.Status != TaskStatusPending && !(task.Status == TaskStatusSuspended && task.Definition.ConflictDisarmed) {
			return true
		}
		if !snapshot.tasks[task.XID] {
			orphans = append(orphans, task.XID)
		}
		return true
	})
	m.adminMu.Lock()
	for xid, task := range m.persistenceCandidates {
		if task.Definition.Candidate && !snapshot.tasks[xid] {
			orphans = append(orphans, xid)
		}
	}
	m.adminMu.Unlock()

	if len(orphans) == 0 {
		m.clearOrphanStreaks()
		return 0
	}

	// The ADMF recovery procedure truncates its tables and re-syncs, answering
	// successfully with zero tasks meanwhile. Never disarm everything on that.
	if len(snapshot.tasks) == 0 {
		snapshot.status.TaskOrphanRemovalSuppressed = true
		m.clearOrphanStreaks()
		return 0
	}

	threshold := 1
	if requireStreak {
		threshold = m.orphanPollThreshold()
	}

	slices.SortFunc(orphans, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
	removed := 0
	for _, xid := range m.recordOrphanStreaks(orphans, threshold) {
		if err := m.DeactivateTask(xid); err != nil {
			snapshot.fail("task", "removal_failed", -1, xid)
			continue
		}
		// Log the committed removal; failed attempts use deduplicated diagnostics.
		logger.Warn("Reconciliation: deactivated task absent from ADMF", "xid", xid, "admf_tasks", len(snapshot.tasks))
		m.clearOrphanStreak(xid)
		removed++
	}
	return removed
}

// removeOrphanedLIFilters makes the persisted filter set match the targets of
// tasks that are actually active locally. An ADMF-listed task whose activation
// failed is deliberately excluded. Active local tasks retained during the
// periodic orphan grace streak remain included.
func (m *Manager) removeOrphanedLIFilters(snapshot *admfSnapshot) int {
	m.adminMu.Lock()
	defer m.adminMu.Unlock()
	if err := m.ensureAdministrativeStateLocked(); err != nil {
		return 0
	}
	lister, ok := m.config.FilterPusher.(FilterLister)
	if !ok {
		return 0
	}
	if !snapshot.complete() {
		// Preserve unknown possible orphans on a partial snapshot. Filters
		// explicitly owned by a parsed but refused task are safe to withdraw
		// when no live local activation owns them. Legacy prefixes are ambiguous.
		removed := 0
		for xid, targets := range snapshot.rejectedTasks {
			if current, err := m.registry.GetTaskDetails(xid); err == nil && current.Status == TaskStatusActive {
				continue
			}
			for i := 0; i < targets; i++ {
				id := fmt.Sprintf(liFilterIDPrefix+"%s-%d", xid.String(), i)
				for _, existing := range lister.ListFilterIDs() {
					if existing != id {
						continue
					}
					if err := m.config.FilterPusher.DeleteFilter(id); err != nil {
						logger.Error("Withdraw refused ADMF task filter", "filter_id", id, "error", err)
					} else {
						removed++
					}
				}
			}
		}
		return removed
	}

	expected := make(map[string]bool)
	legacyOwners := make(map[string][]uuid.UUID)
	activeTasks := 0
	m.registry.ListTasks(func(task *InterceptTask) bool {
		if task.Status != TaskStatusActive {
			return true
		}
		activeTasks++
		targets := len(task.Targets)
		if IsRADIUSTask(task) {
			targets = 1
		}
		for i := 0; i < targets; i++ {
			expected[fmt.Sprintf(liFilterIDPrefix+"%s-%d", task.XID.String(), i)] = true
		}
		xid := task.XID
		prefix := xid.String()[:8]
		legacyOwners[prefix] = append(legacyOwners[prefix], xid)
		return true
	})

	var orphans []string
	var migrations []string
	for _, id := range lister.ListFilterIDs() {
		owner, isLI := liFilterXIDPrefix(id)
		if !isLI {
			continue
		}
		if len(owner) == 8 {
			matches := legacyOwners[owner]
			switch len(matches) {
			case 0:
				orphans = append(orphans, id)
			case 1:
				// ActivateTask has installed the canonical replacement already.
				migrations = append(migrations, id)
			default:
				logger.Error("Startup reconciliation: ambiguous legacy LI filter retained; ownership cannot be proven",
					"filter_id", id, "xid_prefix", owner, "candidate_xids", matches)
			}
			continue
		}
		if !expected[id] {
			orphans = append(orphans, id)
		}
	}
	orchans := append(orphans, migrations...)
	if len(orchans) == 0 {
		return 0
	}

	if len(snapshot.tasks) == 0 && activeTasks > 0 {
		snapshot.status.TaskOrphanRemovalSuppressed = true
		return 0
	}

	if m.stateStore != nil {
		removed, err := m.cleanupPersistentFiltersLocked(orchans)
		if err != nil {
			logger.Error("Persist orphan LI filter cleanup failed", "error", err)
		}
		return removed
	}
	removed := 0
	for _, id := range orchans {
		reason := "orphan"
		if slices.Contains(migrations, id) {
			reason = "legacy_migration"
		}
		logger.Warn("Startup reconciliation: removing legacy or orphaned LI filter", "filter_id", id, "reason", reason)
		if err := m.config.FilterPusher.DeleteFilter(id); err != nil {
			logger.Error("Startup reconciliation: failed to remove orphaned LI filter",
				"filter_id", id,
				"error", err,
			)
			continue
		}
		removed++
	}
	return removed
}

func (m *Manager) orphanPollThreshold() int {
	if m.config.ReconcileOrphanPolls > 0 {
		return m.config.ReconcileOrphanPolls
	}
	return defaultReconcileOrphanPolls
}

// recordOrphanStreaks bumps each orphan's consecutive-absence count, resets
// tasks that reappeared, and returns those that have reached threshold.
func (m *Manager) recordOrphanStreaks(orphans []uuid.UUID, threshold int) []uuid.UUID {
	m.orphanMu.Lock()
	defer m.orphanMu.Unlock()

	current := make(map[uuid.UUID]bool, len(orphans))
	for _, xid := range orphans {
		current[xid] = true
	}
	for xid := range m.orphanStreak {
		if !current[xid] {
			delete(m.orphanStreak, xid)
		}
	}

	var due []uuid.UUID
	for _, xid := range orphans {
		m.orphanStreak[xid]++
		if m.orphanStreak[xid] >= threshold {
			due = append(due, xid)
			continue
		}
		logger.Info("Reconciliation: task absent from ADMF, awaiting confirmation",
			"xid", xid,
			"polls", m.orphanStreak[xid],
			"required", threshold,
		)
	}
	return due
}

func (m *Manager) clearOrphanStreaks() {
	m.orphanMu.Lock()
	defer m.orphanMu.Unlock()
	clear(m.orphanStreak)
}

func (m *Manager) clearOrphanStreak(xid uuid.UUID) {
	m.orphanMu.Lock()
	defer m.orphanMu.Unlock()
	delete(m.orphanStreak, xid)
}

// startReconciliation runs periodic state reconciliation with the ADMF.
// It compares local registry state with ADMF state and logs discrepancies.
func (m *Manager) startReconciliation() {
	defer m.wg.Done()

	ticker := time.NewTicker(m.config.ReconcileInterval)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopChan:
			return
		case <-ticker.C:
			m.reconcileWithADMF()
		}
	}
}

// reconcileWithADMF queries the ADMF for current state and compares it
// with the local registry, activating missing tasks and withdrawing absent
// tasks after the configured number of complete, agreeing snapshots.
func (m *Manager) reconcileWithADMF() {
	if m.StartupSyncStatus().State == StartupSyncUnsupported {
		return
	}
	// Before the first usable snapshot, retain startup replay/candidate semantics.
	// Once individual entries have been applied, a persistently failing entry
	// must not starve normal reconciliation of the other tasks. Startup retries
	// continue independently, and both paths retain incomplete-snapshot guards.
	if status := m.StartupSyncStatus(); !status.partialSnapshot && (status.State == StartupSyncPending || status.State == StartupSyncRetryableFailure) {
		m.attemptStartupSync()
		return
	}
	m.snapshotMu.Lock()
	defer m.snapshotMu.Unlock()
	syncTimeout := m.config.SyncTimeout
	if syncTimeout == 0 {
		syncTimeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(m.recoveryCtx, syncTimeout)
	defer cancel()

	resp, err := m.x1Client.GetAllDetails(ctx)
	if err != nil {
		m.recordSnapshotRequestFailure(err, "periodic")
		var admfErr *x1.ADMFError
		if errors.As(err, &admfErr) && admfErr.IsUnsupportedOperation() {
			logger.Debug("ADMF does not support GetAllDetails, skipping reconciliation")
			return
		}
		return
	}

	snapshot, activated, _ := m.applyADMFSnapshotEntries(resp, false)
	defer m.publishSnapshotStatus(snapshot, "periodic")

	// Tear down tasks the ADMF no longer has, rather than only warning: an
	// intercept the ADMF has dropped is running without authorisation.
	deactivated := m.removeOrphanedTasks(snapshot, true)
	removedDestinations := m.removeOrphanedDestinations(snapshot)
	removedFilters := m.removeOrphanedLIFilters(snapshot)
	if err := m.persistState(); err != nil {
		snapshot.fail("snapshot", "persistence_failed", -1, uuid.Nil)
	}

	if activated > 0 || deactivated > 0 || removedDestinations > 0 || removedFilters > 0 {
		logger.Info("ADMF reconciliation complete",
			"activated", activated,
			"deactivated", deactivated,
			"destinations_removed", removedDestinations,
			"orphan_filters_removed", removedFilters,
			"admf_tasks", len(snapshot.tasks),
		)
	} else {
		logger.Debug("ADMF reconciliation complete, no discrepancies",
			"admf_tasks", len(snapshot.tasks),
		)
	}
}

// SetPacketProcessor sets the callback for matched packets.
//
// This is called by the processor to handle X2/X3 delivery.
func (m *Manager) SetPacketProcessor(processor PacketProcessor) {
	if processor == nil {
		m.onPacketMatch.Store(nil)
		return
	}
	m.onPacketMatch.Store(&packetProcessorHolder{fn: processor})
}

// SetPacketBatchProcessor installs packet-scoped preparation and fan-out. When
// unset, the legacy per-task callback remains the complete compatibility path.
func (m *Manager) SetPacketBatchProcessor(fn PacketBatchProcessor) {
	if fn == nil {
		m.onPacketBatchMatch.Store(nil)
		return
	}
	m.onPacketBatchMatch.Store(&packetBatchProcessorHolder{fn: fn})
}

// SetDestinationCreatedCallback sets a callback invoked when destinations are created via X1.
func (m *Manager) SetDestinationCreatedCallback(cb func(dest *Destination)) {
	m.callbackMu.Lock()
	defer m.callbackMu.Unlock()
	m.onDestinationCreated = cb
}

// SetDestinationModifiedCallback sets a callback invoked when destinations are modified via X1.
func (m *Manager) SetDestinationModifiedCallback(cb func(dest *Destination)) {
	m.callbackMu.Lock()
	defer m.callbackMu.Unlock()
	m.onDestinationModified = cb
}

// SetDestinationRemovedCallback sets a callback invoked when destinations are removed via X1.
func (m *Manager) SetDestinationRemovedCallback(cb func(did uuid.UUID)) {
	m.callbackMu.Lock()
	defer m.callbackMu.Unlock()
	m.onDestinationRemoved = cb
}

// ProcessPacket processes a packet that has already been matched by the
// filter infrastructure.
//
// This is called by the processor when a packet matches one or more filters.
// The matchedFilterIDs come from lippycat's existing optimized filter system
// (IP hash map, PhoneNumberMatcher, SIP URI Aho-Corasick) - the LI Manager
// does NOT do its own matching.
//
// Flow:
//  1. Hunter matches packet using optimized filters (Phase 0 infrastructure)
//  2. Processor receives packet with matched filter IDs
//  3. ProcessPacket looks up which XIDs those filter IDs belong to
//  4. PacketProcessor callback is invoked for X2/X3 delivery
func (m *Manager) ProcessPacket(pkt *types.PacketDisplay, matchedFilterIDs []string) {
	m.ProcessPacketWithProvenance(pkt, PacketFilterProvenance{DirectFilterIDs: matchedFilterIDs})
}

// ProcessPacketWithProvenance processes a packet while defensively validating
// direct-versus-inherited filter provenance. For RTP, only packet-level IP/CIDR
// matches are valid direct evidence. Identity matches must be inherited from the
// single authoritatively resolved call, and the resolver's Call-ID must agree
// with the Call-ID carried by the packet.
func (m *Manager) ProcessPacketWithProvenance(pkt *types.PacketDisplay, provenance PacketFilterProvenance) {
	if !m.administrativeAdmissionReady() {
		return
	}
	if provenance.RADIUS != nil || (pkt != nil && (pkt.RADIUSData != nil || pkt.Protocol == "RADIUS")) {
		m.processRADIUSPacket(pkt, provenance)
		return
	}
	matchedFilterIDs := m.validatedFilterIDs(pkt, provenance)
	if pkt == nil || len(matchedFilterIDs) == 0 {
		return
	}

	if !m.config.Enabled {
		return
	}

	// Update stats
	m.processingDiagnostics.addAtomic(&m.stats.packetsProcessed, 1)

	// Look up which LI tasks these filter IDs belong to
	matches := m.filters.LookupMatches(matchedFilterIDs)
	if len(matches) == 0 {
		return
	}

	// Update match stats and get processor
	m.processingDiagnostics.addAtomic(&m.stats.packetsMatched, 1)
	holder := m.onPacketMatch.Load()
	batch := m.onPacketBatchMatch.Load()

	if holder == nil && batch == nil {
		return
	}
	var tasks []*InterceptTask

	// Resolve the entire snapshot before packet-scoped preparation.
	for _, match := range matches {
		task, err := m.registry.GetTaskDetails(match.XID)
		if err != nil {
			// Task may have been deactivated between match and lookup
			m.processingDiagnostics.addAtomic(&m.stats.matchErrors, 1)
			continue
		}

		if !task.IsActive() || IsRADIUSTask(task) || !m.handoverMatchCurrent(provenance.CaptureAuthority, match, task) {
			continue
		}

		if batch == nil {
			// Preserve legacy lookup/callback ordering when correlation is disabled.
			// A previous callback may retire a later matching task.
			holder.fn(task, pkt)
		} else {
			tasks = append(tasks, task)
		}
	}
	if len(tasks) == 0 {
		return
	}
	if batch != nil {
		batch.fn(tasks, pkt)
		return
	}
}

func (m *Manager) validatedFilterIDs(pkt *types.PacketDisplay, provenance PacketFilterProvenance) []string {
	if pkt == nil || pkt.VoIPData == nil || !pkt.VoIPData.IsRTP {
		ids := stableFilterUnion(provenance.DirectFilterIDs, provenance.InheritedFilterIDs)
		valid := ids[:0]
		for _, id := range ids {
			if match, ok := m.filters.LookupFilter(id); !ok || !sharedfilter.IsRADIUSFilter(match.Filter.Type) {
				valid = append(valid, id)
			}
		}
		return valid
	}

	valid := make([]string, 0, len(provenance.DirectFilterIDs)+len(provenance.InheritedFilterIDs))
	for _, filterID := range provenance.DirectFilterIDs {
		match, exists := m.filters.LookupFilter(filterID)
		if exists && match.Filter.Type == management.FilterType_FILTER_IP_ADDRESS {
			valid = append(valid, match.FilterID)
		}
	}

	authoritative := provenance.AuthoritativeCallID != "" &&
		pkt.VoIPData.CallID == provenance.AuthoritativeCallID &&
		provenance.InheritedFromCallID == provenance.AuthoritativeCallID
	for _, filterID := range provenance.InheritedFilterIDs {
		match, exists := m.filters.LookupFilter(filterID)
		localSelection := false
		if exists && provenance.CaptureAuthority != nil && provenance.CaptureAuthority.Version == 2 {
			for _, grant := range provenance.CaptureAuthority.Grants {
				if grant.LocalOnly && grant.FilterID == filterID {
					localSelection = true
					break
				}
			}
		}
		if authoritative && exists && (match.Filter.Type != management.FilterType_FILTER_IP_ADDRESS || localSelection) && !sharedfilter.IsRADIUSFilter(match.Filter.Type) {
			valid = append(valid, match.FilterID)
		} else if exists {
			m.inheritedDiagnostics.addAtomic(&m.stats.inheritedProvenanceRejected, 1)
		}
	}
	return stableFilterUnion(valid, nil)
}

func stableFilterUnion(first, second []string) []string {
	result := make([]string, 0, len(first)+len(second))
	seen := make(map[string]struct{}, len(first)+len(second))
	for _, ids := range [][]string{first, second} {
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

// ActivateTask adds and activates a new intercept task.
//
// This creates filters for the task's targets and pushes them
// to the filter management system.
func (m *Manager) ActivateTask(task *InterceptTask) error {
	if task != nil && m.config.TaskFilterDistributionScope == "local_only" {
		if _, err := m.filters.filtersForTask(task); err != nil {
			return err
		}
	}
	if task != nil && task.Definition.Source == "" {
		task = cloneInterceptTask(task)
		task.Definition = authoritativeDefinition(task)
	}
	m.adminMu.Lock()
	defer m.adminMu.Unlock()
	if err := m.ensureAdministrativeStateLocked(); err != nil {
		return err
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if task != nil {
		bound, err := m.bindIRIPolicyTaskLocked(task)
		if err != nil {
			return err
		}
		task = bound
	}
	if task != nil && !IsRADIUSTask(task) && task.Definition.Source == DefinitionPush {
		if !task.Definition.Completeness.Complete() && m.config.ADMFCompleteTaskContract {
			if _, err := m.registry.GetTaskDetails(task.XID); errors.Is(err, ErrTaskNotFound) {
				if held := m.persistenceCandidates[task.XID]; held != nil {
					if equivalentTaskDefinition(held, task) {
						return nil
					}
					return ErrTaskDefinitionConflict
				}
				return m.storeDefinitionCandidateLocked(task)
			}
		}
		if held, err := m.registry.GetTaskDetails(task.XID); err == nil && held.Definition.Source == DefinitionPull && task.Definition.Completeness.Complete() && (held.Status == TaskStatusActive || held.Status == TaskStatusPending) {
			if err := m.promoteTaskDefinitionLocked(task); err != nil {
				return err
			}
			m.definitionDiagnostics.addAtomic(&m.definitionRepairs, 1)
			logger.Info("LI task definition repaired", "xid", task.XID, "provenance", DefinitionPush, "fields", changedDefinitionFields(held, task), "reason", "full_activation")
			return nil
		}
	}
	return m.activateTask(task)
}

func (m *Manager) activateTask(task *InterceptTask) error {
	if m.stateStore != nil {
		return m.activatePersistentTaskLocked(task, false)
	}
	if task == nil {
		return fmt.Errorf("%w: task is nil", ErrInvalidTask)
	}
	isReactivation := false
	var previousGeneration uint64
	if existing, err := m.registry.GetTaskDetails(task.XID); err == nil {
		switch existing.Status {
		case TaskStatusActive, TaskStatusPending:
			if equivalentTaskDefinition(existing, task) {
				// A retry is deliberately a pure read: do not bump the generation,
				// reinstall filters, move a pending boundary, or persist state.
				return nil
			}
			return fmt.Errorf("%w: XID %s is %s", ErrTaskDefinitionConflict, task.XID, existing.Status)
		case TaskStatusSuspended, TaskStatusFailed:
			return fmt.Errorf("%w: XID %s is %s", ErrTaskDefinitionConflict, task.XID, existing.Status)
		case TaskStatusDeactivated:
			if !equivalentReactivationIdentity(existing, task) {
				return fmt.Errorf("%w: XID %s", ErrReactivationIdentityConflict, task.XID)
			}
			if err := validateReactivationDefinition(task); err != nil {
				return err
			}
			isReactivation = true
			previousGeneration = existing.ActivationGeneration
		default:
			return fmt.Errorf("%w: XID %s has unknown status %d", ErrTaskDefinitionConflict, task.XID, existing.Status)
		}
	} else if !errors.Is(err, ErrTaskNotFound) {
		return fmt.Errorf("check activation retry for XID %s: %w", task.XID, err)
	}

	// First activate in registry (validates task)
	if err := m.registry.ActivateTask(task); err != nil {
		if errors.Is(err, ErrUnsupportedDeliveryCombination) {
			m.processingDiagnostics.addAtomic(&m.stats.rejectedCombinations, 1)
		}
		return err
	}

	// Create filters for the task
	registered, getErr := m.registry.GetTaskDetails(task.XID)
	if getErr != nil {
		return fmt.Errorf("read activation identity for XID %s: %w", task.XID, getErr)
	}
	// Reserve the generation durably before installing enforcement or releasing
	// lifecycle admission. A later state-write fault must not let product use a
	// generation that a restart can allocate again.
	if err := m.persistStateLocked(); err != nil {
		return errors.Join(fmt.Errorf("reserve activation generation for XID %s: %w", task.XID, err),
			m.registry.rollbackActivation(task.XID, registered.ActivatedAt))
	}
	if registered.Status == TaskStatusPending {
		if err := m.commitActivation(task.XID, registered.ActivatedAt); err != nil {
			return err
		}
		m.retirePersistenceCandidate(task.XID)
		logTaskActivation(isReactivation, registered, previousGeneration, 0)
		return m.persistStateLocked()
	}
	filterIDs, err := m.filters.CreateFiltersForTask(registered)
	if err != nil {
		rollbackErr := m.registry.rollbackActivation(task.XID, registered.ActivatedAt)
		return errors.Join(fmt.Errorf("activate XID %s: %w", task.XID, err), rollbackErr)
	}
	if err := m.commitActivation(task.XID, registered.ActivatedAt); err != nil {
		return errors.Join(fmt.Errorf("commit activation XID %s: %w", task.XID, err),
			m.filters.RemoveFiltersForTask(task.XID), m.registry.rollbackActivation(task.XID, registered.ActivatedAt))
	}
	m.retirePersistenceCandidate(task.XID)

	logTaskActivation(isReactivation, registered, previousGeneration, len(filterIDs))
	return m.persistStateLocked()
}

// Only committed ownership replaces an unconfirmed startup candidate. Snapshot
// writes can observe provisional activations that subsequently roll back.
func (m *Manager) retirePersistenceCandidate(xid uuid.UUID) {
	delete(m.persistenceCandidates, xid)
}

func logTaskActivation(reactivation bool, task *InterceptTask, previousGeneration uint64, filterCount int) {
	operation := "activation"
	message := "LI task activated"
	if reactivation {
		operation = "reactivation"
		message = "LI task reactivated"
	} else if task.Status == TaskStatusPending {
		message = "LI task registered pending"
	}
	logger.Info(message,
		"operation", operation,
		"xid", task.XID,
		"previous_generation", previousGeneration,
		"new_generation", task.ActivationGeneration,
		"state", task.Status.String(),
		"destinations", len(task.DestinationIDs),
		"filters", filterCount,
	)
}

func (m *Manager) completeExpiration(task *InterceptTask) error {
	filterIDs := m.filters.GetFiltersForXID(task.XID)
	if err := m.filters.RemoveFiltersForTask(task.XID); err != nil {
		return fmt.Errorf("withdraw %d filters: %w", len(filterIDs), err)
	}
	if err := m.registry.finishExpiration(task.XID, task.ActivationGeneration); err != nil {
		return err
	}
	logger.Info("LI task expired", "xid", task.XID, "end_time", task.EndTime, "filters", len(filterIDs), "cleanup", "complete")
	return m.persistStateLocked()
}

// ModifyTask updates an existing task's parameters atomically.
func (m *Manager) ModifyTask(xid uuid.UUID, mod *TaskModification) error {
	m.adminMu.Lock()
	defer m.adminMu.Unlock()
	if err := m.ensureAdministrativeStateLocked(); err != nil {
		return err
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	// A disarmed conflict retains diagnostic scope, not authorization that a
	// patch can restore. Recovery requires deactivation and complete activation.
	if held, err := m.registry.GetTaskDetails(xid); err == nil && held.Definition.ConflictDisarmed {
		return fmt.Errorf("%w: conflict-disarmed task requires deactivation and complete activation", ErrModifyNotAllowed)
	}
	if mod != nil {
		explicitPolicyChange := mod.IRIPolicyReferences != nil
		boundMod, err := m.bindIRIPolicyModificationLocked(xid, mod)
		if err != nil {
			return err
		}
		mod = boundMod
		if held, err := m.registry.GetTaskDetails(xid); err == nil && !IsRADIUSTask(held) {
			// Resolving a narrowed conflict requires an explicitly supplied task
			// field. Internal definition metadata does not express ADMF intent.
			if held.Definition.Conflict && (held.Status == TaskStatusActive || held.Status == TaskStatusPending) &&
				mod.Targets == nil && mod.DestinationIDs == nil && mod.DeliveryType == nil &&
				mod.EndTime == nil && mod.ImplicitDeactivationAllowed == nil &&
				mod.RADIUSScope == nil && mod.RADIUSMACProfile == nil && !explicitPolicyChange {
				return fmt.Errorf("%w: resolving a narrowed conflict requires an explicit task field", ErrModifyNotAllowed)
			}
			copyMod := *mod
			d := held.Definition
			d.Source, d.Restored, d.Conflict = DefinitionPush, false, false
			d.ConflictDisarmed, d.ConflictReason = false, ""
			if mod.EndTime != nil {
				d.Completeness.End, d.Completeness.EndProvided = true, !mod.EndTime.IsZero()
			}
			if mod.ImplicitDeactivationAllowed != nil {
				d.Completeness.Implicit = true
			}
			copyMod.definition = &d
			mod = &copyMod
		}
	}
	err := m.modifyTask(xid, mod)
	if err == nil {
		m.clearConflictReport(xid)
	}
	return err
}

func (m *Manager) modifyTask(xid uuid.UUID, mod *TaskModification) error {
	if m.stateStore != nil {
		return m.modifyPersistentTaskLocked(xid, mod)
	}
	previous, err := m.registry.GetTaskDetails(xid)
	if err != nil {
		return err
	}
	// First modify in registry
	if err := m.registry.ModifyTask(xid, mod); err != nil {
		return err
	}
	current, getErr := m.registry.GetTaskDetails(xid)
	if getErr != nil {
		return getErr
	}
	if current.ActivationGeneration != previous.ActivationGeneration {
		if err := m.persistStateLocked(); err != nil {
			return errors.Join(fmt.Errorf("reserve modified generation for XID %s: %w", xid, err),
				m.registry.restoreTask(previous))
		}
	}
	if !equivalentIRIPolicyDefinition(previous, current) {
		if err := m.notifyIRIPolicyChanged(previous); err != nil {
			m.faultAdministrative(err)
			return err
		}
	}

	// If targets changed, update filters
	if previous.Status == TaskStatusActive && (mod.Targets != nil || current.ActivationGeneration != previous.ActivationGeneration) {
		task, err := m.registry.GetTaskDetails(xid)
		if err != nil {
			return err
		}
		if err := m.filters.UpdateFiltersForTask(task); err != nil {
			var cleanupErr *FilterCleanupError
			if errors.As(err, &cleanupErr) {
				if task.ActivationGeneration != previous.ActivationGeneration {
					m.notifyTaskModified(previous)
				}
				markErr := m.registry.MarkTaskFailed(xid, err.Error())
				return errors.Join(fmt.Errorf("modify XID %s filter enforcement degraded: %w", xid, err), markErr)
			}
			return errors.Join(fmt.Errorf("modify XID %s filter enforcement: %w", xid, err), m.registry.restoreTask(previous))
		}
	}

	current, getErr = m.registry.GetTaskDetails(xid)
	if getErr != nil {
		return getErr
	}
	if current.ActivationGeneration != previous.ActivationGeneration {
		m.notifyTaskModified(previous)
	}
	logger.Info("LI task modified", "xid", xid)
	return m.persistStateLocked()
}

// DeactivateTask removes a task from active interception.
func (m *Manager) DeactivateTask(xid uuid.UUID) error {
	m.adminMu.Lock()
	defer m.adminMu.Unlock()
	if err := m.ensureAdministrativeStateLocked(); err != nil {
		return err
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	err := m.deactivateTask(xid)
	if err == nil {
		m.clearConflictReport(xid)
	}
	return err
}

func (m *Manager) deactivateTask(xid uuid.UUID) error {
	if candidate := m.persistenceCandidates[xid]; candidate != nil && candidate.Definition.Candidate {
		delete(m.persistenceCandidates, xid)
		if err := m.persistStateLocked(); err != nil {
			m.persistenceCandidates[xid] = candidate
			return err
		}
		return nil
	}
	if m.stateStore != nil {
		return m.withdrawPersistentTaskLocked(xid, StateTaskDeactivate, "")
	}
	// Remove filters first
	if err := m.filters.RemoveFiltersForTask(xid); err != nil {
		logger.Error("Failed to remove filters for task",
			"xid", xid,
			"error", err,
		)
		return err
	}

	// Then deactivate in registry
	if err := m.registry.DeactivateTask(xid); err != nil {
		return err
	}

	logger.Info("LI task deactivated", "xid", xid)
	return m.persistStateLocked()
}

func (m *Manager) runLifecycleMaintenance() {
	defer m.wg.Done()
	interval := m.config.LifecycleInterval
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	retention := m.config.TombstoneRetention
	if retention <= 0 {
		retention = 24 * time.Hour
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopChan:
			return
		case <-ticker.C:
			m.promotePendingTasks()
			m.PurgeDeactivatedTasks(retention)
		}
	}
}

func (m *Manager) promotePendingTasks() {
	m.adminMu.Lock()
	defer m.adminMu.Unlock()
	if err := m.ensureAdministrativeStateLocked(); err != nil {
		return
	}
	var pending []*InterceptTask
	m.registry.ListTasks(func(task *InterceptTask) bool {
		if task.Status == TaskStatusPending && task.ShouldStart() {
			pending = append(pending, task)
		}
		return true
	})
	for _, task := range pending {
		if m.pendingNeedsConfirmation(task.XID) {
			continue
		}
		m.iriMu.RLock()
		snapshotBlocked := m.iriSnapshotBlocked[task.XID]
		m.iriMu.RUnlock()
		if snapshotBlocked {
			continue
		}
		m.lifecycleMu.Lock()
		current, err := m.registry.GetTaskDetails(task.XID)
		if err == nil && current.Status == TaskStatusPending && current.ActivatedAt.Equal(task.ActivatedAt) {
			if m.stateStore != nil {
				err = m.promotePersistentTaskLocked(current)
				if err != nil && m.stateFault.Load() == nil {
					err = errors.Join(err, m.withdrawPersistentTaskLocked(current.XID, StateTaskFail, err.Error()))
				}
				if err != nil {
					logger.Error("LI pending task promotion failed", "xid", current.XID, "error", err)
				}
				m.lifecycleMu.Unlock()
				continue
			}
			var filterIDs []string
			for _, did := range current.DestinationIDs {
				if _, err = m.registry.GetDestination(did); err != nil {
					break
				}
			}
			if err == nil {
				filterIDs, err = m.filters.CreateFiltersForTask(current)
			}
			if err == nil {
				err = m.registry.promotePending(current.XID, current.ActivatedAt)
			}
			if err != nil {
				if cleanupErr := m.filters.RemoveFiltersForTask(current.XID); cleanupErr != nil {
					err = errors.Join(err, cleanupErr)
				}
				if markErr := m.registry.MarkTaskFailed(current.XID, err.Error()); markErr != nil {
					err = errors.Join(err, markErr)
				}
				logger.Error("LI pending task promotion failed", "xid", current.XID, "error", err)
			} else {
				logger.Info("LI pending task promoted", "xid", current.XID, "filters", len(filterIDs), "start_time", current.StartTime)
			}
		}
		m.lifecycleMu.Unlock()
	}
	if m.stateStore != nil {
		return
	}
	if err := m.persistStateLocked(); err != nil {
		logger.Error("Persist LI lifecycle state failed", "error", err)
	}
}

// GetTaskDetails retrieves a task by its XID.
func (m *Manager) GetTaskDetails(xid uuid.UUID) (*InterceptTask, error) {
	return m.registry.GetTaskDetails(xid)
}

// GetActiveTasks returns all active intercept tasks.
func (m *Manager) GetActiveTasks() []*InterceptTask {
	if !m.administrativeAdmissionReady() {
		return nil
	}
	return m.registry.GetActiveTasks()
}

// CreateDestination adds a new X2/X3 delivery destination.
func (m *Manager) CreateDestination(dest *Destination) error {
	m.adminMu.Lock()
	defer m.adminMu.Unlock()
	if err := m.ensureAdministrativeStateLocked(); err != nil {
		return err
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.destinationMu.Lock()
	defer m.destinationMu.Unlock()
	if m.stateStore != nil {
		if dest == nil {
			return ErrInvalidTask
		}
		return m.changePersistentDestinationLocked(dest.DID, dest, true)
	}
	if err := m.registry.CreateDestination(dest); err != nil {
		return err
	}
	if err := m.persistDestinationChange(dest.DID, nil); err != nil {
		return err
	}
	return m.notifyDestinationDefinition(dest.DID, false)
}

// syncDestination applies an ADMF definition through the same serialized delivery
// boundary as X1 updates. Unchanged snapshots leave live delivery queues intact.
func (m *Manager) syncDestination(dest *Destination) error {
	m.adminMu.Lock()
	defer m.adminMu.Unlock()
	if err := m.ensureAdministrativeStateLocked(); err != nil {
		return err
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.destinationMu.Lock()
	defer m.destinationMu.Unlock()
	current, err := m.registry.GetDestination(dest.DID)
	modified := err == nil
	if err != nil && !errors.Is(err, ErrDestinationNotFound) {
		return err
	}
	if m.stateStore != nil {
		if modified && current.Address == dest.Address && current.Port == dest.Port && current.X2Enabled == dest.X2Enabled && current.X3Enabled == dest.X3Enabled && current.ProtocolType == dest.ProtocolType && current.Description == dest.Description {
			return nil
		}
		return m.changePersistentDestinationLocked(dest.DID, dest, !modified)
	}
	if modified {
		if current.Address == dest.Address && current.Port == dest.Port && current.X2Enabled == dest.X2Enabled && current.X3Enabled == dest.X3Enabled && current.ProtocolType == dest.ProtocolType && current.Description == dest.Description {
			return nil
		}
		err = m.registry.ModifyDestination(dest.DID, dest)
	} else {
		err = m.registry.CreateDestination(dest)
	}
	if err != nil {
		return err
	}
	if err := m.persistDestinationChange(dest.DID, current); err != nil {
		return err
	}
	return m.notifyDestinationDefinition(dest.DID, modified)
}

// GetDestination retrieves a destination by its DID.
func (m *Manager) GetDestination(did uuid.UUID) (*Destination, error) {
	return m.registry.GetDestination(did)
}

// RemoveDestination removes a delivery destination.
func (m *Manager) RemoveDestination(did uuid.UUID) error {
	m.adminMu.Lock()
	defer m.adminMu.Unlock()
	if err := m.ensureAdministrativeStateLocked(); err != nil {
		return err
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.destinationMu.Lock()
	defer m.destinationMu.Unlock()
	if m.stateStore != nil {
		return m.removePersistentDestinationLocked(did)
	}
	previous, err := m.registry.GetDestination(did)
	if err != nil {
		return err
	}
	if err := m.registry.RemoveDestination(did); err != nil {
		return err
	}
	if err := m.persistDestinationChange(did, previous); err != nil {
		return err
	}
	m.callbackMu.RLock()
	callback := m.onDestinationRemoved
	m.callbackMu.RUnlock()
	if callback != nil {
		callback(did)
	}
	return nil
}

// ModifyDestination updates the canonical destination and informs delivery owners.
func (m *Manager) ModifyDestination(did uuid.UUID, dest *Destination) error {
	m.adminMu.Lock()
	defer m.adminMu.Unlock()
	if err := m.ensureAdministrativeStateLocked(); err != nil {
		return err
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.destinationMu.Lock()
	defer m.destinationMu.Unlock()
	if m.stateStore != nil {
		return m.changePersistentDestinationLocked(did, dest, false)
	}
	previous, err := m.registry.GetDestination(did)
	if err != nil {
		return err
	}
	if err := m.registry.ModifyDestination(did, dest); err != nil {
		return err
	}
	if err := m.persistDestinationChange(did, previous); err != nil {
		return err
	}
	return m.notifyDestinationDefinition(did, true)
}

// Checkpoint delivery identity before a callback can install or remove its
// transport. A failed write leaves the previously published definition in place.
// The caller holds destinationMu across the registry mutation and callback.
func (m *Manager) persistDestinationChange(did uuid.UUID, previous *Destination) error {
	if err := m.persistStateLocked(); err != nil {
		var rollbackErr error
		if previous == nil {
			rollbackErr = m.registry.RemoveDestination(did)
		} else {
			rollbackErr = m.registry.restoreDestination(previous)
		}
		return errors.Join(fmt.Errorf("persist destination change: %w", err), rollbackErr)
	}
	return nil
}

func (m *Manager) notifyDestinationDefinition(did uuid.UUID, modified bool) error {
	registered, err := m.registry.GetDestination(did)
	if err != nil {
		return fmt.Errorf("read destination incarnation: %w", err)
	}
	m.callbackMu.RLock()
	callback := m.onDestinationCreated
	if modified {
		callback = m.onDestinationModified
	}
	m.callbackMu.RUnlock()
	if callback != nil {
		callback(registered)
	}
	return nil
}

// VisitDestinations visits the current destinations while serializing with
// destination mutations and their delivery callbacks. Startup delivery bridges
// must use this boundary so a concurrent removal cannot be undone by a stale
// snapshot. The visitor may read state but must not mutate destinations.
func (m *Manager) VisitDestinations(visit func(*Destination) error) error {
	m.destinationMu.Lock()
	defer m.destinationMu.Unlock()
	for _, dest := range m.ListDestinations() {
		if err := visit(dest); err != nil {
			return err
		}
	}
	return nil
}

// ListDestinations returns copies of all registered destinations.
func (m *Manager) ListDestinations() []*Destination {
	m.registry.mu.RLock()
	defer m.registry.mu.RUnlock()
	dests := make([]*Destination, 0, len(m.registry.destinations))
	for _, d := range m.registry.destinations {
		copy := *d
		dests = append(dests, &copy)
	}
	return dests
}

// managerDestinationAdapter adapts the Manager to the x1.DestinationManager interface.
type managerDestinationAdapter struct {
	m *Manager
}

// Ensure managerDestinationAdapter implements x1.DestinationManager.
var _ x1.DestinationManager = (*managerDestinationAdapter)(nil)

// CreateDestination implements x1.DestinationManager.
func (a *managerDestinationAdapter) CreateDestination(dest *x1.Destination) error {
	return a.m.CreateDestinationX1(dest)
}

// GetDestination implements x1.DestinationManager.
func (a *managerDestinationAdapter) GetDestination(did uuid.UUID) (*x1.Destination, error) {
	return a.m.GetDestinationX1(did)
}

// RemoveDestination implements x1.DestinationManager.
func (a *managerDestinationAdapter) RemoveDestination(did uuid.UUID) error {
	return a.m.RemoveDestinationX1(did)
}

// ModifyDestination implements x1.DestinationManager.
func (a *managerDestinationAdapter) ModifyDestination(did uuid.UUID, dest *x1.Destination) error {
	return a.m.ModifyDestinationX1(did, dest)
}

// The following methods are the actual implementation,
// adapting between x1.Destination and li.Destination types.

// CreateDestinationX1 creates a destination from X1 request data.
func (m *Manager) CreateDestinationX1(dest *x1.Destination) error {
	m.snapshotMu.Lock()
	defer m.snapshotMu.Unlock()
	liDest := &Destination{
		DID:          dest.DID,
		Address:      dest.Address,
		Port:         dest.Port,
		X2Enabled:    dest.X2Enabled,
		X3Enabled:    dest.X3Enabled,
		ProtocolType: dest.ProtocolType,
		Description:  dest.Description,
	}
	err := m.CreateDestination(liDest)
	if err != nil {
		// Convert to x1 error type
		if errors.Is(err, ErrDestinationAlreadyExists) {
			return x1.ErrDestinationAlreadyExists
		}
		return err
	}

	return nil
}

// GetDestinationX1 retrieves a destination for X1 response.
func (m *Manager) GetDestinationX1(did uuid.UUID) (*x1.Destination, error) {
	liDest, err := m.registry.GetDestination(did)
	if err != nil {
		if errors.Is(err, ErrDestinationNotFound) {
			return nil, x1.ErrDestinationNotFound
		}
		return nil, err
	}
	return &x1.Destination{
		DID:          liDest.DID,
		Address:      liDest.Address,
		Port:         liDest.Port,
		X2Enabled:    liDest.X2Enabled,
		X3Enabled:    liDest.X3Enabled,
		ProtocolType: liDest.ProtocolType,
		Description:  liDest.Description,
	}, nil
}

// RemoveDestinationX1 removes a destination via X1 request.
func (m *Manager) RemoveDestinationX1(did uuid.UUID) error {
	m.snapshotMu.Lock()
	defer m.snapshotMu.Unlock()
	err := m.RemoveDestination(did)
	if err != nil {
		if errors.Is(err, ErrDestinationNotFound) {
			return x1.ErrDestinationNotFound
		}
		return err
	}
	return nil
}

// ModifyDestinationX1 modifies a destination via X1 request.
func (m *Manager) ModifyDestinationX1(did uuid.UUID, dest *x1.Destination) error {
	m.snapshotMu.Lock()
	defer m.snapshotMu.Unlock()
	liDest := &Destination{
		DID:          dest.DID,
		Address:      dest.Address,
		Port:         dest.Port,
		X2Enabled:    dest.X2Enabled,
		X3Enabled:    dest.X3Enabled,
		ProtocolType: dest.ProtocolType,
		Description:  dest.Description,
	}
	err := m.ModifyDestination(did, liDest)
	if err != nil {
		if errors.Is(err, ErrDestinationNotFound) {
			return x1.ErrDestinationNotFound
		}
		return err
	}
	return nil
}

// managerTaskAdapter adapts the Manager to the x1.TaskManager interface.
type managerTaskAdapter struct {
	m *Manager
}

// Ensure managerTaskAdapter implements x1.TaskManager.
var _ x1.TaskManager = (*managerTaskAdapter)(nil)

// ActivateTask implements x1.TaskManager.
func (a *managerTaskAdapter) ActivateTask(task *x1.Task) error {
	return a.m.ActivateTaskX1(task)
}

// DeactivateTask implements x1.TaskManager.
func (a *managerTaskAdapter) DeactivateTask(xid uuid.UUID) error {
	return a.m.DeactivateTaskX1(xid)
}

// ModifyTask implements x1.TaskManager.
func (a *managerTaskAdapter) ModifyTask(xid uuid.UUID, mod *x1.TaskModification) error {
	return a.m.ModifyTaskX1(xid, mod)
}

// GetTaskDetails implements x1.TaskManager.
func (a *managerTaskAdapter) GetTaskDetails(xid uuid.UUID) (*x1.Task, error) {
	return a.m.GetTaskDetailsX1(xid)
}

// The following methods are the actual implementation,
// adapting between x1.Task and li.InterceptTask types.

// ActivateTaskX1 activates a task from X1 request data.
func (m *Manager) ActivateTaskX1(task *x1.Task) error {
	m.lockSnapshotForX1()
	defer m.snapshotMu.Unlock()
	// Convert x1.Task to li.InterceptTask
	liTask := &InterceptTask{
		XID:                         task.XID,
		IRIPolicyReferences:         task.IRIPolicyReferences,
		DestinationIDs:              task.DestinationIDs,
		StartTime:                   task.StartTime,
		EndTime:                     task.EndTime,
		ImplicitDeactivationAllowed: task.ImplicitDeactivationAllowed,
	}
	if p := task.DefinitionPresence; p != nil {
		liTask.Definition = TaskDefinitionState{Source: DefinitionPush, Completeness: DefinitionCompleteness{
			Mediation: p.Mediation, Start: p.Start, End: p.End, EndProvided: p.EndProvided, Implicit: p.Implicit,
		}}
	}

	// Convert targets
	for _, t := range task.Targets {
		liTask.Targets = append(liTask.Targets, TargetIdentity{
			Type:  convertTargetType(t.Type),
			Value: t.Value,
		})
	}

	m.bindRADIUSDeployment(liTask)

	// Convert delivery type
	liTask.DeliveryType = convertDeliveryType(task.DeliveryType)

	err := m.ActivateTask(liTask)
	if err != nil {
		// Convert to x1 error types
		if errors.Is(err, ErrReactivationIdentityConflict) {
			return fmt.Errorf("%w: %v", x1.ErrReactivationIdentityConflict, err)
		}
		if errors.Is(err, ErrTaskDefinitionConflict) {
			return fmt.Errorf("%w: %v", x1.ErrTaskDefinitionConflict, err)
		}
		if errors.Is(err, ErrTaskAlreadyExists) {
			return x1.ErrTaskAlreadyExists
		}
		if errors.Is(err, ErrInvalidTask) {
			return x1.ErrInvalidTask
		}
		if errors.Is(err, ErrDestinationNotFound) {
			return x1.ErrDestinationNotFound
		}
		if errors.Is(err, ErrUnsupportedDeliveryCombination) {
			return fmt.Errorf("%w: %v", x1.ErrUnsupportedDeliveryCombination, err)
		}
	}
	return err
}

// DeactivateTaskX1 deactivates a task via X1 request.
func (m *Manager) DeactivateTaskX1(xid uuid.UUID) error {
	m.snapshotMu.Lock()
	defer m.snapshotMu.Unlock()
	err := m.DeactivateTask(xid)
	if err != nil {
		if errors.Is(err, ErrTaskNotFound) {
			return x1.ErrTaskNotFound
		}
	}
	return err
}

// ModifyTaskX1 modifies a task via X1 request.
func (m *Manager) ModifyTaskX1(xid uuid.UUID, mod *x1.TaskModification) error {
	m.snapshotMu.Lock()
	defer m.snapshotMu.Unlock()
	// Convert x1.TaskModification to li.TaskModification
	liMod := &TaskModification{
		IRIPolicyReferences:         mod.IRIPolicyReferences,
		DestinationIDs:              mod.DestinationIDs,
		EndTime:                     mod.EndTime,
		ImplicitDeactivationAllowed: mod.ImplicitDeactivationAllowed,
	}

	// Convert targets if provided
	if mod.Targets != nil {
		targets := make([]TargetIdentity, len(*mod.Targets))
		for i, t := range *mod.Targets {
			targets[i] = TargetIdentity{
				Type:  convertTargetType(t.Type),
				Value: t.Value,
			}
		}
		liMod.Targets = &targets
		candidate := &InterceptTask{Targets: targets}
		if IsRADIUSTask(candidate) {
			liMod.RADIUSScope = &m.config.RADIUSScope
			liMod.RADIUSMACProfile = &m.config.RADIUSMACProfile
		}
	}

	// Convert delivery type if provided
	if mod.DeliveryType != nil {
		dt := convertDeliveryType(*mod.DeliveryType)
		liMod.DeliveryType = &dt
	}

	err := m.ModifyTask(xid, liMod)
	if err != nil {
		if errors.Is(err, ErrTaskNotFound) {
			return x1.ErrTaskNotFound
		}
		if errors.Is(err, ErrModifyNotAllowed) {
			return x1.ErrModifyNotAllowed
		}
		if errors.Is(err, ErrInvalidTask) {
			return x1.ErrInvalidTask
		}
		if errors.Is(err, ErrDestinationNotFound) {
			return x1.ErrDestinationNotFound
		}
		if errors.Is(err, ErrUnsupportedDeliveryCombination) {
			return fmt.Errorf("%w: %v", x1.ErrUnsupportedDeliveryCombination, err)
		}
	}
	return err
}

// GetTaskDetailsX1 retrieves a task for X1 response.
func (m *Manager) GetTaskDetailsX1(xid uuid.UUID) (*x1.Task, error) {
	liTask, err := m.GetTaskDetails(xid)
	if err != nil {
		if errors.Is(err, ErrTaskNotFound) {
			return nil, x1.ErrTaskNotFound
		}
		return nil, err
	}

	// Convert li.InterceptTask to x1.Task
	task := &x1.Task{
		IRIPolicyReferences:         liTask.IRIPolicyReferences,
		XID:                         liTask.XID,
		DestinationIDs:              liTask.DestinationIDs,
		StartTime:                   liTask.StartTime,
		EndTime:                     liTask.EndTime,
		ImplicitDeactivationAllowed: liTask.ImplicitDeactivationAllowed,
		Status:                      convertTaskStatusToX1(liTask.Status),
		ActivatedAt:                 liTask.ActivatedAt,
		LastError:                   liTask.LastError,
	}
	if !IsRADIUSTask(liTask) {
		p := liTask.Definition.Completeness
		task.DefinitionPresence = &x1.TaskDefinitionPresence{Mediation: p.Mediation, Start: p.Start, End: p.End, EndProvided: p.EndProvided, Implicit: p.Implicit}
	}

	// Convert targets
	for _, t := range liTask.Targets {
		task.Targets = append(task.Targets, x1.TargetIdentity{
			Type:  convertTargetTypeToX1(t.Type),
			Value: t.Value,
		})
	}

	// Convert delivery type
	task.DeliveryType = convertDeliveryTypeToX1(liTask.DeliveryType)

	return task, nil
}

// convertTargetType converts x1.TargetType to li.TargetType.
func convertTargetType(t x1.TargetType) TargetType {
	switch t {
	case x1.TargetTypeSIPURI:
		return TargetTypeSIPURI
	case x1.TargetTypeTELURI:
		return TargetTypeTELURI
	case x1.TargetTypeIPv4Address:
		return TargetTypeIPv4Address
	case x1.TargetTypeIPv4CIDR:
		return TargetTypeIPv4CIDR
	case x1.TargetTypeIPv6Address:
		return TargetTypeIPv6Address
	case x1.TargetTypeIPv6CIDR:
		return TargetTypeIPv6CIDR
	case x1.TargetTypeNAI:
		return TargetTypeNAI
	case x1.TargetTypeMACAddress:
		return TargetTypeMACAddress
	case x1.TargetTypeRADIUSAttribute:
		return TargetTypeRADIUSAttribute
	case x1.TargetTypeE164:
		return TargetTypeE164
	default:
		return 0 // Unknown targets must fail registry validation.
	}
}

// convertTargetTypeToX1 converts li.TargetType to x1.TargetType.
func convertTargetTypeToX1(t TargetType) x1.TargetType {
	switch t {
	case TargetTypeSIPURI:
		return x1.TargetTypeSIPURI
	case TargetTypeTELURI:
		return x1.TargetTypeTELURI
	case TargetTypeE164:
		return x1.TargetTypeE164
	case TargetTypeIPv4Address:
		return x1.TargetTypeIPv4Address
	case TargetTypeIPv4CIDR:
		return x1.TargetTypeIPv4CIDR
	case TargetTypeIPv6Address:
		return x1.TargetTypeIPv6Address
	case TargetTypeIPv6CIDR:
		return x1.TargetTypeIPv6CIDR
	case TargetTypeNAI:
		return x1.TargetTypeNAI
	case TargetTypeMACAddress:
		return x1.TargetTypeMACAddress
	case TargetTypeRADIUSAttribute:
		return x1.TargetTypeRADIUSAttribute
	default:
		return x1.TargetTypeSIPURI
	}
}

// convertDeliveryType converts x1.DeliveryType to li.DeliveryType.
func convertDeliveryType(dt x1.DeliveryType) DeliveryType {
	switch dt {
	case x1.DeliveryX2Only:
		return DeliveryX2Only
	case x1.DeliveryX3Only:
		return DeliveryX3Only
	case x1.DeliveryX2andX3:
		return DeliveryX2andX3
	default:
		return DeliveryX2andX3
	}
}

// convertDeliveryTypeToX1 converts li.DeliveryType to x1.DeliveryType.
func convertDeliveryTypeToX1(dt DeliveryType) x1.DeliveryType {
	switch dt {
	case DeliveryX2Only:
		return x1.DeliveryX2Only
	case DeliveryX3Only:
		return x1.DeliveryX3Only
	case DeliveryX2andX3:
		return x1.DeliveryX2andX3
	default:
		return x1.DeliveryX2andX3
	}
}

// convertTaskStatusToX1 converts li.TaskStatus to x1.TaskStatus.
func convertTaskStatusToX1(s TaskStatus) x1.TaskStatus {
	switch s {
	case TaskStatusPending:
		return x1.TaskStatusPending
	case TaskStatusActive:
		return x1.TaskStatusActive
	case TaskStatusSuspended:
		return x1.TaskStatusSuspended
	case TaskStatusDeactivated:
		return x1.TaskStatusDeactivated
	case TaskStatusFailed:
		return x1.TaskStatusFailed
	default:
		return x1.TaskStatusPending
	}
}

// Stats returns current LI processing statistics.
func (m *Manager) Stats() ManagerStats {
	if m == nil {
		return ManagerStats{}
	}
	inherited, epoch, saturated := m.inheritedDiagnostics.snapshotAtomic(&m.stats.inheritedProvenanceRejected)
	processing := m.processingCounterSnapshot()
	return ManagerStats{
		ProcessingCounterEpoch: processing.CounterEpoch, ProcessingCountersSaturated: processing.CountersSaturated,
		InheritedCounterEpoch: epoch, InheritedCountersSaturated: saturated,
		IRIPolicy:                   m.IRIPolicyStats(),
		Definitions:                 m.definitionStats(),
		StartupSync:                 m.StartupSyncStatus(),
		SnapshotSync:                m.SnapshotSyncStatus(),
		RADIUSStaleReferences:       processing.RADIUSStaleReferences,
		PacketsProcessed:            processing.PacketsProcessed,
		PacketsMatched:              processing.PacketsMatched,
		X2EventsSent:                m.stats.x2EventsSent.Load(),
		X3EventsSent:                m.stats.x3EventsSent.Load(),
		MatchErrors:                 processing.MatchErrors,
		RejectedCombinations:        processing.RejectedCombinations,
		InheritedProvenanceRejected: inherited,
	}
}

// TaskCount returns the total number of tasks.
func (m *Manager) TaskCount() int {
	return m.registry.TaskCount()
}

// ActiveTaskCount returns the number of active tasks.
func (m *Manager) ActiveTaskCount() int {
	return m.registry.ActiveTaskCount()
}

// FilterCount returns the total number of LI filters.
func (m *Manager) FilterCount() int {
	return m.filters.FilterCount()
}

// IsEnabled returns whether LI processing is enabled.
func (m *Manager) IsEnabled() bool {
	return m.config.Enabled
}

// Config returns the manager configuration.
func (m *Manager) Config() ManagerConfig {
	config := m.config
	config.IRIProfile = cloneIRIProfile(config.IRIProfile)
	return config
}

// MarkTaskFailed marks a task as failed with an error message.
func (m *Manager) MarkTaskFailed(xid uuid.UUID, errMsg string) error {
	m.adminMu.Lock()
	defer m.adminMu.Unlock()
	if err := m.ensureAdministrativeStateLocked(); err != nil {
		return err
	}
	// Fault finalization must wait for admitted producers before its callback
	// cancels delivery. Otherwise those producers can enqueue after the sweep.
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.stateStore != nil {
		return m.withdrawPersistentTaskLocked(xid, StateTaskFail, errMsg)
	}
	// Remove filters
	if err := m.filters.RemoveFiltersForTask(xid); err != nil {
		logger.Error("Failed to remove filters for failed task",
			"xid", xid,
			"error", err,
		)
	}

	if err := m.registry.MarkTaskFailed(xid, errMsg); err != nil {
		return err
	}
	return m.persistStateLocked()
}

// PurgeDeactivatedTasks removes old deactivated tasks.
func (m *Manager) PurgeDeactivatedTasks(olderThan time.Duration) int {
	count, err := m.PurgeDeactivatedTasksWithError(olderThan)
	if err != nil {
		logger.Error("Purge LI administrative state failed", "error", err)
	}
	return count
}

// PurgeDeactivatedTasksWithError reports durable housekeeping failures. Task
// watermarks, unfinished intents and revocation obligations are never purged.
func (m *Manager) PurgeDeactivatedTasksWithError(olderThan time.Duration) (int, error) {
	m.adminMu.Lock()
	defer m.adminMu.Unlock()
	if err := m.ensureAdministrativeStateLocked(); err != nil {
		return 0, err
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.stateStore != nil {
		return m.purgePersistentTasksLocked(olderThan)
	}
	return m.registry.PurgeDeactivatedTasks(olderThan), nil
}

// ReportTaskError reports a task execution error to ADMF via X1.
// This is a non-blocking operation; errors are logged but not returned.
func (m *Manager) ReportTaskError(xid uuid.UUID, errorCode int, details string) {
	if m.x1Client == nil {
		return
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		if err := m.x1Client.ReportTaskError(ctx, xid, errorCode, details); err != nil {
			logger.Error("Failed to report task error to ADMF",
				"xid", xid,
				"error_code", errorCode,
				"error", err,
			)
		}
	}()
}

// ReportDeliveryError reports an X2/X3 delivery error to ADMF via X1.
// This is a non-blocking operation; errors are logged but not returned.
func (m *Manager) ReportDeliveryError(did uuid.UUID, errorCode int, details string) {
	if m.x1Client == nil {
		return
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		if err := m.x1Client.ReportDeliveryError(ctx, did, errorCode, details); err != nil {
			logger.Error("Failed to report delivery error to ADMF",
				"did", did,
				"error_code", errorCode,
				"error", err,
			)
		}
	}()
}

// ReportDeliveryRecovered reports that X2/X3 delivery has recovered to ADMF via X1.
// This is a non-blocking operation; errors are logged but not returned.
func (m *Manager) ReportDeliveryRecovered(did uuid.UUID) {
	if m.x1Client == nil {
		return
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		if err := m.x1Client.ReportDeliveryRecovered(ctx, did); err != nil {
			logger.Error("Failed to report delivery recovered to ADMF",
				"did", did,
				"error", err,
			)
		}
	}()
}

// X1ClientStats returns the X1 client statistics.
// Returns zero values if X1 client is not configured.
func (m *Manager) X1ClientStats() x1.ClientStats {
	if m.x1Client == nil {
		return x1.ClientStats{}
	}
	return m.x1Client.Stats()
}

// IsADMFConnected returns whether the X1 client is connected to ADMF.
// Returns false if X1 client is not configured.
func (m *Manager) IsADMFConnected() bool {
	if m.x1Client == nil {
		return false
	}
	return m.x1Client.IsConnected()
}

// SetTaskConflictCallback withdraws both product types before a conflicting
// definition can narrow or disarm authorization. The admission barrier is held.
func (m *Manager) SetTaskConflictCallback(callback func(*InterceptTask) error) {
	m.callbackMu.Lock()
	m.onTaskConflict = callback
	m.callbackMu.Unlock()
}

func (m *Manager) notifyTaskConflict(previous *InterceptTask) error {
	m.callbackMu.RLock()
	callback := m.onTaskConflict
	m.callbackMu.RUnlock()
	if callback != nil {
		return callback(cloneInterceptTask(previous))
	}
	return nil
}

// SetTaskModifiedCallback receives the revoked generation after an enforcement
// definition change, while the task admission barrier is still held.
func (m *Manager) SetTaskModifiedCallback(callback func(previous *InterceptTask)) {
	m.callbackMu.Lock()
	defer m.callbackMu.Unlock()
	m.onTaskModified = callback
}

func (m *Manager) notifyTaskModified(previous *InterceptTask) {
	m.callbackMu.RLock()
	callback := m.onTaskModified
	m.callbackMu.RUnlock()
	if callback != nil {
		callback(previous)
	}
}

// SetCommittedTaskCallback publishes detached current task facts only after the
// encrypted final administrative snapshot commits. It runs under administrative
// ordering and must perform only bounded memory updates: no manager reentry,
// external I/O or worker waits. Provisional and uncertain snapshots never notify.
func (m *Manager) SetCommittedTaskCallback(callback func(*InterceptTask)) {
	m.callbackMu.Lock()
	m.onCommittedTask = callback
	m.callbackMu.Unlock()
}

func (m *Manager) notifyCommittedTask(task *InterceptTask) {
	if !task.Definition.Conflict || task.Status == TaskStatusDeactivated {
		m.clearConflictReport(task.XID)
	}
	m.callbackMu.RLock()
	callback := m.onCommittedTask
	m.callbackMu.RUnlock()
	if callback != nil {
		callback(cloneInterceptTask(task))
	}
}

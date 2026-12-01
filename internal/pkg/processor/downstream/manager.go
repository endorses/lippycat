package downstream

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/grpcpool"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/proxy"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/endorses/lippycat/internal/pkg/tlsutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// ProcessorInfo holds information about a downstream processor
type ProcessorInfo struct {
	packetStreamGeneration    []byte
	streamRetired             chan struct{}
	eventStreamGeneration     []byte
	lossReportVersion         uint32
	lossReportGeneration      []byte
	lossReportPeerFingerprint []byte
	ProcessorID               string
	ListenAddress             string
	Version                   string
	RegisteredAt              time.Time
	LastSeen                  time.Time
	// mu protects all fields below from concurrent access
	mu sync.Mutex

	bestEffortLiveFragmentOriginalsVersion uint32
	bestEffortLiveTCPOriginalsVersion      uint32
	bestEffortLiveTCPOriginalsV2           bool
	bestEffortReplayRelayVersion           uint32
	bestEffortOfflineTCPOriginalsV2        bool
	reliableOfflineTCPOriginalsVersion     uint32
	reliableOfflineTCPOriginalsV2          bool
	reliableLiveTCPOriginalsVersion        uint32
	reliableLiveTCPOriginalsV2             bool

	batchReportEpoch             string
	batchReports                 map[string]packetBatchReportCell
	RawLinkTypeBits              uint32
	PacketViewProfile            uint32
	OfflineProvenanceVersion     uint32
	OfflineTCPOriginalsVersion   uint32
	FragmentOriginalsVersion     uint32
	FragmentViewRecipeVersion    uint32
	LiveFragmentOriginalsVersion uint32
	PacketGeneration             uint64
	ForwardingMode               management.ForwardingMode
	EventAPIMajor                uint32
	EventKinds                   []int32
	SemanticProfileRevision      uint32

	// gRPC client for querying this downstream processor (protected by mu)
	client management.ManagementServiceClient
	conn   *grpc.ClientConn

	// Topology streaming fields (protected by mu)
	TopologyStream       management.ManagementService_SubscribeTopologyClient
	TopologyCancel       context.CancelFunc
	TopologyUpdateChan   chan *management.TopologyUpdate
	TopologyStreamActive bool

	// Reconnection state for exponential backoff (protected by mu)
	reconnectAttempts int           // Number of consecutive reconnection attempts
	reconnectBackoff  time.Duration // Current backoff duration
}

// ForwardingContract records the accepted packet or event profile for a
// downstream processor registration.
type ForwardingContract struct {
	PacketStreamGeneration       []byte
	EventStreamGeneration        []byte
	LossReportVersion            uint32
	LossReportGeneration         []byte
	LossReportPeerFingerprint    []byte
	RawLinkTypeBits              uint32
	PacketViewProfile            uint32
	OfflineProvenanceVersion     uint32
	OfflineTCPOriginalsVersion   uint32
	FragmentOriginalsVersion     uint32
	FragmentViewRecipeVersion    uint32
	LiveFragmentOriginalsVersion uint32
	PacketGeneration             uint64
	Mode                         management.ForwardingMode
	EventAPIMajor                uint32
	EventKinds                   []int32
	SemanticProfileRevision      uint32

	BestEffortLiveFragmentOriginalsVersion uint32
	BestEffortLiveTCPOriginalsVersion      uint32
	BestEffortLiveTCPOriginalsV2           bool
	BestEffortReplayRelayVersion           uint32
	BestEffortOfflineTCPOriginalsV2        bool
	ReliableOfflineTCPOriginalsVersion     uint32
	ReliableOfflineTCPOriginalsV2          bool
	ReliableLiveTCPOriginalsVersion        uint32
	ReliableLiveTCPOriginalsV2             bool
}

// Registration publishes fresh per-product credentials and retires operations
// of the previous generation under the processor record lock.
func (p *ProcessorInfo) setStreamGenerationsLocked(packet, event []byte) {
	if p.streamRetired != nil {
		close(p.streamRetired)
		p.streamRetired = nil
	}
	p.packetStreamGeneration = append([]byte(nil), packet...)
	p.eventStreamGeneration = append([]byte(nil), event...)
	if len(packet) != 0 || len(event) != 0 {
		p.streamRetired = make(chan struct{})
	}
}

// GetClient returns the gRPC management client in a thread-safe manner.
// Returns nil if the client is not initialized.
func (p *ProcessorInfo) GetClient() management.ManagementServiceClient {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.client
}

// GetForwardingContract returns a snapshot of the currently accepted profile.
func (p *ProcessorInfo) GetForwardingContract() ForwardingContract {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.forwardingContractLocked()
}

func (p *ProcessorInfo) forwardingContractLocked() ForwardingContract {
	return ForwardingContract{
		RawLinkTypeBits:              p.RawLinkTypeBits,
		PacketViewProfile:            p.PacketViewProfile,
		OfflineProvenanceVersion:     p.OfflineProvenanceVersion,
		OfflineTCPOriginalsVersion:   p.OfflineTCPOriginalsVersion,
		FragmentOriginalsVersion:     p.FragmentOriginalsVersion,
		FragmentViewRecipeVersion:    p.FragmentViewRecipeVersion,
		LiveFragmentOriginalsVersion: p.LiveFragmentOriginalsVersion,
		PacketGeneration:             p.PacketGeneration,
		Mode:                         p.ForwardingMode,
		EventAPIMajor:                p.EventAPIMajor,
		EventKinds:                   append([]int32(nil), p.EventKinds...),
		SemanticProfileRevision:      p.SemanticProfileRevision,

		BestEffortLiveFragmentOriginalsVersion: p.bestEffortLiveFragmentOriginalsVersion,
		BestEffortLiveTCPOriginalsVersion:      p.bestEffortLiveTCPOriginalsVersion,
		BestEffortLiveTCPOriginalsV2:           p.bestEffortLiveTCPOriginalsV2,
		BestEffortReplayRelayVersion:           p.bestEffortReplayRelayVersion,
		BestEffortOfflineTCPOriginalsV2:        p.bestEffortOfflineTCPOriginalsV2,
		ReliableOfflineTCPOriginalsVersion:     p.reliableOfflineTCPOriginalsVersion,
		ReliableOfflineTCPOriginalsV2:          p.reliableOfflineTCPOriginalsV2,
		ReliableLiveTCPOriginalsVersion:        p.reliableLiveTCPOriginalsVersion,
		ReliableLiveTCPOriginalsV2:             p.reliableLiveTCPOriginalsV2,
	}
}

// setClient sets the gRPC client and connection in a thread-safe manner.
// Returns the old connection so it can be closed by the caller.
func (p *ProcessorInfo) setClient(client management.ManagementServiceClient, conn *grpc.ClientConn) *grpc.ClientConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	oldConn := p.conn
	p.client = client
	p.conn = conn
	return oldConn
}

// getConn returns the gRPC connection in a thread-safe manner.
func (p *ProcessorInfo) getConn() *grpc.ClientConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.conn
}

// TopologyPublisher defines the interface for publishing topology updates upstream
type TopologyPublisher interface {
	PublishTopologyUpdate(update *management.TopologyUpdate)
}

// Manager tracks downstream processors that forward packets to this processor
type Manager struct {
	batchReportOrigins map[string]map[string]struct{}
	mu                 sync.RWMutex
	downstreams        map[string]*ProcessorInfo // processorID -> info
	tlsInsecure        bool                      // TLS mode for downstream connections
	tlsCertFile        string
	tlsKeyFile         string
	tlsCAFile          string
	tlsSkipVerify      bool
	tlsServerName      string

	// Connection pooling
	connPool *grpcpool.ConnectionPool

	// topologyPublisher forwards topology updates from downstream processors upstream
	topologyPublisher TopologyPublisher

	// ctx and cancel for managing goroutines
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// Health check configuration
	healthCheckInterval time.Duration
}

const (
	// DefaultHealthCheckInterval is the default interval for health checks (30 seconds)
	DefaultHealthCheckInterval = 30 * time.Second
)

// NewManager creates a new downstream processor manager
func NewManager(tlsInsecure bool, tlsCertFile, tlsKeyFile, tlsCAFile string, tlsSkipVerify bool, tlsServerName string) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		downstreams:         make(map[string]*ProcessorInfo),
		tlsInsecure:         tlsInsecure,
		tlsCertFile:         tlsCertFile,
		tlsKeyFile:          tlsKeyFile,
		tlsCAFile:           tlsCAFile,
		tlsSkipVerify:       tlsSkipVerify,
		tlsServerName:       tlsServerName,
		connPool:            grpcpool.NewConnectionPool(grpcpool.DefaultPoolConfig()),
		ctx:                 ctx,
		cancel:              cancel,
		healthCheckInterval: DefaultHealthCheckInterval,
	}

	// Start health check goroutine
	m.wg.Add(1)
	go m.healthCheckLoop(m.healthCheckInterval)

	return m
}

// SetTopologyPublisher sets the topology publisher for forwarding updates upstream
func (m *Manager) SetTopologyPublisher(publisher TopologyPublisher) {
	m.topologyPublisher = publisher
}

// Register registers a downstream processor
func (m *Manager) Register(processorID, listenAddress, version string, contracts ...ForwardingContract) error {
	opts, err := m.dialOptions()
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.validateTransport(); err != nil {
		return err
	}

	now := time.Now()
	contract := ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS}
	if len(contracts) != 0 {
		contract = contracts[0]
	}

	bits, err := packetwire.NormalizeLinkTypeBits(contract.RawLinkTypeBits)
	if err != nil {
		return err
	}
	contract.RawLinkTypeBits = bits
	profile, err := packetwire.NormalizePacketViewProfile(contract.PacketViewProfile)
	if err != nil {
		return err
	}
	offline, err := packetwire.NormalizeOfflineProvenanceVersion(contract.OfflineProvenanceVersion)
	if err != nil || offline != 0 && profile != packetwire.OriginalPacketViewProfile {
		return fmt.Errorf("offline provenance requires a valid original packet view")
	}
	if err := packetwire.ValidateReliableFragmentVersions(contract.FragmentOriginalsVersion, contract.FragmentViewRecipeVersion); err != nil {
		return err
	}
	authenticatedPacket := contract.Mode == management.ForwardingMode_FORWARDING_MODE_PACKETS &&
		len(contract.PacketStreamGeneration) == streamregistration.GenerationSize &&
		len(contract.LossReportPeerFingerprint) == sha256.Size
	if contract.FragmentOriginalsVersion != 0 && (offline != packetwire.OfflineProvenanceVersion || !authenticatedPacket) {
		return errors.New("physical fragment relay requires an authenticated file packet registration")
	}
	for _, liveVersion := range [...]uint32{contract.LiveFragmentOriginalsVersion, contract.BestEffortLiveFragmentOriginalsVersion} {
		if liveVersion != 0 && (liveVersion != packetwire.LiveFragmentOriginalsVersion ||
			profile != packetwire.OriginalPacketViewProfile || !authenticatedPacket) {
			return errors.New("live physical fragment relay requires a supported version, original packet view, and authenticated packet registration")
		}
	}
	for _, liveVersion := range [...]uint32{contract.BestEffortLiveTCPOriginalsVersion, contract.ReliableLiveTCPOriginalsVersion} {
		if liveVersion != 0 && (liveVersion != packetwire.LiveTCPOriginalsVersion ||
			profile != packetwire.OriginalPacketViewProfile || !authenticatedPacket) {
			return packetwire.ErrLiveTCPOriginalsUnsupported
		}
	}
	if contract.BestEffortLiveTCPOriginalsV2 && contract.BestEffortLiveTCPOriginalsVersion != packetwire.LiveTCPOriginalsVersion {
		return packetwire.ErrLiveTCPOriginalsUnsupported
	}
	if contract.ReliableLiveTCPOriginalsV2 && contract.ReliableLiveTCPOriginalsVersion != packetwire.LiveTCPOriginalsVersion {
		return packetwire.ErrLiveTCPOriginalsUnsupported
	}
	if contract.BestEffortReplayRelayVersion != 0 && (contract.BestEffortReplayRelayVersion != packetwire.BestEffortReplayRelayVersion ||
		offline != packetwire.OfflineProvenanceVersion || profile != packetwire.OriginalPacketViewProfile || !authenticatedPacket) {
		return errors.New("best-effort replay relay requires exact file provenance and an authenticated packet registration")
	}
	if contract.OfflineTCPOriginalsVersion != 0 && (contract.OfflineTCPOriginalsVersion != packetwire.OfflineTCPOriginalsVersion ||
		contract.BestEffortReplayRelayVersion != packetwire.BestEffortReplayRelayVersion) {
		return errors.New("physical TCP SIP relay requires a supported version and an authenticated best-effort file replay registration")
	}
	if contract.BestEffortOfflineTCPOriginalsV2 && contract.OfflineTCPOriginalsVersion != packetwire.OfflineTCPOriginalsVersion {
		return packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	if contract.ReliableOfflineTCPOriginalsVersion != 0 && (contract.ReliableOfflineTCPOriginalsVersion != packetwire.OfflineTCPOriginalsVersion ||
		offline != packetwire.OfflineProvenanceVersion || profile != packetwire.OriginalPacketViewProfile || !authenticatedPacket) {
		return errors.New("reliable TCP SIP relay requires a supported version and an authenticated original-view file packet registration")
	}
	if contract.ReliableOfflineTCPOriginalsV2 && contract.ReliableOfflineTCPOriginalsVersion != packetwire.OfflineTCPOriginalsVersion {
		return packetwire.ErrOfflineTCPOriginalsUnsupported
	}

	contract.PacketViewProfile = profile
	contract.OfflineProvenanceVersion = offline

	// Check if already registered
	if existing, exists := m.downstreams[processorID]; exists {
		// Only Register changes the generation, under the manager write lock.
		if existing.PacketGeneration == math.MaxUint64 {
			return errors.New("downstream registration generation exhausted")
		}
		// Finish the fallible connection setup before publishing new authority.
		conn, err := grpc.DialContext(m.ctx, listenAddress, append(opts, signedwire.ClientOption())...)
		if err != nil {
			logger.Error("Failed to create client for downstream processor on re-registration",
				"processor_id", processorID,
				"address", listenAddress,
				"error", err)
			return err
		}

		logger.Info("Downstream processor re-registered",
			"processor_id", processorID,
			"address", listenAddress)
		existing.LastSeen = now
		existing.ListenAddress = listenAddress // Update in case it changed
		existing.Version = version
		existing.mu.Lock()
		existing.PacketGeneration++
		existing.setStreamGenerationsLocked(contract.PacketStreamGeneration, contract.EventStreamGeneration)
		existing.batchReportEpoch = rand.Text()
		existing.batchReports = nil
		existing.lossReportVersion = contract.LossReportVersion
		existing.lossReportGeneration = append([]byte(nil), contract.LossReportGeneration...)
		existing.lossReportPeerFingerprint = append([]byte(nil), contract.LossReportPeerFingerprint...)
		existing.RawLinkTypeBits = contract.RawLinkTypeBits
		existing.PacketViewProfile = contract.PacketViewProfile
		existing.OfflineProvenanceVersion = contract.OfflineProvenanceVersion
		existing.OfflineTCPOriginalsVersion = contract.OfflineTCPOriginalsVersion
		existing.FragmentOriginalsVersion = contract.FragmentOriginalsVersion
		existing.FragmentViewRecipeVersion = contract.FragmentViewRecipeVersion
		existing.LiveFragmentOriginalsVersion = contract.LiveFragmentOriginalsVersion
		existing.bestEffortLiveFragmentOriginalsVersion = contract.BestEffortLiveFragmentOriginalsVersion
		existing.bestEffortLiveTCPOriginalsVersion = contract.BestEffortLiveTCPOriginalsVersion
		existing.bestEffortLiveTCPOriginalsV2 = contract.BestEffortLiveTCPOriginalsV2
		existing.bestEffortReplayRelayVersion = contract.BestEffortReplayRelayVersion
		existing.bestEffortOfflineTCPOriginalsV2 = contract.BestEffortOfflineTCPOriginalsV2
		existing.reliableOfflineTCPOriginalsVersion = contract.ReliableOfflineTCPOriginalsVersion
		existing.reliableOfflineTCPOriginalsV2 = contract.ReliableOfflineTCPOriginalsV2
		existing.reliableLiveTCPOriginalsVersion = contract.ReliableLiveTCPOriginalsVersion
		existing.reliableLiveTCPOriginalsV2 = contract.ReliableLiveTCPOriginalsV2
		existing.ForwardingMode = contract.Mode
		existing.EventAPIMajor = contract.EventAPIMajor
		existing.EventKinds = append(existing.EventKinds[:0], contract.EventKinds...)
		existing.SemanticProfileRevision = contract.SemanticProfileRevision
		existing.mu.Unlock()

		// Update client atomically using thread-safe setter
		// Returns the old connection so we can close it
		oldConn := existing.setClient(management.NewManagementServiceClient(conn), conn)

		// Now close old connection
		if oldConn != nil {
			if err := oldConn.Close(); err != nil {
				logger.Debug("Error closing old downstream connection",
					"processor_id", processorID,
					"error", err)
			}
		}

		// DO NOT cancel topology stream or start new subscription!
		// The existing receiveTopologyUpdates goroutine will detect the connection
		// issue, wait for backoff, then reconnect using the updated Client.
		// Starting a new goroutine causes a race where both goroutines fight
		// over the topology stream context.

		// Reset reconnect attempts so the existing goroutine reconnects quickly
		// Use processor-level mutex to avoid race with receiveTopologyUpdates
		existing.mu.Lock()
		existing.reconnectAttempts = 0
		existing.reconnectBackoff = 0
		existing.mu.Unlock()

		return nil
	}

	logger.Info("Registering downstream processor",
		"processor_id", processorID,
		"address", listenAddress,
		"version", version)

	// Create gRPC client to this downstream processor using connection pool

	conn, err := grpcpool.Get(m.connPool, m.ctx, listenAddress, opts...)
	if err != nil {
		logger.Error("Failed to create client for downstream processor",
			"processor_id", processorID,
			"address", listenAddress,
			"error", err)
		return err
	}

	client := management.NewManagementServiceClient(conn)

	proc := &ProcessorInfo{

		batchReportEpoch:  rand.Text(),
		lossReportVersion: contract.LossReportVersion, lossReportGeneration: append([]byte(nil), contract.LossReportGeneration...), lossReportPeerFingerprint: append([]byte(nil), contract.LossReportPeerFingerprint...),
		RawLinkTypeBits:              contract.RawLinkTypeBits,
		PacketViewProfile:            contract.PacketViewProfile,
		OfflineProvenanceVersion:     contract.OfflineProvenanceVersion,
		OfflineTCPOriginalsVersion:   contract.OfflineTCPOriginalsVersion,
		FragmentOriginalsVersion:     contract.FragmentOriginalsVersion,
		FragmentViewRecipeVersion:    contract.FragmentViewRecipeVersion,
		LiveFragmentOriginalsVersion: contract.LiveFragmentOriginalsVersion,
		PacketGeneration:             1,
		ProcessorID:                  processorID,
		ListenAddress:                listenAddress,
		Version:                      version,
		RegisteredAt:                 now,
		LastSeen:                     now,
		ForwardingMode:               contract.Mode,
		EventAPIMajor:                contract.EventAPIMajor,
		EventKinds:                   append([]int32(nil), contract.EventKinds...),
		SemanticProfileRevision:      contract.SemanticProfileRevision,
		client:                       client,
		conn:                         conn,

		bestEffortLiveFragmentOriginalsVersion: contract.BestEffortLiveFragmentOriginalsVersion,
		bestEffortLiveTCPOriginalsVersion:      contract.BestEffortLiveTCPOriginalsVersion,
		bestEffortLiveTCPOriginalsV2:           contract.BestEffortLiveTCPOriginalsV2,
		bestEffortReplayRelayVersion:           contract.BestEffortReplayRelayVersion,
		bestEffortOfflineTCPOriginalsV2:        contract.BestEffortOfflineTCPOriginalsV2,
		reliableOfflineTCPOriginalsVersion:     contract.ReliableOfflineTCPOriginalsVersion,
		reliableOfflineTCPOriginalsV2:          contract.ReliableOfflineTCPOriginalsV2,
		reliableLiveTCPOriginalsVersion:        contract.ReliableLiveTCPOriginalsVersion,
		reliableLiveTCPOriginalsV2:             contract.ReliableLiveTCPOriginalsV2,
	}

	proc.setStreamGenerationsLocked(contract.PacketStreamGeneration, contract.EventStreamGeneration)
	m.downstreams[processorID] = proc

	// Automatically subscribe to topology updates from this downstream processor
	if err := m.SubscribeToDownstream(proc); err != nil {
		logger.Warn("Failed to subscribe to downstream topology (will retry)",
			"processor_id", processorID,
			"error", err)
		// Don't fail registration - subscription will be retried on reconnection
	}

	return nil
}

// Unregister removes a downstream processor
func (m *Manager) Unregister(processorID string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if proc, exists := m.downstreams[processorID]; exists {
		logger.Info("Unregistering downstream processor", "processor_id", processorID)

		// Cancel topology subscription (protected by proc.mu)
		proc.mu.Lock()
		proc.setStreamGenerationsLocked(nil, nil)
		if proc.TopologyCancel != nil {
			proc.TopologyCancel()
		}
		proc.mu.Unlock()

		// Release connection back to pool
		if proc.getConn() != nil {
			grpcpool.Release(m.connPool, proc.ListenAddress)
		}

		delete(m.downstreams, processorID)
	}
}

// GetAll returns all registered downstream processors
func (m *Manager) GetAll() []*ProcessorInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()

	procs := make([]*ProcessorInfo, 0, len(m.downstreams))
	for _, proc := range m.downstreams {
		procs = append(procs, proc)
	}
	return procs
}

// Get returns a downstream processor by ID, or nil if not found
func (m *Manager) Get(processorID string) *ProcessorInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.downstreams[processorID]
}

// GetTopology recursively queries all downstream processors for their topology
func (m *Manager) GetTopology(ctx context.Context, myProcessorID string, myStatus management.ProcessorStatus, myUpstream string, myHunters []*management.ConnectedHunter, nodeType management.NodeType, captureInterfaces []string) (*management.ProcessorNode, error) {
	if err := m.validateTransport(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	downstreams := make([]*ProcessorInfo, 0, len(m.downstreams))
	for _, proc := range m.downstreams {
		downstreams = append(downstreams, proc)
	}
	m.mu.RUnlock()

	// Build this processor's node
	node := &management.ProcessorNode{
		Address:           "", // Will be filled by caller (TUI knows the address it connected to)
		ProcessorId:       myProcessorID,
		Status:            myStatus,
		UpstreamProcessor: myUpstream,
		Hunters:           myHunters,
		NodeType:          nodeType,
		CaptureInterfaces: captureInterfaces,
		Reachable:         true, // Current processor is always reachable (we're responding)
	}

	// Query each downstream processor for its topology
	downstreamNodes := make([]*management.ProcessorNode, 0, len(downstreams))
	for _, downstream := range downstreams {
		logger.Debug("Querying downstream processor for topology",
			"downstream_id", downstream.ProcessorID,
			"address", downstream.ListenAddress)

		client := downstream.GetClient()
		if client == nil {
			logger.Error("No client available for downstream processor",
				"downstream_id", downstream.ProcessorID)
			continue
		}
		resp, err := client.GetTopology(ctx, &management.TopologyRequest{})
		if err != nil {
			logger.Error("Failed to get topology from downstream processor",
				"downstream_id", downstream.ProcessorID,
				"error", err)
			// Continue with other downstreams even if one fails
			continue
		}

		if resp.Processor != nil {
			// Set the address to the downstream's listen address
			resp.Processor.Address = downstream.ListenAddress
			downstreamNodes = append(downstreamNodes, resp.Processor)
		}
	}

	node.DownstreamProcessors = downstreamNodes
	return node, nil
}

// SubscribeToDownstream subscribes to topology updates from a downstream processor.
// This should be called after a downstream processor registers to start receiving
// real-time topology updates from it.
func (m *Manager) SubscribeToDownstream(proc *ProcessorInfo) error {
	if err := m.validateTransport(); err != nil {
		return err
	}
	// Create context for this subscription
	ctx, cancel := context.WithCancel(m.ctx)

	proc.mu.Lock()
	proc.TopologyCancel = cancel
	proc.TopologyUpdateChan = make(chan *management.TopologyUpdate, 100)
	proc.mu.Unlock()

	// Subscribe to topology updates
	req := &management.TopologySubscribeRequest{
		IncludeDownstream: true,
		ClientId:          m.getProcessorID(),
	}

	client := proc.GetClient()
	if client == nil {
		logger.Warn("No client available for downstream topology subscription",
			"processor_id", proc.ProcessorID)
		m.wg.Add(1)
		go m.receiveTopologyUpdates(proc, nil)
		return nil
	}

	stream, err := client.SubscribeTopology(ctx, req)
	if err != nil {
		logger.Warn("Failed to subscribe to downstream topology (will retry)",
			"processor_id", proc.ProcessorID,
			"error", err)
		// Don't fail - start the receive goroutine which will retry
		// This handles the case where the downstream processor hasn't fully started yet
		m.wg.Add(1)
		go m.receiveTopologyUpdates(proc, nil)
		return nil
	}

	proc.mu.Lock()
	proc.TopologyStream = stream
	proc.TopologyStreamActive = true
	proc.mu.Unlock()

	logger.Info("Subscribed to downstream processor topology",
		"processor_id", proc.ProcessorID,
		"address", proc.ListenAddress)

	// Start goroutine to receive topology updates
	m.wg.Add(1)
	go m.receiveTopologyUpdates(proc, stream)

	return nil
}

// receiveTopologyUpdates receives topology updates from a downstream processor
// and forwards them upstream. Runs until the stream is closed or context canceled.
func (m *Manager) receiveTopologyUpdates(proc *ProcessorInfo, stream management.ManagementService_SubscribeTopologyClient) {
	defer m.wg.Done()
	defer func() {
		proc.mu.Lock()
		proc.TopologyStreamActive = false
		proc.mu.Unlock()
		close(proc.TopologyUpdateChan)
	}()

	// If stream is nil, immediately try to establish connection
	if stream == nil {
		proc.mu.Lock()
		proc.reconnectAttempts = 0
		proc.reconnectBackoff = 500 * time.Millisecond
		backoff := proc.reconnectBackoff
		proc.mu.Unlock()

		logger.Info("Attempting initial topology subscription",
			"processor_id", proc.ProcessorID,
			"backoff", backoff)

		select {
		case <-m.ctx.Done():
			return
		case <-time.After(backoff):
			if err := m.reconnectTopologyStream(proc); err != nil {
				logger.Error("Failed initial topology subscription",
					"processor_id", proc.ProcessorID,
					"error", err)
				// Will retry in main loop below
			} else {
				proc.mu.Lock()
				stream = proc.TopologyStream
				proc.mu.Unlock()
				logger.Info("Initial topology subscription successful",
					"processor_id", proc.ProcessorID)
			}
		}
	}

	for {
		var update *management.TopologyUpdate
		var err error

		// Check if we have a valid stream
		if stream != nil {
			update, err = stream.Recv()
		} else {
			// No stream available, treat as error to trigger retry
			err = fmt.Errorf("no active stream")
		}

		if err != nil {
			logger.Warn("Topology stream error from downstream processor",
				"processor_id", proc.ProcessorID,
				"error", err)

			// Attempt automatic reconnection with exponential backoff
			// Start at 500ms, double each time, max 60s
			proc.mu.Lock()
			proc.reconnectAttempts++
			if proc.reconnectBackoff == 0 {
				proc.reconnectBackoff = 500 * time.Millisecond
			} else {
				proc.reconnectBackoff *= 2
				if proc.reconnectBackoff > 60*time.Second {
					proc.reconnectBackoff = 60 * time.Second
				}
			}
			attempts := proc.reconnectAttempts
			backoff := proc.reconnectBackoff
			proc.mu.Unlock()

			logger.Info("Waiting before reconnection attempt",
				"processor_id", proc.ProcessorID,
				"attempt", attempts,
				"backoff", backoff)

			select {
			case <-m.ctx.Done():
				return
			case <-time.After(backoff):
				if err := m.reconnectTopologyStream(proc); err != nil {
					proc.mu.Lock()
					currentAttempts := proc.reconnectAttempts
					proc.mu.Unlock()
					logger.Error("Failed to reconnect topology stream",
						"processor_id", proc.ProcessorID,
						"attempt", currentAttempts,
						"error", err)
					// Continue loop to retry with next backoff
					continue
				}
				// Successfully reconnected, reset backoff and update local stream variable
				proc.mu.Lock()
				proc.reconnectAttempts = 0
				proc.reconnectBackoff = 0
				stream = proc.TopologyStream
				proc.mu.Unlock()
				logger.Info("Topology stream reconnected successfully",
					"processor_id", proc.ProcessorID)
				continue
			}
		}

		// Forward update upstream via publisher
		if m.topologyPublisher != nil {
			m.topologyPublisher.PublishTopologyUpdate(update)
		}

		// Send to local channel (non-blocking)
		select {
		case proc.TopologyUpdateChan <- update:
		default:
			logger.Warn("Topology update channel full, dropping update",
				"processor_id", proc.ProcessorID,
				"update_type", update.UpdateType)
		}

		// Update last seen time
		m.mu.Lock()
		proc.LastSeen = time.Now()
		m.mu.Unlock()
	}
}

// reconnectTopologyStream attempts to reconnect the topology stream for a downstream processor.
// After reconnection, it queries GetTopology() to get the full state (including hunters)
// and publishes a PROCESSOR_CONNECTED event with the complete topology.
func (m *Manager) reconnectTopologyStream(proc *ProcessorInfo) error {
	if err := m.validateTransport(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	logger.Info("Reconnecting topology stream",
		"processor_id", proc.ProcessorID)

	// Cancel old stream if it exists
	proc.mu.Lock()
	if proc.TopologyCancel != nil {
		proc.TopologyCancel()
	}
	proc.mu.Unlock()

	// Create new context for subscription
	ctx, cancel := context.WithCancel(m.ctx)

	// Subscribe to topology updates
	req := &management.TopologySubscribeRequest{
		IncludeDownstream: true,
		ClientId:          m.getProcessorID(),
	}

	client := proc.GetClient()
	if client == nil {
		cancel()
		return fmt.Errorf("no client available for processor %s", proc.ProcessorID)
	}

	stream, err := client.SubscribeTopology(ctx, req)
	if err != nil {
		cancel()
		return err
	}

	// Update protected fields under proc.mu
	proc.mu.Lock()
	proc.TopologyCancel = cancel
	proc.TopologyStream = stream
	proc.TopologyStreamActive = true
	proc.mu.Unlock()

	logger.Info("Topology stream reconnected",
		"processor_id", proc.ProcessorID)

	// Query GetTopology() to get the full state including hunters
	// SubscribeTopology only sends updates, not an initial snapshot
	if m.topologyPublisher != nil {
		// Use a short timeout for the topology query
		queryCtx, queryCancel := context.WithTimeout(m.ctx, 5*time.Second)
		defer queryCancel()

		topologyResp, err := client.GetTopology(queryCtx, &management.TopologyRequest{})
		if err != nil {
			logger.Warn("Failed to query topology after reconnection, publishing minimal event",
				"processor_id", proc.ProcessorID,
				"error", err)
			// Fall back to minimal event
			update := &management.TopologyUpdate{
				TimestampNs: time.Now().UnixNano(),
				ProcessorId: proc.ProcessorID,
				UpdateType:  management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED,
				Event: &management.TopologyUpdate_ProcessorConnected{
					ProcessorConnected: &management.ProcessorConnectedEvent{
						Processor: &management.ProcessorNode{
							ProcessorId: proc.ProcessorID,
							Address:     proc.ListenAddress,
							Reachable:   true,
						},
					},
				},
			}
			m.topologyPublisher.PublishTopologyUpdate(update)
		} else if topologyResp.Processor != nil {
			// Publish full topology with hunters
			processor := topologyResp.Processor
			// Ensure address is set
			if processor.Address == "" {
				processor.Address = proc.ListenAddress
			}
			processor.Reachable = true

			update := &management.TopologyUpdate{
				TimestampNs: time.Now().UnixNano(),
				ProcessorId: proc.ProcessorID,
				UpdateType:  management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED,
				Event: &management.TopologyUpdate_ProcessorConnected{
					ProcessorConnected: &management.ProcessorConnectedEvent{
						Processor: processor,
					},
				},
			}
			m.topologyPublisher.PublishTopologyUpdate(update)

			logger.Info("Published processor reconnected event with full topology",
				"processor_id", proc.ProcessorID,
				"hunter_count", len(processor.Hunters))
		}
	}

	return nil
}

// getProcessorID returns this processor's ID for use in subscription requests
// This should be set during manager initialization
func (m *Manager) getProcessorID() string {
	// TODO: This should be configurable or passed during manager creation
	// For now, return a placeholder
	return "processor-upstream"
}

// Shutdown gracefully shuts down the downstream manager, closing all connections
// and waiting for active goroutines to complete.
//
// This should be called during processor shutdown to ensure clean cleanup.
func (m *Manager) Shutdown(timeout time.Duration) {
	logger.Info("Shutting down downstream manager",
		"timeout", timeout,
		"downstream_count", len(m.downstreams))

	// Cancel all subscriptions and connections
	m.cancel()

	// Create timeout context for waiting on goroutines
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Wait for all goroutines to complete with timeout
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		logger.Info("All downstream goroutines completed")
	case <-ctx.Done():
		logger.Warn("Timeout waiting for downstream goroutines to complete",
			"timeout", timeout)
	}

	// Release all downstream connections back to pool
	m.mu.Lock()
	for processorID, proc := range m.downstreams {
		logger.Debug("Releasing downstream connection",
			"processor_id", processorID)

		// Cancel topology subscription (protected by proc.mu)
		proc.mu.Lock()
		proc.setStreamGenerationsLocked(nil, nil)
		if proc.TopologyCancel != nil {
			proc.TopologyCancel()
		}
		proc.mu.Unlock()

		// Release connection back to pool
		if proc.getConn() != nil {
			grpcpool.Release(m.connPool, proc.ListenAddress)
		}
	}
	// Clear the map
	m.downstreams = make(map[string]*ProcessorInfo)
	m.mu.Unlock()

	// Close the connection pool
	grpcpool.Close(m.connPool)

	logger.Info("Downstream manager shutdown complete")
}

// ForwardUpdateFilter forwards a filter update operation to a downstream processor.
// This is used for recursive routing where the target may not be a direct downstream.
//
// Parameters:
//   - ctx: Context with timeout for the operation
//   - downstreamID: The direct downstream processor to forward through
//   - req: The original filter update request (target may be further downstream)
//   - processorPath: Current processor path from root (for chain error context)
//   - currentProcessorID: ID of this processor (for chain error context)
//
// Returns the filter update result or an error with chain context.
func (m *Manager) ForwardUpdateFilter(ctx context.Context, downstreamID string, req *management.ProcessorFilterRequest, processorPath []string, currentProcessorID string) (*management.FilterUpdateResult, error) {
	if err := m.validateTransport(); err != nil {
		return nil, err
	}
	downstream := m.Get(downstreamID)
	if downstream == nil {
		logger.Error("Downstream processor not found for forwarding",
			"downstream_id", downstreamID,
			"target_processor_id", req.ProcessorId)
		return nil, fmt.Errorf("downstream processor not found: %s (target: %s)",
			downstreamID, req.ProcessorId)
	}

	logger.Info("Forwarding filter update operation",
		"downstream_id", downstreamID,
		"target_processor_id", req.ProcessorId)

	client := downstream.GetClient()
	if client == nil {
		return nil, fmt.Errorf("no client available for downstream processor: %s", downstreamID)
	}

	var result *management.FilterUpdateResult
	var err error

	// Execute with retry logic for transient failures
	retryErr := withRetry(ctx, func() error {
		result, err = client.UpdateFilterOnProcessor(ctx, req)
		return err
	}, "UpdateFilter", req.ProcessorId)

	if retryErr != nil {
		logger.Error("Failed to forward filter update",
			"downstream_id", downstreamID,
			"target_processor_id", req.ProcessorId,
			"error", retryErr)

		// Build chain context for error
		// If err is already a ChainError from downstream, preserve it
		// Otherwise, create new ChainError with full context
		return nil, m.wrapChainError(retryErr, processorPath, currentProcessorID, downstreamID, "UpdateFilter")
	}

	return result, nil
}

// ForwardDeleteFilter forwards a filter deletion operation to a downstream processor.
// This is used for recursive routing where the target may not be a direct downstream.
//
// Parameters:
//   - ctx: Context with timeout for the operation
//   - downstreamID: The direct downstream processor to forward through
//   - req: The original filter delete request (target may be further downstream)
//   - processorPath: Current processor path from root (for chain error context)
//   - currentProcessorID: ID of this processor (for chain error context)
//
// Returns the filter update result or an error with chain context.
func (m *Manager) ForwardDeleteFilter(ctx context.Context, downstreamID string, req *management.ProcessorFilterDeleteRequest, processorPath []string, currentProcessorID string) (*management.FilterUpdateResult, error) {
	if err := m.validateTransport(); err != nil {
		return nil, err
	}
	downstream := m.Get(downstreamID)
	if downstream == nil {
		logger.Error("Downstream processor not found for forwarding",
			"downstream_id", downstreamID,
			"target_processor_id", req.ProcessorId)
		return nil, fmt.Errorf("downstream processor not found: %s (target: %s)",
			downstreamID, req.ProcessorId)
	}

	logger.Info("Forwarding filter delete operation",
		"downstream_id", downstreamID,
		"target_processor_id", req.ProcessorId)

	client := downstream.GetClient()
	if client == nil {
		return nil, fmt.Errorf("no client available for downstream processor: %s", downstreamID)
	}

	var result *management.FilterUpdateResult
	var err error

	// Execute with retry logic for transient failures
	retryErr := withRetry(ctx, func() error {
		result, err = client.DeleteFilterOnProcessor(ctx, req)
		return err
	}, "DeleteFilter", req.ProcessorId)

	if retryErr != nil {
		logger.Error("Failed to forward filter delete",
			"downstream_id", downstreamID,
			"target_processor_id", req.ProcessorId,
			"error", retryErr)

		// Build chain context for error
		return nil, m.wrapChainError(retryErr, processorPath, currentProcessorID, downstreamID, "DeleteFilter")
	}

	return result, nil
}

// ForwardGetFilters forwards a filter query operation to a downstream processor.
// This is used for recursive routing where the target may not be a direct downstream.
//
// Parameters:
//   - ctx: Context with timeout for the operation
//   - downstreamID: The direct downstream processor to forward through
//   - req: The original filter query request (target may be further downstream)
//   - processorPath: Current processor path from root (for chain error context)
//   - currentProcessorID: ID of this processor (for chain error context)
//
// Returns the filter response or an error with chain context.
func (m *Manager) ForwardGetFilters(ctx context.Context, downstreamID string, req *management.ProcessorFilterQuery, processorPath []string, currentProcessorID string) (*management.FilterResponse, error) {
	if err := m.validateTransport(); err != nil {
		return nil, err
	}
	downstream := m.Get(downstreamID)
	if downstream == nil {
		logger.Error("Downstream processor not found for forwarding",
			"downstream_id", downstreamID,
			"target_processor_id", req.ProcessorId)
		return nil, fmt.Errorf("downstream processor not found: %s (target: %s)",
			downstreamID, req.ProcessorId)
	}

	logger.Info("Forwarding filter query operation",
		"downstream_id", downstreamID,
		"target_processor_id", req.ProcessorId,
		"hunter_id", req.HunterId)

	client := downstream.GetClient()
	if client == nil {
		return nil, fmt.Errorf("no client available for downstream processor: %s", downstreamID)
	}

	var result *management.FilterResponse
	var err error

	// Execute with retry logic for transient failures
	retryErr := withRetry(ctx, func() error {
		result, err = client.GetFiltersFromProcessor(ctx, req)
		return err
	}, "GetFilters", req.ProcessorId)

	if retryErr != nil {
		logger.Error("Failed to forward filter query",
			"downstream_id", downstreamID,
			"target_processor_id", req.ProcessorId,
			"error", retryErr)

		// Build chain context for error
		return nil, m.wrapChainError(retryErr, processorPath, currentProcessorID, downstreamID, "GetFilters")
	}

	return result, nil
}

// wrapChainError wraps an error with chain context information.
// If the error is already a ChainError, it is returned as-is (already has context).
// Otherwise, a new ChainError is created with the current processor path.
//
// Parameters:
//   - err: The error to wrap
//   - processorPath: Current processor path from root
//   - currentProcessorID: ID of this processor
//   - downstreamID: ID of the downstream processor that was contacted
//   - operation: Operation being performed (for context)
func (m *Manager) wrapChainError(err error, processorPath []string, currentProcessorID, downstreamID, operation string) error {
	// Check if error is already a ChainError
	if chainErr, ok := proxy.IsChainError(err); ok {
		// Already has chain context, return as-is
		return chainErr
	}

	// Create new ChainError with full context
	// Build processor path: existing path + current processor
	fullPath := make([]string, len(processorPath)+1)
	copy(fullPath, processorPath)
	fullPath[len(fullPath)-1] = currentProcessorID

	// The failed processor is the downstream we tried to contact
	return proxy.NewChainErrorWithOperation(
		operation,
		fullPath,
		downstreamID, // The downstream processor is where it failed
		len(fullPath),
		err,
	)
}

// healthCheckLoop runs periodically to check the health of downstream processors
// and mark them as unreachable if the topology stream is not active.
// The interval parameter is passed at goroutine creation to avoid data races.
func (m *Manager) healthCheckLoop(interval time.Duration) {
	defer m.wg.Done()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	logger.Info("Starting downstream health check loop",
		"interval", interval)

	for {
		select {
		case <-m.ctx.Done():
			logger.Info("Downstream health check loop stopped")
			return
		case <-ticker.C:
			m.performHealthCheck(interval)
		}
	}
}

// performHealthCheck checks the health of all downstream processors.
// The interval parameter is used to determine warning thresholds.
func (m *Manager) performHealthCheck(interval time.Duration) {
	// Snapshot processor state within the lock to avoid races
	type procSnapshot struct {
		ProcessorID          string
		LastSeen             time.Time
		TopologyStreamActive bool
		ReconnectAttempts    int
	}

	m.mu.RLock()
	snapshots := make([]procSnapshot, 0, len(m.downstreams))
	for _, proc := range m.downstreams {
		// Acquire proc.mu to safely read protected fields
		proc.mu.Lock()
		snap := procSnapshot{
			ProcessorID:          proc.ProcessorID,
			LastSeen:             proc.LastSeen,
			TopologyStreamActive: proc.TopologyStreamActive,
			ReconnectAttempts:    proc.reconnectAttempts,
		}
		proc.mu.Unlock()
		snapshots = append(snapshots, snap)
	}
	m.mu.RUnlock()

	for _, snap := range snapshots {
		// Check if topology stream is active
		if !snap.TopologyStreamActive {
			logger.Warn("Downstream processor topology stream inactive",
				"processor_id", snap.ProcessorID,
				"last_seen", snap.LastSeen,
				"reconnect_attempts", snap.ReconnectAttempts)

			// Mark processor as unreachable if publisher is set
			if m.topologyPublisher != nil {
				reason := fmt.Sprintf("topology stream inactive (last seen: %v ago, reconnect attempts: %d)",
					time.Since(snap.LastSeen).Round(time.Second),
					snap.ReconnectAttempts)

				// Publish processor unreachable event
				update := &management.TopologyUpdate{
					TimestampNs: time.Now().UnixNano(),
					ProcessorId: snap.ProcessorID,
					UpdateType:  management.TopologyUpdateType_TOPOLOGY_PROCESSOR_DISCONNECTED,
					Event: &management.TopologyUpdate_ProcessorDisconnected{
						ProcessorDisconnected: &management.ProcessorDisconnectedEvent{
							ProcessorId: snap.ProcessorID,
							Reason:      reason,
						},
					},
				}
				m.topologyPublisher.PublishTopologyUpdate(update)

				logger.Info("Published processor unreachable event",
					"processor_id", snap.ProcessorID,
					"reason", reason)
			}
		} else {
			// Stream is active, update last seen
			timeSinceLastSeen := time.Since(snap.LastSeen)
			if timeSinceLastSeen > interval*2 {
				logger.Warn("Downstream processor has not sent updates recently",
					"processor_id", snap.ProcessorID,
					"last_seen", timeSinceLastSeen.Round(time.Second))
			} else {
				logger.Debug("Downstream processor health check passed",
					"processor_id", snap.ProcessorID,
					"last_seen", timeSinceLastSeen.Round(time.Second))
			}
		}
	}
}

// GetPoolStats returns statistics about the connection pool
func (m *Manager) GetPoolStats() grpcpool.Stats {
	return grpcpool.GetStats(m.connPool)
}

func (m *Manager) validateTransport() error {
	return tlsutil.ValidateClientTransport(!m.tlsInsecure, m.tlsSkipVerify)
}

// dialOptions validates configured credentials before registration changes any
// downstream identity/profile state. Reused RPCs retain cheap policy guards.
func (m *Manager) dialOptions() ([]grpc.DialOption, error) {
	if err := m.validateTransport(); err != nil {
		return nil, err
	}
	opts := tlsutil.ClientTransportPolicyDialOptions(!m.tlsInsecure, m.tlsSkipVerify)
	if m.tlsInsecure {
		return append(opts, grpc.WithTransportCredentials(insecure.NewCredentials())), nil
	}
	credentials, err := tlsutil.BuildClientCredentials(tlsutil.ClientConfig{
		CAFile: m.tlsCAFile, CertFile: m.tlsCertFile, KeyFile: m.tlsKeyFile,
		SkipVerify: m.tlsSkipVerify, ServerNameOverride: m.tlsServerName,
	})
	if err != nil {
		return nil, fmt.Errorf("build downstream TLS credentials: %w", err)
	}
	return append(opts, grpc.WithTransportCredentials(credentials)), nil
}

// Close closes all downstream connections and cancels topology subscriptions
func (m *Manager) Close() {
	// Cancel all topology subscriptions
	m.cancel()

	// Wait for all goroutines to finish
	m.wg.Wait()

	m.mu.Lock()
	for _, proc := range m.downstreams {
		// Cancel topology subscription (protected by proc.mu)
		proc.mu.Lock()
		proc.setStreamGenerationsLocked(nil, nil)
		if proc.TopologyCancel != nil {
			proc.TopologyCancel()
		}
		proc.mu.Unlock()

		// Release connection back to pool
		if proc.getConn() != nil {
			grpcpool.Release(m.connPool, proc.ListenAddress)
		}
	}
	m.downstreams = make(map[string]*ProcessorInfo)
	m.mu.Unlock()

	// Close the connection pool
	grpcpool.Close(m.connPool)
}

// WithLossReportRegistration prevents replacement or removal of the immediate
// relay's registration while a sparse receipt is being committed.
func (m *Manager) WithLossReportRegistration(ctx context.Context, id string, generation []byte, fn func(ForwardingContract) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	p := m.downstreams[id]
	if p == nil {
		return errors.New("loss relay is unregistered")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.lossReportVersion != 1 || len(generation) != 32 || subtle.ConstantTimeCompare(p.lossReportGeneration, generation) != 1 {
		return errors.New("loss report requires current negotiated relay registration")
	}
	return fn(ForwardingContract{LossReportPeerFingerprint: append([]byte(nil), p.lossReportPeerFingerprint...), Mode: p.ForwardingMode, EventAPIMajor: p.EventAPIMajor, SemanticProfileRevision: p.SemanticProfileRevision, EventKinds: append([]int32(nil), p.EventKinds...)})
}

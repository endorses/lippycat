package hunter

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/types"
	"google.golang.org/protobuf/proto"
)

// TopologyPublisher defines the interface for publishing topology updates upstream
type TopologyPublisher interface {
	PublishTopologyUpdate(update *management.TopologyUpdate)
}

// ConnectedHunter represents a connected hunter node
type ConnectedHunter struct {
	TcpCounters                  *management.DiagnosticCounterMetadata
	TcpEstablishedIdleRetentions uint64
	TcpPreRearmDiscardedChunks   uint64
	TcpRearmRejectedChunks       uint64
	TcpRearmKeepaliveChunks      uint64
	TcpOrphanControls            uint64
	TcpAcceptRejectedControls    uint64
	TcpReplacementDroppedBytes   uint64

	streamRegistration                          *streamRegistration
	packetReceiptEpoch                          string
	packetReceiptSaturated                      bool
	PacketReceiptCounters                       *management.PacketReceiptCounters // Detached GetAll snapshot; nil on identity-bearing manager records.
	batchReportEpoch                            string
	batchReportArrival                          time.Time
	batchReport                                 *management.PacketBatchReport
	PacketQueues                                *data.PacketQueueTelemetry
	Fragments                                   *management.FragmentTelemetry // nil: unavailable in latest stats-bearing report.
	lossReportVersion                           uint32
	lossReportGeneration                        []byte
	lossReportPeerFingerprint                   []byte
	RawPackets                                  *management.RawPacketStatus // nil: unavailable in latest stats-bearing report.
	EventLossStatus                             *management.EventLossStatus // nil: unavailable in latest stats-bearing report.
	heartbeatVersion                            uint32
	heartbeatGeneration                         []byte
	heartbeatStream                             *HeartbeatStreamContract
	receivedAt                                  time.Time
	ProcessorSelection                          *management.ProcessorSelectionStatus
	StatsReported                               bool // A stats-bearing heartbeat was observed since registration.
	admission                                   *management.MediaAdmissionStatus
	ID                                          string
	Hostname                                    string
	RemoteAddr                                  string
	Interfaces                                  []string
	Capabilities                                *management.HunterCapabilities // Filter capabilities advertised by hunter
	RawLinkTypeBits                             uint32
	PacketViewProfile                           uint32
	OfflineProvenanceVersion                    uint32
	FragmentOriginalsVersion                    uint32
	FragmentViewRecipeVersion                   uint32
	LiveFragmentOriginalsVersion                uint32
	OfflineTCPOriginalsVersion                  uint32
	ReliableOfflineTCPOriginals                 bool
	LiveTCPOriginalsVersion                     uint32
	ReliableLiveTCPCapture                      bool
	ReliableLiveFragmentCapture                 bool
	RawLinkTypeOffer                            uint32
	ForwardingMode                              management.ForwardingMode
	EventAPIMajor                               uint32
	EventKinds                                  []int32
	SemanticProfileRevision                     uint32
	ConnectedAt                                 int64
	LastHeartbeat                               int64
	PacketsReceived                             uint64 // Packets received by processor from this hunter
	PacketsCaptured                             uint64 // Packets captured by hunter (from heartbeat stats)
	PacketsMatched                              uint64 // Packets matching filters (from heartbeat stats)
	PacketsForwarded                            uint64 // Packets forwarded by hunter (from heartbeat stats)
	PacketsDropped                              uint64 // Packets dropped by hunter (from heartbeat stats)
	CounterEpoch                                string // Empty: collector lifetime unknown to legacy sources.
	CountersSaturated                           *bool  // Nil: unknown; true: scoped cumulative counters are lower bounds.
	CaptureLosses                               uint64 // Capture-buffer losses reported by hunter
	AnalysisLosses                              uint64 // Stateful analysis losses reported by hunter
	QueueLosses                                 uint64 // Event queue/spool losses reported by hunter
	UnsupportedKindLosses                       uint64 // Unsupported event-kind losses reported by hunter
	TransportLosses                             uint64 // Event transport losses reported by hunter
	CaptureBufferRegularDrops                   uint64
	CaptureBufferSIPDrops                       uint64
	CaptureBufferSIPDemotions                   uint64
	SelectionRevalidationRejectedPacketProducts *uint64 // nil: peer did not report local selection diagnostics
	ObservedCaptureBoundaryRefusedAttempts      *uint64 // nil: peer did not report observed-boundary attempts
	PrequeueBoundaryRefusedPacketProducts       *uint64
	QueuedBoundaryRefusedPacketProducts         *uint64 // nil: peer did not report queued-boundary refused products
	NativeAnalysisLostOriginalRecords           *uint64 // nil: peer did not report native analysis original-record losses
	BestEffortHandedOffPacketProducts           *uint64 // nil: peer did not report best-effort handed-off products
	RawDestinationRefusedPacketProducts         *uint64 // nil: peer did not report reliable raw destination refusals
	SelectedPacketProducts                      *uint64 // nil: peer did not report selected products
	SendErrorPacketProducts                     *uint64 // nil: peer did not report RPC send diagnostics
	BatchQueueRefusedPacketProducts             *uint64 // nil: legacy peer did not report this measurement
	CaptureQueueRetiredPacketProducts           *uint64 // nil: legacy peer did not report this measurement
	ShutdownDiscardedPacketProducts             *uint64
	ManagerRetirementDiscardedPacketProducts    *uint64
	RetirementDiscards                          *uint64 // nil: legacy peer did not report this stage
	BatchChannelDrops                           uint64
	CaptureBufferRegularLen                     uint64
	CaptureBufferRegularCapacity                uint64
	CaptureBufferSIPLen                         uint64
	CaptureBufferSIPCapacity                    uint64
	CaptureBufferOutputLen                      uint64
	CaptureBufferOutputCapacity                 uint64
	BufferBytes                                 uint64 // Hunter buffer occupancy (from heartbeat stats)
	ActiveFilters                               uint32 // Active filter count from hunter stats
	RTPOwnershipUnresolved                      uint64
	RTPOwnershipAmbiguous                       uint64
	IdentityInheritanceSuppressed               uint64
	Status                                      management.HunterStatus
	FilterUpdateFailures                        uint32 // Consecutive filter update send failures
	LastFilterUpdateFailure                     int64  // Timestamp of last filter update failure
	// System metrics (from heartbeat stats)
	CpuPercent          float32 // Process CPU percentage (100% per core, -1 if unavailable)
	CPUCapacityCores    float64 // Effective visible CPU capacity; zero if unknown
	MetricsSampleTimeNS int64   // Actual CPU/memory sample Unix nanoseconds; zero if unknown
	MemoryRssBytes      uint64  // Process RSS memory in bytes
	MemoryRSSAvailable  bool
	MemoryLimitState    management.MemoryLimitState
	MemoryLimitBytes    uint64 // Cgroup bytes; interpret zero using MemoryLimitState
	Detector            *management.DetectorTelemetry

	ForwardingRepresentationRefusedPacketProducts   *uint64
	BestEffortNoStreamPacketProducts                *uint64
	BestEffortEncodingErrorPacketProducts           *uint64
	BestEffortDiskWriteFailedPacketProducts         *uint64
	BestEffortDiskCapacityRefusedPacketProducts     *uint64
	DnsAnalysisLostOriginalRecords                  *uint64
	PacketAnalysisLostOriginalRecords               *uint64
	BestEffortDiskReplayDiscardedPacketProducts     *uint64
	ForwardingPayloadRefusedPacketProducts          *uint64
	ForwardingMetadataRefusedPacketProducts         *uint64
	BestEffortDiskReplayDiscardedUnknownRecords     *uint64
	BestEffortDiskShutdownDiscardedUnknownRecords   *uint64
	BestEffortDiskRetirementDiscardedUnknownRecords *uint64

	ForwardingMetadataEncodingErrorPacketProducts   *uint64 // nil: peer did not report metadata encoding errors
	NativeOriginalConversionFailedAttempts          *uint64 // nil: peer did not report original conversion failures
	NativeSIPMetadataRetentionRefusedPacketProducts *uint64 // nil: no native SIP metadata retention measurement
	ApplicationFilterRejectedPacketProducts         *uint64 // nil: no ordinary application-filter verdict owner
	CaptureQueueDestinationRefusedPacketProducts    *uint64 // nil: peer did not report this capture gate
	CaptureQueueShutdownRefusedPacketProducts       *uint64 // nil: peer did not report this capture gate
}

// ForwardingContract is the processor-authoritative transport contract
// accepted during registration. It is replaced atomically on re-registration.
type ForwardingContract struct {
	PacketStreamGeneration       []byte
	FilterSubscriptionGeneration []byte
	EventStreamGeneration        []byte
	LossReportVersion            uint32
	LossReportGeneration         []byte
	LossReportPeerFingerprint    []byte
	HeartbeatGenerationVersion   uint32
	RawLinkTypeBits              uint32
	PacketViewProfile            uint32
	OfflineProvenanceVersion     uint32
	FragmentOriginalsVersion     uint32
	FragmentViewRecipeVersion    uint32
	LiveFragmentOriginalsVersion uint32
	OfflineTCPOriginalsVersion   uint32
	ReliableOfflineTCPOriginals  bool
	LiveTCPOriginalsVersion      uint32
	ReliableLiveTCPCapture       bool
	ReliableLiveFragmentCapture  bool
	RawLinkTypeOffer             uint32
	Mode                         management.ForwardingMode
	EventAPIMajor                uint32
	EventKinds                   []int32
	SemanticProfileRevision      uint32
}

// PacketStreamContract identifies the exact packet-mode registration under
// which a packet stream was admitted. Re-registration replaces the underlying
// hunter record, invalidating streams admitted under the previous contract.
type PacketStreamContract struct {
	hunter *ConnectedHunter
}

func (c *PacketStreamContract) RawLinkTypeBits() uint32   { return c.hunter.RawLinkTypeBits }
func (c *PacketStreamContract) RawLinkTypeOffer() uint32  { return c.hunter.RawLinkTypeOffer }
func (c *PacketStreamContract) PacketViewProfile() uint32 { return c.hunter.PacketViewProfile }
func (c *PacketStreamContract) OfflineProvenanceVersion() uint32 {
	return c.hunter.OfflineProvenanceVersion
}

// FragmentOriginalsVersion is the physical-record capability of this
// registration. Ordinary packet streams never activate it.
func (c *PacketStreamContract) FragmentOriginalsVersion() uint32 {
	return c.hunter.FragmentOriginalsVersion
}

func (c *PacketStreamContract) FragmentViewRecipeVersion() uint32 {
	return c.hunter.FragmentViewRecipeVersion
}

func (c *PacketStreamContract) LiveFragmentOriginalsVersion() uint32 {
	return c.hunter.LiveFragmentOriginalsVersion
}

func (c *PacketStreamContract) OfflineTCPOriginalsVersion() uint32 {
	return c.hunter.OfflineTCPOriginalsVersion
}

func (c *PacketStreamContract) ReliableOfflineTCPOriginals() bool {
	return c.hunter.ReliableOfflineTCPOriginals
}

func (c *PacketStreamContract) LiveTCPOriginalsVersion() uint32 {
	return c.hunter.LiveTCPOriginalsVersion
}

func (c *PacketStreamContract) ReliableLiveTCPCapture() bool {
	return c.hunter.ReliableLiveTCPCapture
}

func (c *PacketStreamContract) ReliableLiveFragmentCapture() bool {
	return c.hunter.ReliableLiveFragmentCapture
}

// Heartbeat registration identities are process-local and never projected into
// public status snapshots. Legacy registrations have an empty identity.
func (h *ConnectedHunter) HeartbeatGenerationVersion() uint32 { return h.heartbeatVersion }
func (h *ConnectedHunter) HeartbeatGeneration() []byte {
	return append([]byte(nil), h.heartbeatGeneration...)
}

var (
	ErrHeartbeatRegistration = errors.New("heartbeat requires the current registration identity")
	ErrHeartbeatStreamActive = errors.New("registration already has an active heartbeat stream")
)

// HeartbeatStreamContract pins one stream to its exact registration. Legacy
// peers are pointer-pinned after admission but cannot prove a delayed first report.
type HeartbeatStreamContract struct{ hunter *ConnectedHunter }

func matchesHeartbeatGeneration(h *ConnectedHunter, generation []byte) bool {
	return heartbeat.ValidateSelection(h.heartbeatVersion, generation) == nil &&
		(h.heartbeatVersion == 0 || subtle.ConstantTimeCompare(h.heartbeatGeneration, generation) == 1)
}

func (m *Manager) AdmitHeartbeatStream(hunterID string, generation []byte) (*HeartbeatStreamContract, error) {
	return m.AdmitHeartbeatStreamContext(context.Background(), hunterID, generation)
}

// AdmitHeartbeatStreamContext refuses cancelled requests after any publication wait.
func (m *Manager) AdmitHeartbeatStreamContext(ctx context.Context, hunterID string, generation []byte) (*HeartbeatStreamContract, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.publicationMu.Lock()
	defer m.publicationMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h := m.hunters[hunterID]
	if h == nil || !matchesHeartbeatGeneration(h, generation) {
		return nil, ErrHeartbeatRegistration
	}
	if h.heartbeatStream != nil {
		return nil, ErrHeartbeatStreamActive
	}
	c := &HeartbeatStreamContract{hunter: h}
	h.heartbeatStream = c
	return c, nil
}

func (m *Manager) validHeartbeatLocked(c *HeartbeatStreamContract, hunterID string, generation []byte) bool {
	h := m.hunters[hunterID]
	return h != nil && h == c.hunter && h.heartbeatStream == c && matchesHeartbeatGeneration(h, generation)
}

// ReleaseHeartbeatStream releases only this stream's registration ownership.
func (m *Manager) ReleaseHeartbeatStream(c *HeartbeatStreamContract) {
	if c == nil || c.hunter == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.hunters[c.hunter.ID]; h == c.hunter && h.heartbeatStream == c {
		h.heartbeatStream = nil
	}
}

// Manager manages connected hunter nodes
type Manager struct {
	// publicationMu precedes mu. State-changing health operations retain it
	// through callbacks so topology observes registration order. Callbacks may
	// read manager snapshots but must not reenter a mutating manager operation.
	publicationMu sync.Mutex
	now           func() time.Time // Receiver-owned clock; time.Now preserves monotonic elapsed time.
	mu            sync.RWMutex
	hunters       map[string]*ConnectedHunter

	processorID string // ID of the processor this manager belongs to
	maxHunters  int

	// Callbacks for stats updates
	onStatsChanged func()

	// topologyPublisher forwards topology updates upstream for multi-level management
	topologyPublisher TopologyPublisher
}

// NewManager creates a new hunter manager
func NewManager(processorID string, maxHunters int, onStatsChanged func()) *Manager {
	return &Manager{
		processorID:    processorID,
		now:            time.Now,
		hunters:        make(map[string]*ConnectedHunter),
		maxHunters:     maxHunters,
		onStatsChanged: onStatsChanged,
	}
}

// SetTopologyPublisher sets the topology publisher for forwarding updates upstream
func (m *Manager) SetTopologyPublisher(publisher TopologyPublisher) {
	m.publicationMu.Lock()
	defer m.publicationMu.Unlock()
	m.topologyPublisher = publisher
}

// Register registers or re-registers a hunter
func (m *Manager) Register(hunterID, hostname string, interfaces []string, capabilities *management.HunterCapabilities, contracts ...ForwardingContract) (*ConnectedHunter, bool, error) {
	return m.RegisterContext(context.Background(), hunterID, hostname, interfaces, capabilities, contracts...)
}

// RegisterContext linearizes cancellation with registration publication. A request
// cancelled while waiting for an earlier publisher cannot replace its source.
func (m *Manager) RegisterContext(ctx context.Context, hunterID, hostname string, interfaces []string, capabilities *management.HunterCapabilities, contracts ...ForwardingContract) (*ConnectedHunter, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	contract := ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS}
	if len(contracts) != 0 {
		contract = contracts[0]
	}
	if contract.HeartbeatGenerationVersion != 0 && contract.HeartbeatGenerationVersion != heartbeat.Version {
		return nil, false, errors.New("unsupported heartbeat generation version")
	}
	var generation []byte
	if contract.HeartbeatGenerationVersion != 0 {
		generation = make([]byte, heartbeat.GenerationSize)
		if _, err := rand.Read(generation); err != nil {
			return nil, false, fmt.Errorf("generate heartbeat registration identity: %w", err)
		}
	}
	m.publicationMu.Lock()
	defer m.publicationMu.Unlock()
	m.mu.Lock()
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return nil, false, err
	}

	isReconnect := false
	if _, exists := m.hunters[hunterID]; exists {
		logger.Info("Hunter re-registering (replacing old connection)", "hunter_id", hunterID)
		isReconnect = true
		// Allow re-registration (old connection will be replaced)
	} else {
		// Check max hunters limit (only for new hunters)
		if m.maxHunters > 0 && len(m.hunters) >= m.maxHunters {
			logger.Warn("Max hunters limit reached", "limit", m.maxHunters)
			m.mu.Unlock()
			return nil, false, ErrMaxHuntersReached
		}
	}

	bits, err := packetwire.NormalizeLinkTypeBits(contract.RawLinkTypeBits)
	if err != nil {
		m.mu.Unlock()
		return nil, false, err
	}
	profile, err := packetwire.NormalizePacketViewProfile(contract.PacketViewProfile)
	if err != nil {
		m.mu.Unlock()
		return nil, false, err
	}
	offline, err := packetwire.NormalizeOfflineProvenanceVersion(contract.OfflineProvenanceVersion)
	if err != nil || offline != 0 && profile != packetwire.OriginalPacketViewProfile {
		m.mu.Unlock()
		return nil, false, fmt.Errorf("offline provenance requires a valid original packet view")
	}

	if contract.FragmentViewRecipeVersion != 0 && (contract.FragmentViewRecipeVersion != packetwire.FragmentViewRecipeVersion || contract.FragmentOriginalsVersion != packetwire.FragmentOriginalsVersion) {
		m.mu.Unlock()
		return nil, false, errors.New("fragment view recipes require version 1 physical fragment originals")
	}
	if contract.FragmentOriginalsVersion != 0 && (contract.FragmentOriginalsVersion != packetwire.FragmentOriginalsVersion ||
		offline != packetwire.OfflineProvenanceVersion || contract.Mode != management.ForwardingMode_FORWARDING_MODE_PACKETS ||
		len(contract.LossReportPeerFingerprint) == 0) {
		m.mu.Unlock()
		return nil, false, errors.New("physical fragment originals require an authenticated file packet contract")
	}
	if contract.ReliableLiveFragmentCapture && contract.LiveFragmentOriginalsVersion == 0 ||
		contract.LiveFragmentOriginalsVersion != 0 && (contract.LiveFragmentOriginalsVersion != packetwire.LiveFragmentOriginalsVersion ||
			!contract.ReliableLiveFragmentCapture && offline != 0 || profile != packetwire.OriginalPacketViewProfile || contract.Mode != management.ForwardingMode_FORWARDING_MODE_PACKETS ||
			len(contract.PacketStreamGeneration) == 0 || len(contract.LossReportPeerFingerprint) == 0) {
		m.mu.Unlock()
		return nil, false, errors.New("live physical fragment originals require an authenticated versioned live packet contract")
	}
	tcpVersion := contract.OfflineTCPOriginalsVersion
	if contract.ReliableOfflineTCPOriginals && tcpVersion == 0 ||
		tcpVersion != 0 && (!packetwire.SupportsBestEffortOfflineTCPOriginalsVersion(tcpVersion) ||
			tcpVersion == packetwire.OfflineTCPFragmentOriginalsVersion && (contract.LiveTCPOriginalsVersion != 0 || contract.FragmentOriginalsVersion != 0 || contract.LiveFragmentOriginalsVersion != 0) ||
			offline != packetwire.OfflineProvenanceVersion ||
			contract.FragmentOriginalsVersion != 0 && !contract.ReliableOfflineTCPOriginals ||
			contract.LiveFragmentOriginalsVersion != 0 && (!contract.ReliableOfflineTCPOriginals || !contract.ReliableLiveFragmentCapture) ||
			contract.Mode != management.ForwardingMode_FORWARDING_MODE_PACKETS || len(contract.PacketStreamGeneration) == 0 || len(contract.LossReportPeerFingerprint) == 0) {
		m.mu.Unlock()
		return nil, false, packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	liveTCPVersion := contract.LiveTCPOriginalsVersion
	if contract.ReliableLiveTCPCapture && liveTCPVersion == 0 ||
		liveTCPVersion != 0 && (!packetwire.SupportsBestEffortLiveTCPOriginalsVersion(liveTCPVersion) ||
			liveTCPVersion == packetwire.LiveTCPFragmentOriginalsVersion && (offline != 0 || contract.FragmentOriginalsVersion != 0 ||
				contract.LiveFragmentOriginalsVersion != 0 || contract.OfflineTCPOriginalsVersion != 0) ||
			profile != packetwire.OriginalPacketViewProfile || !contract.ReliableLiveTCPCapture && (offline != 0 || contract.FragmentOriginalsVersion != 0) ||
			contract.LiveFragmentOriginalsVersion != 0 && (!contract.ReliableLiveTCPCapture || !contract.ReliableLiveFragmentCapture) ||
			contract.OfflineTCPOriginalsVersion != 0 && (!contract.ReliableLiveTCPCapture || !contract.ReliableOfflineTCPOriginals) ||
			contract.Mode != management.ForwardingMode_FORWARDING_MODE_PACKETS ||
			len(contract.PacketStreamGeneration) == 0 || len(contract.LossReportPeerFingerprint) == 0) {
		m.mu.Unlock()
		return nil, false, packetwire.ErrLiveTCPOriginalsUnsupported
	}

	m.drainStreamAdmissionsLocked(m.hunters[hunterID])
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return nil, false, err
	}
	received := m.now()
	now := received.UnixNano()

	hunter := &ConnectedHunter{
		batchReportEpoch:  rand.Text(),
		heartbeatVersion:  contract.HeartbeatGenerationVersion,
		lossReportVersion: contract.LossReportVersion, lossReportGeneration: append([]byte(nil), contract.LossReportGeneration...), lossReportPeerFingerprint: append([]byte(nil), contract.LossReportPeerFingerprint...),
		heartbeatGeneration:          generation,
		receivedAt:                   received,
		RawLinkTypeBits:              bits,
		PacketViewProfile:            profile,
		OfflineProvenanceVersion:     offline,
		FragmentOriginalsVersion:     contract.FragmentOriginalsVersion,
		FragmentViewRecipeVersion:    contract.FragmentViewRecipeVersion,
		LiveFragmentOriginalsVersion: contract.LiveFragmentOriginalsVersion,
		OfflineTCPOriginalsVersion:   contract.OfflineTCPOriginalsVersion,
		ReliableOfflineTCPOriginals:  contract.ReliableOfflineTCPOriginals,
		LiveTCPOriginalsVersion:      contract.LiveTCPOriginalsVersion,
		ReliableLiveTCPCapture:       contract.ReliableLiveTCPCapture,
		ReliableLiveFragmentCapture:  contract.ReliableLiveFragmentCapture,
		RawLinkTypeOffer:             contract.RawLinkTypeOffer,
		ID:                           hunterID,
		Hostname:                     hostname,
		Interfaces:                   interfaces,
		Capabilities:                 capabilities,
		ConnectedAt:                  now,
		LastHeartbeat:                now,                                    // Initialize to connection time so stale detection works
		Status:                       management.HunterStatus_STATUS_WARNING, // Registration does not prove source readiness.
		ForwardingMode:               contract.Mode,
		EventAPIMajor:                contract.EventAPIMajor,
		EventKinds:                   append([]int32(nil), contract.EventKinds...),
		SemanticProfileRevision:      contract.SemanticProfileRevision,
	}
	hunter.streamRegistration = &streamRegistration{
		packetGeneration: append([]byte(nil), contract.PacketStreamGeneration...),
		eventGeneration:  append([]byte(nil), contract.EventStreamGeneration...),
		filterGeneration: append([]byte(nil), contract.FilterSubscriptionGeneration...),
	}
	if len(hunter.streamRegistration.filterGeneration) > 0 || len(hunter.streamRegistration.packetGeneration) > 0 || len(hunter.streamRegistration.eventGeneration) > 0 {
		hunter.streamRegistration.retired = make(chan struct{})
	}
	if hunter.ForwardingMode == management.ForwardingMode_FORWARDING_MODE_PACKETS {
		hunter.packetReceiptEpoch = rand.Text()
	}
	initialReceiptCounters := receiptCountersLocked(hunter)
	m.hunters[hunterID].retireStreamsLocked()
	m.hunters[hunterID] = hunter

	// Note: We need to trigger stats callback after releasing lock to avoid deadlock
	// since the callback might call GetHealthStats() which needs a read lock
	shouldTriggerCallback := m.onStatsChanged != nil

	m.mu.Unlock() // Release lock before callback

	// Registrations, including reconnects, await a fresh source heartbeat.
	if shouldTriggerCallback {
		m.onStatsChanged()
	}

	// Publish topology update for hunter connection
	if m.topologyPublisher != nil {
		m.topologyPublisher.PublishTopologyUpdate(&management.TopologyUpdate{
			UpdateType:  management.TopologyUpdateType_TOPOLOGY_HUNTER_CONNECTED,
			ProcessorId: m.processorID,
			TimestampNs: time.Now().UnixNano(),
			Event: &management.TopologyUpdate_HunterConnected{
				HunterConnected: &management.HunterConnectedEvent{
					Hunter: &management.ConnectedHunter{
						PacketReceiptCounters: initialReceiptCounters,
						HunterId:              hunterID,
						SourceStatsReported:   proto.Bool(false),
						Hostname:              hostname,
						RemoteAddr:            "", // Will be set by the processor when receiving registration
						Status:                management.HunterStatus_STATUS_WARNING,
						Interfaces:            interfaces,
						Capabilities:          capabilities,
					},
				},
			},
		})
		logger.Debug("Published HUNTER_CONNECTED topology event",
			"hunter_id", hunterID,
			"hostname", hostname,
			"processor_id", m.processorID)
	}

	return hunter, isReconnect, nil
}

// UpdateHeartbeat is the unfenced direct-call test seam. Network handlers use
// UpdateHeartbeatForRegistration. Sender timestamps never supply receive freshness.
// Returns true if stats changed (e.g., filter count changed).
func (m *Manager) UpdateHeartbeat(hunterID string, timestampNs int64, status management.HunterStatus, stats *management.HunterStats) bool {
	changed, _ := m.updateHeartbeat(context.Background(), nil, hunterID, nil, timestampNs, status, stats)
	return changed
}

// UpdateHeartbeatForRegistration validates ownership and applies the report under
// one mutex. A rejected old stream cannot refresh or modify its replacement.
func (m *Manager) UpdateHeartbeatForRegistration(contract *HeartbeatStreamContract, hunterID string, generation []byte, timestampNs int64, status management.HunterStatus, stats *management.HunterStats) (bool, error) {
	return m.UpdateHeartbeatForRegistrationContext(context.Background(), contract, hunterID, generation, timestampNs, status, stats)
}

// UpdateHeartbeatForRegistrationContext rechecks cancellation inside both owner
// gates so an abandoned stream cannot apply a delayed report after publication.
func (m *Manager) UpdateHeartbeatForRegistrationContext(ctx context.Context, contract *HeartbeatStreamContract, hunterID string, generation []byte, timestampNs int64, status management.HunterStatus, stats *management.HunterStats) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if contract == nil {
		return false, ErrHeartbeatRegistration
	}
	return m.updateHeartbeat(ctx, contract, hunterID, generation, timestampNs, status, stats)
}

func (m *Manager) updateHeartbeat(ctx context.Context, contract *HeartbeatStreamContract, hunterID string, generation []byte, _ int64, status management.HunterStatus, stats *management.HunterStats) (bool, error) {
	m.publicationMu.Lock()
	defer m.publicationMu.Unlock()
	m.mu.Lock()
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return false, err
	}
	if contract != nil && !m.validHeartbeatLocked(contract, hunterID, generation) {
		m.mu.Unlock()
		return false, ErrHeartbeatRegistration
	}
	received := m.now()
	timestampNs := received.UnixNano()

	statsChanged := false
	statusChanged := false
	var oldStatus management.HunterStatus
	if hunter, exists := m.hunters[hunterID]; exists {
		hunter.LastHeartbeat = timestampNs
		hunter.receivedAt = received

		// Track status changes for topology updates
		if hunter.Status != status {
			oldStatus = hunter.Status
			hunter.Status = status
			statusChanged = true
			logger.Info("Hunter status changed",
				"hunter_id", hunterID,
				"old_status", oldStatus,
				"new_status", status)
		}

		if stats != nil {
			hunter.StatsReported = true
			// Update packet counts from hunter's reported stats
			hunter.PacketsCaptured = stats.PacketsCaptured
			hunter.PacketsMatched = stats.PacketsMatched
			hunter.PacketsForwarded = stats.PacketsForwarded
			hunter.PacketsDropped = stats.PacketsDropped
			hunter.CounterEpoch = stats.CounterEpoch
			hunter.CountersSaturated = nil
			if stats.CountersSaturated != nil {
				hunter.CountersSaturated = proto.Bool(*stats.CountersSaturated)
			}
			hunter.CaptureLosses = stats.CaptureLosses
			hunter.AnalysisLosses = stats.AnalysisLosses
			hunter.QueueLosses = stats.QueueLosses
			hunter.UnsupportedKindLosses = stats.UnsupportedKindLosses
			hunter.TransportLosses = stats.TransportLosses
			hunter.CaptureBufferRegularDrops = stats.CaptureBufferRegularDrops
			hunter.CaptureBufferSIPDrops = stats.CaptureBufferSipDrops
			hunter.CaptureBufferSIPDemotions = stats.CaptureBufferSipDemotions
			hunter.SelectionRevalidationRejectedPacketProducts = nil
			if stats.SelectionRevalidationRejectedPacketProducts != nil {
				hunter.SelectionRevalidationRejectedPacketProducts = proto.Uint64(*stats.SelectionRevalidationRejectedPacketProducts)
			}
			hunter.ObservedCaptureBoundaryRefusedAttempts = nil
			hunter.PrequeueBoundaryRefusedPacketProducts = nil
			hunter.QueuedBoundaryRefusedPacketProducts = nil
			hunter.BestEffortHandedOffPacketProducts = nil
			hunter.RawDestinationRefusedPacketProducts = nil
			hunter.SelectedPacketProducts = nil
			if stats.SelectedPacketProducts != nil {
				hunter.SelectedPacketProducts = proto.Uint64(*stats.SelectedPacketProducts)
			}
			if stats.ObservedCaptureBoundaryRefusedAttempts != nil {
				hunter.ObservedCaptureBoundaryRefusedAttempts = proto.Uint64(*stats.ObservedCaptureBoundaryRefusedAttempts)
			}
			if stats.PrequeueBoundaryRefusedPacketProducts != nil {
				hunter.PrequeueBoundaryRefusedPacketProducts = proto.Uint64(*stats.PrequeueBoundaryRefusedPacketProducts)
			}
			if stats.QueuedBoundaryRefusedPacketProducts != nil {
				hunter.QueuedBoundaryRefusedPacketProducts = proto.Uint64(*stats.QueuedBoundaryRefusedPacketProducts)
			}
			hunter.NativeAnalysisLostOriginalRecords = types.CloneOptionalUint64(stats.NativeAnalysisLostOriginalRecords)
			hunter.ForwardingMetadataEncodingErrorPacketProducts = types.CloneOptionalUint64(stats.ForwardingMetadataEncodingErrorPacketProducts)
			hunter.NativeOriginalConversionFailedAttempts = types.CloneOptionalUint64(stats.NativeOriginalConversionFailedAttempts)
			hunter.NativeSIPMetadataRetentionRefusedPacketProducts = types.CloneOptionalUint64(stats.NativeSipMetadataRetentionRefusedPacketProducts)
			hunter.ApplicationFilterRejectedPacketProducts = types.CloneOptionalUint64(stats.ApplicationFilterRejectedPacketProducts)
			hunter.CaptureQueueDestinationRefusedPacketProducts = types.CloneOptionalUint64(stats.CaptureQueueDestinationRefusedPacketProducts)
			hunter.CaptureQueueShutdownRefusedPacketProducts = types.CloneOptionalUint64(stats.CaptureQueueShutdownRefusedPacketProducts)
			if stats.BestEffortHandedOffPacketProducts != nil {
				hunter.BestEffortHandedOffPacketProducts = proto.Uint64(*stats.BestEffortHandedOffPacketProducts)
			}
			if stats.RawDestinationRefusedPacketProducts != nil {
				hunter.RawDestinationRefusedPacketProducts = proto.Uint64(*stats.RawDestinationRefusedPacketProducts)
			}
			hunter.SendErrorPacketProducts = nil
			if stats.SendErrorPacketProducts != nil {
				hunter.SendErrorPacketProducts = proto.Uint64(*stats.SendErrorPacketProducts)
			}
			hunter.BatchQueueRefusedPacketProducts = nil
			hunter.CaptureQueueRetiredPacketProducts = nil
			if stats.BatchQueueRefusedPacketProducts != nil {
				hunter.BatchQueueRefusedPacketProducts = proto.Uint64(*stats.BatchQueueRefusedPacketProducts)
			}
			if stats.CaptureQueueRetiredPacketProducts != nil {
				hunter.CaptureQueueRetiredPacketProducts = proto.Uint64(*stats.CaptureQueueRetiredPacketProducts)
			}
			hunter.ShutdownDiscardedPacketProducts = types.CloneOptionalUint64(stats.ShutdownDiscardedPacketProducts)
			hunter.ManagerRetirementDiscardedPacketProducts = types.CloneOptionalUint64(stats.ManagerRetirementDiscardedPacketProducts)
			hunter.ForwardingRepresentationRefusedPacketProducts = types.CloneOptionalUint64(stats.ForwardingRepresentationRefusedPacketProducts)
			hunter.BestEffortNoStreamPacketProducts = types.CloneOptionalUint64(stats.BestEffortNoStreamPacketProducts)
			hunter.BestEffortEncodingErrorPacketProducts = types.CloneOptionalUint64(stats.BestEffortEncodingErrorPacketProducts)
			hunter.BestEffortDiskWriteFailedPacketProducts = types.CloneOptionalUint64(stats.BestEffortDiskWriteFailedPacketProducts)
			hunter.BestEffortDiskCapacityRefusedPacketProducts = types.CloneOptionalUint64(stats.BestEffortDiskCapacityRefusedPacketProducts)
			hunter.DnsAnalysisLostOriginalRecords = types.CloneOptionalUint64(stats.DnsAnalysisLostOriginalRecords)
			hunter.PacketAnalysisLostOriginalRecords = types.CloneOptionalUint64(stats.PacketAnalysisLostOriginalRecords)
			hunter.BestEffortDiskReplayDiscardedPacketProducts = types.CloneOptionalUint64(stats.BestEffortDiskReplayDiscardedPacketProducts)
			hunter.ForwardingPayloadRefusedPacketProducts = types.CloneOptionalUint64(stats.ForwardingPayloadRefusedPacketProducts)
			hunter.ForwardingMetadataRefusedPacketProducts = types.CloneOptionalUint64(stats.ForwardingMetadataRefusedPacketProducts)
			hunter.BestEffortDiskReplayDiscardedUnknownRecords = types.CloneOptionalUint64(stats.BestEffortDiskReplayDiscardedUnknownRecords)
			hunter.BestEffortDiskShutdownDiscardedUnknownRecords = types.CloneOptionalUint64(stats.BestEffortDiskShutdownDiscardedUnknownRecords)
			hunter.BestEffortDiskRetirementDiscardedUnknownRecords = types.CloneOptionalUint64(stats.BestEffortDiskRetirementDiscardedUnknownRecords)
			hunter.RetirementDiscards = nil
			if stats.RetirementDiscards != nil {
				hunter.RetirementDiscards = proto.Uint64(*stats.RetirementDiscards)
			}
			hunter.BatchChannelDrops = stats.BatchChannelDrops
			hunter.CaptureBufferRegularLen = stats.CaptureBufferRegularLen
			hunter.CaptureBufferRegularCapacity = stats.CaptureBufferRegularCapacity
			hunter.CaptureBufferSIPLen = stats.CaptureBufferSipLen
			hunter.CaptureBufferSIPCapacity = stats.CaptureBufferSipCapacity
			hunter.CaptureBufferOutputLen = stats.CaptureBufferOutputLen
			hunter.CaptureBufferOutputCapacity = stats.CaptureBufferOutputCapacity
			hunter.BufferBytes = stats.BufferBytes
			hunter.TcpCounters = processorcount.CloneMetadata(stats.TcpCounters)
			hunter.TcpEstablishedIdleRetentions = stats.TcpEstablishedIdleRetentions
			hunter.TcpPreRearmDiscardedChunks = stats.TcpPreRearmDiscardedChunks
			hunter.TcpRearmRejectedChunks = stats.TcpRearmRejectedChunks
			hunter.TcpRearmKeepaliveChunks = stats.TcpRearmKeepaliveChunks
			hunter.TcpOrphanControls = stats.TcpOrphanControls
			hunter.TcpAcceptRejectedControls = stats.TcpAcceptRejectedControls
			hunter.TcpReplacementDroppedBytes = stats.TcpReplacementDroppedBytes
			hunter.RTPOwnershipUnresolved = stats.RtpOwnershipUnresolved
			hunter.RTPOwnershipAmbiguous = stats.RtpOwnershipAmbiguous
			hunter.IdentityInheritanceSuppressed = stats.IdentityInheritanceSuppressed

			// Update system metrics (CPU/RAM)
			hunter.CpuPercent = stats.CpuPercent
			hunter.CPUCapacityCores = stats.CpuCapacityCores
			hunter.MetricsSampleTimeNS = stats.MetricsSampleTimeNs
			hunter.MemoryRssBytes = stats.MemoryRssBytes
			hunter.MemoryLimitBytes = stats.MemoryLimitBytes
			hunter.MemoryRSSAvailable = stats.MemoryRssAvailable
			hunter.MemoryLimitState = stats.MemoryLimitState
			if stats.RtpEbpf == nil {
				hunter.admission = nil
			} else {
				hunter.admission = proto.Clone(stats.RtpEbpf).(*management.MediaAdmissionStatus)
			}
			hunter.EventLossStatus = nil
			if stats.EventLossStatus != nil {
				hunter.EventLossStatus = proto.Clone(stats.EventLossStatus).(*management.EventLossStatus)
			}
			hunter.PacketQueues = nil
			if stats.PacketQueues != nil {
				hunter.PacketQueues = packetqueuetelemetry.Clone(stats.PacketQueues)
			}
			hunter.Fragments = nil
			if stats.Fragments != nil {
				hunter.Fragments = proto.Clone(stats.Fragments).(*management.FragmentTelemetry)
			}
			hunter.RawPackets = types.CloneHunterRawPacketStatus(stats.RawPackets)
			hunter.ProcessorSelection = nil
			if stats.ProcessorSelection != nil {
				hunter.ProcessorSelection = proto.Clone(stats.ProcessorSelection).(*management.ProcessorSelectionStatus)
			}
			if stats.Detector == nil {
				hunter.Detector = nil
			} else {
				// Generated protobuf messages contain internal synchronization
				// state and must not be copied by value. Clone also preserves any
				// fields added to the telemetry message in future schema versions.
				hunter.Detector = proto.Clone(stats.Detector).(*management.DetectorTelemetry)
			}

			// Check if filter count changed
			oldFilters := hunter.ActiveFilters
			if hunter.ActiveFilters != stats.ActiveFilters {
				hunter.ActiveFilters = stats.ActiveFilters
				statsChanged = true
				logger.Info("Hunter filter count changed",
					"hunter_id", hunterID,
					"old_filters", oldFilters,
					"new_filters", stats.ActiveFilters)
			}
		} else {
			logger.Warn("Received heartbeat with nil stats",
				"hunter_id", hunterID)
		}
	}

	m.mu.Unlock() // Release lock BEFORE calling callback to avoid deadlock

	// Update aggregated health and filter stats immediately when either changes.
	// IMPORTANT: Callback is called AFTER releasing the lock because it may
	// call back into GetHealthStats() which needs to acquire the read lock.
	if (statsChanged || statusChanged) && m.onStatsChanged != nil {
		m.onStatsChanged()
	}

	// Publish topology update if status changed
	if statusChanged && m.topologyPublisher != nil {
		m.topologyPublisher.PublishTopologyUpdate(&management.TopologyUpdate{
			UpdateType:  management.TopologyUpdateType_TOPOLOGY_HUNTER_STATUS_CHANGED,
			ProcessorId: m.processorID,
			TimestampNs: timestampNs,
			Event: &management.TopologyUpdate_HunterStatusChanged{
				HunterStatusChanged: &management.HunterStatusChangedEvent{
					HunterId:  hunterID,
					NewStatus: status,
					OldStatus: oldStatus,
				},
			},
		})
		logger.Debug("Published HUNTER_STATUS_CHANGED topology event",
			"hunter_id", hunterID,
			"old_status", oldStatus,
			"processor_id", m.processorID,
			"new_status", status)
	}

	return statsChanged, nil
}

// RecordPacketReceipt records validated network ingress for the exact admitted
// registration. packetsReceived counts newly accepted packet products; a reliable
// duplicate or loss-only message contributes zero products but still proves
// contact. Deferred processing and local custody replay must not call this method.
func (m *Manager) RecordPacketReceipt(ctx context.Context, hunterID string, contract *PacketStreamContract, packetsReceived uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	registered := m.hunters[hunterID]
	if contract == nil || registered == nil || registered != contract.hunter || registered.ForwardingMode != management.ForwardingMode_FORWARDING_MODE_PACKETS {
		return ErrPacketStreamRegistration
	}
	total, overflow := counterutil.Sum(registered.PacketsReceived, packetsReceived)
	registered.PacketsReceived = total
	registered.packetReceiptSaturated = registered.packetReceiptSaturated || overflow
	registered.receivedAt = m.now()
	registered.LastHeartbeat = registered.receivedAt.UnixNano()
	return nil
}

// Get retrieves a hunter by ID
func (m *Manager) Get(hunterID string) (*ConnectedHunter, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	hunter, exists := m.hunters[hunterID]
	return hunter, exists
}

// AdmitPacketStream admits a packet stream only for a currently registered
// packet-mode hunter and returns a token pinned to that registration.
func (m *Manager) AdmitPacketStream(hunterID string) (*PacketStreamContract, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	registered, exists := m.hunters[hunterID]
	if !exists || registered.ForwardingMode != management.ForwardingMode_FORWARDING_MODE_PACKETS {
		return nil, false
	}
	return &PacketStreamContract{hunter: registered}, true
}

// ValidatePacketStream reports whether the stream's pinned packet-mode
// registration is still current. It fails after any re-registration.
func (m *Manager) ValidatePacketStream(hunterID string, contract *PacketStreamContract) bool {
	if contract == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	registered, exists := m.hunters[hunterID]
	return exists && registered == contract.hunter &&
		registered.ForwardingMode == management.ForwardingMode_FORWARDING_MODE_PACKETS
}

// GetAll returns detached status snapshots under one read lock. Identity-bearing
// stream admission uses Get/AdmitPacketStream instead.
func (m *Manager) GetAll(filterID string) []*ConnectedHunter {
	m.mu.RLock()
	defer m.mu.RUnlock()

	hunters := make([]*ConnectedHunter, 0, len(m.hunters))
	for _, hunter := range m.hunters {
		if filterID != "" && hunter.ID != filterID {
			continue
		}
		snapshot := *hunter
		if hunter.SelectedPacketProducts != nil {
			snapshot.SelectedPacketProducts = proto.Uint64(*hunter.SelectedPacketProducts)
		}
		snapshot.PacketReceiptCounters = receiptCountersLocked(hunter)
		snapshot.packetReceiptEpoch = ""
		snapshot.packetReceiptSaturated = false
		snapshot.batchReport = nil
		snapshot.batchReportEpoch = ""
		snapshot.batchReportArrival = time.Time{}
		snapshot.streamRegistration = nil
		snapshot.heartbeatGeneration = nil
		snapshot.heartbeatVersion = 0
		snapshot.heartbeatStream = nil
		if hunter.CountersSaturated != nil {
			snapshot.CountersSaturated = proto.Bool(*hunter.CountersSaturated)
		}
		if hunter.SelectionRevalidationRejectedPacketProducts != nil {
			snapshot.SelectionRevalidationRejectedPacketProducts = proto.Uint64(*hunter.SelectionRevalidationRejectedPacketProducts)
		}
		if hunter.ObservedCaptureBoundaryRefusedAttempts != nil {
			snapshot.ObservedCaptureBoundaryRefusedAttempts = proto.Uint64(*hunter.ObservedCaptureBoundaryRefusedAttempts)
		}
		if hunter.PrequeueBoundaryRefusedPacketProducts != nil {
			snapshot.PrequeueBoundaryRefusedPacketProducts = proto.Uint64(*hunter.PrequeueBoundaryRefusedPacketProducts)
		}
		if hunter.QueuedBoundaryRefusedPacketProducts != nil {
			snapshot.QueuedBoundaryRefusedPacketProducts = proto.Uint64(*hunter.QueuedBoundaryRefusedPacketProducts)
		}
		snapshot.NativeAnalysisLostOriginalRecords = types.CloneOptionalUint64(hunter.NativeAnalysisLostOriginalRecords)
		snapshot.ForwardingMetadataEncodingErrorPacketProducts = types.CloneOptionalUint64(hunter.ForwardingMetadataEncodingErrorPacketProducts)
		snapshot.NativeOriginalConversionFailedAttempts = types.CloneOptionalUint64(hunter.NativeOriginalConversionFailedAttempts)
		snapshot.NativeSIPMetadataRetentionRefusedPacketProducts = types.CloneOptionalUint64(hunter.NativeSIPMetadataRetentionRefusedPacketProducts)
		snapshot.ApplicationFilterRejectedPacketProducts = types.CloneOptionalUint64(hunter.ApplicationFilterRejectedPacketProducts)
		snapshot.CaptureQueueDestinationRefusedPacketProducts = types.CloneOptionalUint64(hunter.CaptureQueueDestinationRefusedPacketProducts)
		snapshot.CaptureQueueShutdownRefusedPacketProducts = types.CloneOptionalUint64(hunter.CaptureQueueShutdownRefusedPacketProducts)
		if hunter.BestEffortHandedOffPacketProducts != nil {
			snapshot.BestEffortHandedOffPacketProducts = proto.Uint64(*hunter.BestEffortHandedOffPacketProducts)
		}
		if hunter.RawDestinationRefusedPacketProducts != nil {
			snapshot.RawDestinationRefusedPacketProducts = proto.Uint64(*hunter.RawDestinationRefusedPacketProducts)
		}
		if hunter.SendErrorPacketProducts != nil {
			snapshot.SendErrorPacketProducts = proto.Uint64(*hunter.SendErrorPacketProducts)
		}
		if hunter.BatchQueueRefusedPacketProducts != nil {
			snapshot.BatchQueueRefusedPacketProducts = proto.Uint64(*hunter.BatchQueueRefusedPacketProducts)
		}
		if hunter.CaptureQueueRetiredPacketProducts != nil {
			snapshot.CaptureQueueRetiredPacketProducts = proto.Uint64(*hunter.CaptureQueueRetiredPacketProducts)
		}
		snapshot.ShutdownDiscardedPacketProducts = types.CloneOptionalUint64(hunter.ShutdownDiscardedPacketProducts)
		snapshot.ManagerRetirementDiscardedPacketProducts = types.CloneOptionalUint64(hunter.ManagerRetirementDiscardedPacketProducts)
		snapshot.ForwardingRepresentationRefusedPacketProducts = types.CloneOptionalUint64(hunter.ForwardingRepresentationRefusedPacketProducts)
		snapshot.BestEffortNoStreamPacketProducts = types.CloneOptionalUint64(hunter.BestEffortNoStreamPacketProducts)
		snapshot.BestEffortEncodingErrorPacketProducts = types.CloneOptionalUint64(hunter.BestEffortEncodingErrorPacketProducts)
		snapshot.BestEffortDiskWriteFailedPacketProducts = types.CloneOptionalUint64(hunter.BestEffortDiskWriteFailedPacketProducts)
		snapshot.BestEffortDiskCapacityRefusedPacketProducts = types.CloneOptionalUint64(hunter.BestEffortDiskCapacityRefusedPacketProducts)
		snapshot.DnsAnalysisLostOriginalRecords = types.CloneOptionalUint64(hunter.DnsAnalysisLostOriginalRecords)
		snapshot.PacketAnalysisLostOriginalRecords = types.CloneOptionalUint64(hunter.PacketAnalysisLostOriginalRecords)
		snapshot.BestEffortDiskReplayDiscardedPacketProducts = types.CloneOptionalUint64(hunter.BestEffortDiskReplayDiscardedPacketProducts)
		snapshot.ForwardingPayloadRefusedPacketProducts = types.CloneOptionalUint64(hunter.ForwardingPayloadRefusedPacketProducts)
		snapshot.ForwardingMetadataRefusedPacketProducts = types.CloneOptionalUint64(hunter.ForwardingMetadataRefusedPacketProducts)
		snapshot.BestEffortDiskReplayDiscardedUnknownRecords = types.CloneOptionalUint64(hunter.BestEffortDiskReplayDiscardedUnknownRecords)
		snapshot.BestEffortDiskShutdownDiscardedUnknownRecords = types.CloneOptionalUint64(hunter.BestEffortDiskShutdownDiscardedUnknownRecords)
		snapshot.BestEffortDiskRetirementDiscardedUnknownRecords = types.CloneOptionalUint64(hunter.BestEffortDiskRetirementDiscardedUnknownRecords)
		if hunter.RetirementDiscards != nil {
			snapshot.RetirementDiscards = proto.Uint64(*hunter.RetirementDiscards)
		}
		snapshot.TcpCounters = processorcount.CloneMetadata(hunter.TcpCounters)
		snapshot.Interfaces = append([]string(nil), hunter.Interfaces...)
		snapshot.EventKinds = append([]int32(nil), hunter.EventKinds...)
		if hunter.Capabilities != nil {
			snapshot.Capabilities = proto.Clone(hunter.Capabilities).(*management.HunterCapabilities)
		}
		if hunter.EventLossStatus != nil {
			snapshot.EventLossStatus = proto.Clone(hunter.EventLossStatus).(*management.EventLossStatus)
		}
		if hunter.PacketQueues != nil {
			snapshot.PacketQueues = packetqueuetelemetry.Clone(hunter.PacketQueues)
		}
		if hunter.Fragments != nil {
			snapshot.Fragments = proto.Clone(hunter.Fragments).(*management.FragmentTelemetry)
		}
		snapshot.RawPackets = types.CloneHunterRawPacketStatus(hunter.RawPackets)
		if hunter.ProcessorSelection != nil {
			snapshot.ProcessorSelection = proto.Clone(hunter.ProcessorSelection).(*management.ProcessorSelectionStatus)
		}
		if hunter.Detector != nil {
			snapshot.Detector = proto.Clone(hunter.Detector).(*management.DetectorTelemetry)
		}
		if hunter.admission != nil {
			snapshot.admission = proto.Clone(hunter.admission).(*management.MediaAdmissionStatus)
		}
		hunters = append(hunters, &snapshot)
	}

	return hunters
}

// Count returns the number of connected hunters
func (m *Manager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return len(m.hunters)
}

// GetCapabilities returns the capabilities for a hunter
func (m *Manager) GetCapabilities(hunterID string) *management.HunterCapabilities {
	m.mu.RLock()
	defer m.mu.RUnlock()

	hunter, exists := m.hunters[hunterID]
	if !exists {
		return nil
	}

	return hunter.Capabilities
}

// MarkStale marks hunters as stale based on heartbeat timeout
// Returns the number of hunters marked as stale
func (m *Manager) MarkStale(staleThreshold time.Duration) int {
	m.publicationMu.Lock()
	defer m.publicationMu.Unlock()
	m.mu.Lock()

	received := m.now()
	now := received.UnixNano()
	staleCount := 0
	type staleHunter struct {
		id        string
		oldStatus management.HunterStatus
	}
	staleHunters := make([]staleHunter, 0)

	for hunterID, hunter := range m.hunters {
		if !hunter.receivedAt.IsZero() {
			timeSinceHeartbeat := received.Sub(hunter.receivedAt)

			if timeSinceHeartbeat > staleThreshold {
				if hunter.Status != management.HunterStatus_STATUS_ERROR {
					logger.Warn("Hunter heartbeat timeout",
						"hunter_id", hunterID,
						"last_heartbeat_sec", timeSinceHeartbeat/time.Second)
					oldStatus := hunter.Status
					hunter.Status = management.HunterStatus_STATUS_ERROR
					staleCount++
					staleHunters = append(staleHunters, staleHunter{id: hunterID, oldStatus: oldStatus})
				}
			}
		}
	}

	m.mu.Unlock() // Release lock BEFORE calling callback

	// Update stats if any hunters were marked stale
	// IMPORTANT: Callback is called AFTER releasing the lock because it may
	// call back into GetHealthStats() which needs to acquire the read lock.
	if staleCount > 0 && m.onStatsChanged != nil {
		m.onStatsChanged()
	}

	// Publish topology updates for hunters that became stale
	if m.topologyPublisher != nil {
		for _, hunter := range staleHunters {
			m.topologyPublisher.PublishTopologyUpdate(&management.TopologyUpdate{
				UpdateType:  management.TopologyUpdateType_TOPOLOGY_HUNTER_STATUS_CHANGED,
				ProcessorId: m.processorID,
				TimestampNs: now,
				Event: &management.TopologyUpdate_HunterStatusChanged{
					HunterStatusChanged: &management.HunterStatusChangedEvent{
						HunterId:  hunter.id,
						NewStatus: management.HunterStatus_STATUS_ERROR,
						OldStatus: hunter.oldStatus,
					},
				},
			})
			logger.Debug("Published HUNTER_STATUS_CHANGED topology event",
				"processor_id", m.processorID,
				"hunter_id", hunter.id,
				"new_status", "ERROR",
				"reason", "heartbeat timeout")
		}
	}

	return staleCount
}

// RemoveStale removes hunters that have been in ERROR state for longer than gracePeriod
// Returns the list of removed hunter IDs
func (m *Manager) RemoveStale(gracePeriod time.Duration) []string {
	m.publicationMu.Lock()
	defer m.publicationMu.Unlock()
	m.mu.Lock()
	now := m.now()
	var toRemove []string

	for hunterID, hunter := range m.hunters {
		if hunter.Status == management.HunterStatus_STATUS_ERROR {
			// Check how long it's been in ERROR state
			lastHeartbeat := hunter.receivedAt
			timeSinceError := now.Sub(lastHeartbeat)

			if timeSinceError > gracePeriod {
				m.drainStreamAdmissionsLocked(hunter)
				// An accepted packet receipt can refresh the record while
				// the manager lock is released to drain local storage work.
				if hunter.Status != management.HunterStatus_STATUS_ERROR || now.Sub(hunter.receivedAt) <= gracePeriod {
					continue
				}
				hunter.retireStreamsLocked()
				delete(m.hunters, hunterID)
				toRemove = append(toRemove, hunterID)
			}
		}
	}

	m.mu.Unlock()
	if len(toRemove) > 0 && m.onStatsChanged != nil {
		m.onStatsChanged()
	}
	for _, hunterID := range toRemove {
		logger.Info("Removing stale hunter from map",
			"hunter_id", hunterID,
			"reason", "in ERROR state beyond grace period")

		// Publish topology update for hunter disconnection
		if m.topologyPublisher != nil {
			m.topologyPublisher.PublishTopologyUpdate(&management.TopologyUpdate{
				UpdateType:  management.TopologyUpdateType_TOPOLOGY_HUNTER_DISCONNECTED,
				ProcessorId: m.processorID,
				TimestampNs: now.UnixNano(),
				Event: &management.TopologyUpdate_HunterDisconnected{
					HunterDisconnected: &management.HunterDisconnectedEvent{
						HunterId: hunterID,
						Reason:   "heartbeat timeout - in ERROR state beyond grace period",
					},
				},
			})
			logger.Debug("Published HUNTER_DISCONNECTED topology event",
				"processor_id", m.processorID,
				"hunter_id", hunterID,
				"reason", "heartbeat timeout")
		}
	}

	return toRemove
}

// GetHealthStats returns hunter health statistics
func (m *Manager) GetHealthStats() (total, healthy, warning, errCount uint32, totalFilters uint32) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, hunter := range m.hunters {
		switch hunter.Status {
		case management.HunterStatus_STATUS_HEALTHY:
			healthy++
		case management.HunterStatus_STATUS_WARNING:
			warning++
		case management.HunterStatus_STATUS_ERROR:
			errCount++
		}
		// Aggregate active filters from all hunters
		totalFilters += hunter.ActiveFilters
	}

	total = uint32(len(m.hunters)) // #nosec G115 - hunter count won't exceed uint32 max

	return total, healthy, warning, errCount, totalFilters
}

// UpdateFilterFailure updates filter update failure tracking for a hunter
func (m *Manager) UpdateFilterFailure(hunterID string, failed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if hunter := m.hunters[hunterID]; hunter != nil {
		hunter.recordFilterFailure(failed)
	}
}

// Requires the owning hunter manager's write lock.
func (h *ConnectedHunter) recordFilterFailure(failed bool) {
	if failed {
		h.FilterUpdateFailures++
		h.LastFilterUpdateFailure = time.Now().UnixNano()
	} else {
		h.FilterUpdateFailures = 0
	}
}

// GetFilterFailures returns the filter failure count and last failure time for a hunter
func (m *Manager) GetFilterFailures(hunterID string) (failures uint32, lastFailure int64) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if hunter, exists := m.hunters[hunterID]; exists {
		return hunter.FilterUpdateFailures, hunter.LastFilterUpdateFailure
	}
	return 0, 0
}

// AdmissionStatus clones the latest snapshot under the heartbeat lock.
func (m *Manager) AdmissionStatus(hunterID string) *management.MediaAdmissionStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	hunter := m.hunters[hunterID]
	if hunter == nil || hunter.admission == nil {
		return nil
	}
	return proto.Clone(hunter.admission).(*management.MediaAdmissionStatus)
}

// WithLossReportRegistration holds exact registration authority through receipt
// persistence. Re-registration cannot replace the contract during the callback.
func (m *Manager) WithLossReportRegistration(ctx context.Context, id string, generation []byte, fn func(ForwardingContract) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	h := m.hunters[id]
	if h == nil || h.lossReportVersion != 1 || len(generation) != 32 || subtle.ConstantTimeCompare(h.lossReportGeneration, generation) != 1 {
		return errors.New("loss report requires current negotiated registration")
	}
	return fn(ForwardingContract{LossReportPeerFingerprint: append([]byte(nil), h.lossReportPeerFingerprint...), Mode: h.ForwardingMode, EventAPIMajor: h.EventAPIMajor, SemanticProfileRevision: h.SemanticProfileRevision, EventKinds: append([]int32(nil), h.EventKinds...)})
}

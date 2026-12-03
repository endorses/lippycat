// Package source defines abstractions for packet origins in the processor.
// This enables the processor to work with different packet sources:
// - GRPCSource: packets received from remote hunters via gRPC
// - LocalSource: packets captured locally (for standalone tap mode)
package source

import (
	"context"
	"crypto/rand"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/sysmetrics"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"google.golang.org/protobuf/proto"
)

// PacketSource abstracts the origin of packets for the processor.
// Implementations include:
// - GRPCSource: receives packets from hunters via gRPC streaming
// - LocalSource: captures packets locally using gopacket
type PacketSource interface {
	// Start begins packet capture/reception. It blocks until cancellation or a
	// finite source finishes, closing Batches before returning its final result.
	Start(ctx context.Context) error

	// Batches returns a channel that receives packet batches.
	// The channel is closed when the source stops.
	Batches() <-chan *PacketBatch

	// Stats returns current capture/reception statistics.
	Stats() Stats

	// SourceID returns a unique identifier for this source.
	// For GRPCSource this could be "grpc", for LocalSource the interface name.
	SourceID() string
}

// DNSProcessor provides DNS packet parsing and tunneling detection.
// Implementations parse DNS packets and optionally detect tunneling behavior.
type DNSProcessor interface {
	// ProcessPacket parses a DNS packet and returns domain metadata.
	// Returns nil if the packet is not a DNS packet or parsing fails.
	ProcessPacket(packet gopacket.Packet) *types.DNSMetadata

	// Stop stops the DNS processor and releases resources.
	Stop()
}

// PacketBatch contains a normalized batch of packets from a source.
type PacketBatch struct {
	// DeferredConsumerAdmission is installed only by the local custody runner,
	// never decoded from or projected onto a packet transport.
	DeferredConsumerAdmission func() (func(), error) `json:"-" yaml:"-" offline:"-"`

	// CallAnalysisOwner is installed only during a joined processor-owned file
	// capture attempt. It is never decoded from or projected onto a transport.
	CallAnalysisOwner string
	// OfflineProvenanceVersion selects a local processing projection only. It
	// neither authorizes file facts nor negotiates an external wire profile.
	OfflineProvenanceVersion uint32
	// FragmentOriginalsVersion is set by negotiated finite packet ingress or
	// verified recovery from a store prepared for physical fragment groups.
	FragmentOriginalsVersion  uint32
	FragmentViewRecipeVersion uint32
	// These immutable wire sidecars are retained only to report incompatible
	// monitoring output. Local sinks use the independently verified envelopes.
	liveFragmentSidecars map[*pipeline.PacketEnvelope]*data.LiveFragmentOriginals
	liveTCPOriginals     bool // Independently verified remote originals for terminal PCAP output only.
	// ReplayPass is local finite-pass identity, never a remote or wire claim.
	// Zero denotes live/remote input; finite passes are one-based.
	ReplayPass uint32
	// ReplayPassBoundary is a local ordered control marker, never a packet batch.
	ReplayPassBoundary  *ReplayPassBoundary
	SignedCapturePolicy []byte
	// RADIUSSourceTrusted is set only at local or authenticated direct ingress.
	// It is never accepted from, or forwarded onto, the wire.
	RADIUSSourceTrusted bool
	// MediaSourceTrusted is established only by the verified ingress owner.
	// HistoricalReplay prevents retained evidence from rearming current capture.
	// Neither field is serialized or accepted from a remote packet claim.
	MediaSourceTrusted bool
	// DetectionOwner is local ingress continuity for legacy peers without capture epochs.
	DetectionOwner   string
	HistoricalReplay bool
	// SourceID identifies where this batch came from.
	// For hunters, this is the hunter ID.
	// For local capture, this is "local" or the interface name.
	SourceID          string
	ProducerSessionID string
	CaptureEpoch      string

	// Envelopes is the sole internal packet representation.
	Envelopes []*pipeline.PacketEnvelope

	// Sequence number for ordering and loss detection
	Sequence uint64

	// TimestampNs is when the batch was created (Unix nanoseconds)
	TimestampNs int64

	// Stats contains optional statistics about capture at the source
	Stats *data.BatchStats

	// MatchedFilterIDs contains filter IDs that matched this batch.
	// Used for LI (Lawful Interception) correlation to identify which
	// intercept tasks apply to these packets.
	// Populated by hunters (distributed mode) or LocalSource (tap mode).
	MatchedFilterIDs []string

	// AfterProcess contains local-only lifecycle transitions that must run only
	// after every packet in the batch has traversed the processor pipeline. It
	// is intentionally absent from the wire representation.
	AfterProcess []func()
	// beforeProcess belongs only to the local source. It revalidates captured
	// authority after queueing and is never accepted from or projected onto wire.
	beginHolding             func(int) func()
	endHolding               func()
	holdingMu                sync.Mutex
	holdingFinished          bool
	afterProcessing          bool
	beforeProcess            func(*PacketBatch)
	beforeProcessOnce        sync.Once
	forwardingPayloads       []*pipeline.PacketEnvelope
	forwardingPayloadRelease sync.Once
}

// RunBeforeProcess applies local release checks once, before any consumer side
// effects. The consumer owns this batch exclusively through RunAfterProcess;
// callbacks may reenter the source, but must not process this same batch.
// Repeated calls cannot restore rejected envelopes or relabel their evidence.
func (b *PacketBatch) RunBeforeProcess() {
	if b == nil {
		return
	}
	b.beforeProcessOnce.Do(func() {
		b.startHolding(len(b.Envelopes))
		check := b.beforeProcess
		b.beforeProcess = nil
		if check != nil {
			check(b)
		}
	})
}

// RunAfterProcess runs and clears local lifecycle callbacks. Clearing first
// makes retries or duplicate cleanup paths harmless.
func (b *PacketBatch) RunAfterProcess() {
	b.holdingMu.Lock()
	b.afterProcessing = true
	b.holdingMu.Unlock()
	defer b.finishHolding()
	b.ReleaseForwardingPayloads()
	callbacks := b.AfterProcess
	b.AfterProcess = nil
	for _, callback := range callbacks {
		if callback != nil {
			callback()
		}
	}
}

// ReleaseForwardingPayloads ends local queue ownership independently of lifecycle
// acknowledgements. Abandoned drain markers must never run AfterProcess.
func (b *PacketBatch) ReleaseForwardingPayloads() {
	if b == nil {
		return
	}
	b.forwardingPayloadRelease.Do(func() {
		b.beforeProcess = nil
		owned := b.forwardingPayloads
		if owned == nil {
			owned = b.Envelopes
		}
		for _, packet := range owned {
			packet.ReleaseForwardingPayload()
		}
		b.forwardingPayloads = nil
		b.finishReleasedHolding()
	})
}

// Stats contains packet source statistics.
type Stats struct {
	PacketQueues           *data.PacketQueueTelemetry
	CounterEpoch           string
	CountersSaturated      bool
	CountersSaturatedKnown bool
	MediaAdmission         *mediaadmission.Snapshot
	Fragments              *management.FragmentTelemetry
	// PacketsCaptured counts original backend records for LocalSource, before
	// transforms and queue admission. Synthetic reconstruction adds no records.
	// GRPCSource instead counts packets received from remote producers.
	PacketsCaptured uint64

	// PacketsForwarded is the number of packets that passed filtering and were batched
	PacketsForwarded uint64

	// PacketsDropped is the saturating compatibility sum of capture-buffer
	// regular/SIP drops, BatchChannelDrops and RetirementDiscards.
	PacketsDropped uint64

	// Named loss counters are packet counts, cumulative and monotonic for the
	// lifetime of this source. They reset only when a new source is constructed.
	CaptureBufferRegularDrops uint64
	CaptureBufferSIPDrops     uint64
	CaptureBufferSIPDemotions uint64
	// BatchChannelDrops retains the existing local drop/rejection accounting;
	// processing/policy failures also use that legacy counter.
	BatchChannelDrops uint64
	// BatchQueueRefusedPacketProducts counts products refused by an actual full
	// batch publication queue. It is a subset of the legacy aggregate above.
	BatchQueueRefusedPacketProducts      uint64
	BatchQueueRefusedPacketProductsKnown bool
	SelectedPacketProducts               uint64
	SelectedPacketProductsKnown          bool
	// SelectionRevalidationRejectedPacketProducts counts already-queued selected
	// products refused by their captured selection check. It is a classified
	// subset of BatchChannelDrops, not an additional loss stage to sum.
	SelectionRevalidationRejectedPacketProducts      uint64
	SelectionRevalidationRejectedPacketProductsKnown bool
	// ForwardingPayloadRefusedPacketProducts is present for a native staging owner.
	ForwardingPayloadRefusedPacketProducts  *uint64
	ForwardingMetadataRefusedPacketProducts *uint64
	// Present for a local packet producer, including when its byte limit is disabled.
	ForwardingMetadataEncodingErrorPacketProducts *uint64
	// Failed conversions of an original-backed capture into a local annotation carrier.
	NativeOriginalConversionFailedAttempts          *uint64
	NativeSIPMetadataRetentionRefusedPacketProducts *uint64
	ApplicationFilterRejectedPacketProducts         *uint64
	// PrequeueBoundaryRefusedPacketProducts counts initial retained-product
	// refusals by an installed native processor, independently of legacy drops.
	PrequeueBoundaryRefusedPacketProducts *uint64
	// NativeAnalysisLostOriginalRecords counts originals a native owner reported
	// lost, including failed publication. Already included in BatchChannelDrops.
	NativeAnalysisLostOriginalRecords *uint64
	// QueuedBoundaryRefusedPacketProducts counts queued products terminally
	// refused by other boundary checks. It is a nonadditive legacy-drop subset.
	QueuedBoundaryRefusedPacketProducts      uint64
	QueuedBoundaryRefusedPacketProductsKnown bool
	// CaptureQueueRetiredPacketProducts counts abandoned queue-owned PacketInfo
	// products before selection. It is independent of legacy drop aggregates.
	CaptureQueueRetiredPacketProducts      uint64
	CaptureQueueRetiredPacketProductsKnown bool
	// RetirementDiscards counts finite-source packets abandoned before batch
	// publication because their owner was canceled. Backpressure alone adds none.
	// This local-only stage is included in PacketsDropped, not BatchChannelDrops.
	RetirementDiscards              uint64
	ShutdownDiscardedPacketProducts *uint64
	CaptureBufferRegularLen         uint64
	CaptureBufferRegularCapacity    uint64
	CaptureBufferSIPLen             uint64
	CaptureBufferSIPCapacity        uint64
	CaptureBufferOutputLen          uint64
	CaptureBufferOutputCapacity     uint64

	// IdentityInheritanceSuppressed counts classified media packets for which
	// identity-filter inheritance was denied because call ownership was not
	// authoritatively resolved. Direct packet-level matches remain eligible.
	IdentityInheritanceSuppressed uint64

	// RTPOwnershipUnresolved and RTPOwnershipAmbiguous count exact-endpoint
	// attribution outcomes. The fixed outcome fields intentionally avoid
	// endpoint, Call-ID, or filter-ID labels and therefore have bounded
	// cardinality.
	RTPOwnershipUnresolved uint64
	RTPOwnershipAmbiguous  uint64

	// TCP SIP stream recovery counters are supplied by the optional local VoIP
	// reassembly provider. They are cumulative for the capture session.
	TCPCounters                  *management.DiagnosticCounterMetadata
	TCPEstablishedIdleRetentions uint64
	TCPPreRearmDiscardedChunks   uint64
	TCPRearmRejectedChunks       uint64
	TCPRearmKeepaliveChunks      uint64
	TCPOrphanControls            uint64
	TCPAcceptRejectedControls    uint64
	TCPReplacementDroppedBytes   uint64

	// BytesReceived is the total bytes received/captured
	BytesReceived uint64

	// BatchesReceived is the number of batches processed
	BatchesReceived uint64

	// LastPacketTime is when the last packet was received
	LastPacketTime time.Time

	// StartTime is when the source started
	StartTime time.Time

	// CPUPercent is process CPU usage (100% per core, -1 if unavailable)
	CPUPercent float64

	// CPUCapacityCores is effective visible capacity; zero means unknown.
	CPUCapacityCores float64

	// MetricsSampleTimeNS identifies the actual CPU/memory sample.
	MetricsSampleTimeNS int64

	// MemoryRSSBytes is the process resident set size in bytes
	MemoryRSSBytes     uint64
	MemoryRSSAvailable bool
	MemoryLimitState   sysmetrics.MemoryLimitState

	// MemoryLimitBytes is the cgroup limit; interpret zero using MemoryLimitState
	MemoryLimitBytes uint64
}

// TCPStreamTelemetry is the bounded subset of TCP SIP reassembly telemetry
// exposed by a packet source. Keeping this contract here avoids coupling the
// generic capture and processor packages to the VoIP implementation.
type TCPStreamTelemetry struct {
	CounterEpoch              string
	CountersSaturated         bool
	EstablishedIdleRetentions uint64
	PreRearmDiscardedChunks   uint64
	RearmRejectedChunks       uint64
	RearmKeepaliveChunks      uint64
	OrphanControls            uint64
	AcceptRejectedControls    uint64
	ReplacementDroppedBytes   uint64
}

// AtomicStats provides thread-safe access to Stats fields.
// Use this for concurrent updates from packet processing goroutines.
type AtomicStats struct {
	counterMu                                   sync.RWMutex
	counterEpoch                                string
	countersSaturated                           atomic.Bool
	captureRegular, captureSIP, captureDemoted  atomic.Uint64
	captureQueueRetired                         atomic.Uint64
	packetsCaptured                             atomic.Uint64
	packetsForwarded                            atomic.Uint64
	packetsDropped                              atomic.Uint64
	forwardingPayloadRefused                    atomic.Uint64
	forwardingMetadataRefused                   atomic.Uint64
	forwardingMetadataEncodingErrors            atomic.Uint64
	nativeOriginalConversionFailedAttempts      atomic.Uint64
	applicationFilterReported                   atomic.Bool
	applicationFilterRejected                   atomic.Uint64
	nativeSIPMetadataRetentionReported          atomic.Bool
	nativeSIPMetadataRetentionRefused           atomic.Uint64
	batchQueueRefusedPacketProducts             atomic.Uint64
	selectedPacketProducts                      atomic.Uint64
	nativePrequeueRefusals                      atomic.Uint64
	nativePrequeueRefusalsKnown                 bool
	nativeAnalysisLostOriginalRecords           atomic.Uint64
	nativeAnalysisLossKnown                     bool
	queuedBoundaryRefusedPacketProducts         atomic.Uint64
	selectionRevalidationRejectedPacketProducts atomic.Uint64
	shutdownDiscards                            atomic.Uint64
	bytesReceived                               atomic.Uint64
	batchesReceived                             atomic.Uint64
	identityInheritanceSuppressed               atomic.Uint64
	rtpOwnershipUnresolved                      atomic.Uint64
	rtpOwnershipAmbiguous                       atomic.Uint64
	lastPacketTime                              atomic.Int64 // Unix nano
	startTime                                   int64        // Set once at start

	// System metrics (CPU/RAM)
	systemMetrics atomic.Value // stores one immutable sysmetrics.Metrics snapshot
}

// NewAtomicStats creates a new AtomicStats initialized with the current time.
func NewAtomicStats() *AtomicStats {
	s := &AtomicStats{
		startTime: time.Now().UnixNano(),
	}
	s.systemMetrics.Store(sysmetrics.Metrics{CPUPercent: -1})
	return s
}

// Only native collectors own source-counter metadata. GRPC receipt counters
// do not acquire a fabricated origin lifetime.
func newLocalAtomicStats() *AtomicStats {
	s := NewAtomicStats()
	s.counterEpoch = rand.Text()
	return s
}

func (s *AtomicStats) add(value *atomic.Uint64, count uint64) {
	s.counterMu.RLock()
	defer s.counterMu.RUnlock()
	counterutil.Add(value, count, &s.countersSaturated)
}

// recordApplicationFilterVerdict qualifies this source after its first final
// ordinary application-filter decision. A passing verdict can establish zero.
func (s *AtomicStats) recordApplicationFilterVerdict(rejected bool) {
	if !rejected && s.applicationFilterReported.Load() {
		return
	}
	s.counterMu.RLock()
	defer s.counterMu.RUnlock()
	s.applicationFilterReported.Store(true)
	if rejected {
		counterutil.Add(&s.applicationFilterRejected, 1, &s.countersSaturated)
	}
}

func (s *AtomicStats) sum(values ...uint64) uint64 {
	total, overflow := counterutil.Sum(values...)
	if overflow {
		s.countersSaturated.Store(true)
	}
	return total
}

// AddCaptured records one source observation: an original backend record for
// LocalSource, or a received remote packet for GRPCSource (see Stats).
func (s *AtomicStats) AddCaptured() {
	s.add(&s.packetsCaptured, 1)
	s.lastPacketTime.Store(time.Now().UnixNano())
}

// AddForwarded records a packet that passed filtering and was batched.
func (s *AtomicStats) AddForwarded(bytes uint64) {
	s.counterMu.RLock()
	defer s.counterMu.RUnlock()
	counterutil.Add(&s.packetsForwarded, 1, &s.countersSaturated)
	counterutil.Add(&s.bytesReceived, bytes, &s.countersSaturated)
}

// AddDropped records a dropped packet.
func (s *AtomicStats) AddDropped(count uint64) {
	s.add(&s.packetsDropped, count)
}

// A native loss report contributes its known original count once to legacy
// drops. Only owners wired for reporting publish the native subset.
func (s *AtomicStats) recordNativeAnalysisLostOriginals(count uint64) {
	s.counterMu.RLock()
	defer s.counterMu.RUnlock()
	counterutil.Add(&s.packetsDropped, count, &s.countersSaturated)
	if s.nativeAnalysisLossKnown {
		counterutil.Add(&s.nativeAnalysisLostOriginalRecords, count, &s.countersSaturated)
	}
}

// The checked native parser path reports its own refused originals and finite
// files preserve their completion error. Only the ordinary live collector
// owns a legacy packet-drop increment here.
func (s *AtomicStats) recordPayloadRefusal(legacyDrop bool) {
	s.counterMu.RLock()
	defer s.counterMu.RUnlock()
	counterutil.Add(&s.forwardingPayloadRefused, 1, &s.countersSaturated)
	if legacyDrop {
		counterutil.Add(&s.packetsDropped, 1, &s.countersSaturated)
	}
}

// AddBatchQueueRefusedPacketProducts records a definitive full batch queue refusal.
// Both the stage counter and legacy aggregate saturate without changing units.
func (s *AtomicStats) AddBatchQueueRefusedPacketProducts(count uint64) {
	s.counterMu.RLock()
	defer s.counterMu.RUnlock()
	counterutil.Add(&s.packetsDropped, count, &s.countersSaturated)
	counterutil.Add(&s.batchQueueRefusedPacketProducts, count, &s.countersSaturated)
}

// AddSelectionRevalidationRejectedPacketProducts records terminal selection
// refusal and its legacy aggregate atomically against the snapshot barrier.
func (s *AtomicStats) AddSelectionRevalidationRejectedPacketProducts(count uint64) {
	s.counterMu.RLock()
	defer s.counterMu.RUnlock()
	counterutil.Add(&s.packetsDropped, count, &s.countersSaturated)
	counterutil.Add(&s.selectionRevalidationRejectedPacketProducts, count, &s.countersSaturated)
}

// AddQueuedBoundaryRefusedPacketProducts records a terminal queued-boundary
// refusal and its legacy aggregate within the same source snapshot barrier.
func (s *AtomicStats) AddQueuedBoundaryRefusedPacketProducts(count uint64) {
	s.counterMu.RLock()
	defer s.counterMu.RUnlock()
	counterutil.Add(&s.packetsDropped, count, &s.countersSaturated)
	counterutil.Add(&s.queuedBoundaryRefusedPacketProducts, count, &s.countersSaturated)
}

// addShutdownDiscards records concrete products abandoned on source cancellation.
// The local source also includes these products in its legacy retirement counter.
func (s *AtomicStats) addShutdownDiscards(count uint64) { s.add(&s.shutdownDiscards, count) }

// AddBatch records a received batch.
func (s *AtomicStats) AddBatch() {
	s.add(&s.batchesReceived, 1)
}

// AddIdentityInheritanceSuppressed records a fail-closed media attribution.
func (s *AtomicStats) AddIdentityInheritanceSuppressed() {
	s.add(&s.identityInheritanceSuppressed, 1)
}

// AddRTPResolution records one non-authoritative RTP ownership outcome. A
// resolved outcome needs no exceptional counter and unknown values are ignored.
func (s *AtomicStats) AddRTPResolution(status callregistry.MediaResolutionStatus) {
	switch status {
	case callregistry.MediaUnresolved:
		s.add(&s.rtpOwnershipUnresolved, 1)
	case callregistry.MediaAmbiguous:
		s.add(&s.rtpOwnershipAmbiguous, 1)
	}
}

// SetSystemMetrics updates the system metrics (CPU/RAM) from sysmetrics collector.
func (s *AtomicStats) SetSystemMetrics(m sysmetrics.Metrics) {
	s.systemMetrics.Store(m)
}

// Snapshot returns a copy of the current stats.
func (s *AtomicStats) Snapshot() Stats {
	s.counterMu.Lock()
	defer s.counterMu.Unlock()
	return s.snapshotLocked()
}

func (s *AtomicStats) snapshotLocked() Stats {
	metrics := s.systemMetrics.Load().(sysmetrics.Metrics)
	lastNano := s.lastPacketTime.Load()
	var lastTime time.Time
	if lastNano > 0 {
		lastTime = time.Unix(0, lastNano)
	}

	legacyDrops := s.packetsDropped.Load()
	shutdownDiscards := s.shutdownDiscards.Load()
	var shutdownSample *uint64
	if s.counterEpoch != "" {
		shutdownSample = &shutdownDiscards
	}
	var nativePrequeueSample *uint64
	if s.nativePrequeueRefusalsKnown {
		count := s.nativePrequeueRefusals.Load()
		nativePrequeueSample = &count
	}
	var nativeAnalysisLost *uint64
	if s.nativeAnalysisLossKnown {
		count := s.nativeAnalysisLostOriginalRecords.Load()
		nativeAnalysisLost = &count
	}
	var appFilterRejected *uint64
	if s.applicationFilterReported.Load() {
		count := s.applicationFilterRejected.Load()
		appFilterRejected = &count
	}
	var nativeSIPMetadataRefused *uint64
	if s.nativeSIPMetadataRetentionReported.Load() {
		count := s.nativeSIPMetadataRetentionRefused.Load()
		nativeSIPMetadataRefused = &count
	}
	dropped := s.sum(legacyDrops, shutdownDiscards)
	return Stats{
		CounterEpoch: s.counterEpoch, CountersSaturated: s.countersSaturated.Load(), CountersSaturatedKnown: s.counterEpoch != "",
		PacketsCaptured:                                  s.packetsCaptured.Load(),
		PacketsForwarded:                                 s.packetsForwarded.Load(),
		PacketsDropped:                                   dropped,
		RetirementDiscards:                               shutdownDiscards,
		ShutdownDiscardedPacketProducts:                  shutdownSample,
		BatchChannelDrops:                                legacyDrops,
		BatchQueueRefusedPacketProducts:                  s.batchQueueRefusedPacketProducts.Load(),
		CaptureQueueRetiredPacketProducts:                s.captureQueueRetired.Load(),
		BatchQueueRefusedPacketProductsKnown:             true,
		SelectionRevalidationRejectedPacketProducts:      s.selectionRevalidationRejectedPacketProducts.Load(),
		SelectionRevalidationRejectedPacketProductsKnown: s.counterEpoch != "",
		PrequeueBoundaryRefusedPacketProducts:            nativePrequeueSample,
		NativeAnalysisLostOriginalRecords:                nativeAnalysisLost,
		NativeSIPMetadataRetentionRefusedPacketProducts:  nativeSIPMetadataRefused,
		ApplicationFilterRejectedPacketProducts:          appFilterRejected,
		QueuedBoundaryRefusedPacketProducts:              s.queuedBoundaryRefusedPacketProducts.Load(),
		QueuedBoundaryRefusedPacketProductsKnown:         s.counterEpoch != "",
		CaptureQueueRetiredPacketProductsKnown:           s.counterEpoch != "",
		BytesReceived:                                    s.bytesReceived.Load(),
		BatchesReceived:                                  s.batchesReceived.Load(),
		IdentityInheritanceSuppressed:                    s.identityInheritanceSuppressed.Load(),
		RTPOwnershipUnresolved:                           s.rtpOwnershipUnresolved.Load(),
		RTPOwnershipAmbiguous:                            s.rtpOwnershipAmbiguous.Load(),
		LastPacketTime:                                   lastTime,
		StartTime:                                        time.Unix(0, s.startTime),
		CPUPercent:                                       metrics.CPUPercent,
		CPUCapacityCores:                                 metrics.CPUCapacityCores,
		MetricsSampleTimeNS:                              metrics.SampleTimeNS,
		MemoryRSSBytes:                                   metrics.MemoryRSSBytes,
		MemoryLimitBytes:                                 metrics.MemoryLimitBytes,
		MemoryRSSAvailable:                               metrics.MemoryRSSAvailable,
		MemoryLimitState:                                 metrics.MemoryLimitState,
	}
}

// FromProtoBatch converts a protobuf PacketBatch to the internal PacketBatch type.
func FromProtoBatch(pb *data.PacketBatch) *PacketBatch {
	b, err := FromProtoBatchE(pb)
	if err != nil {
		panic(err)
	}
	return b
}

// FromProtoBatchE converts at the gRPC boundary and reports malformed metadata.
func FromProtoBatchE(pb *data.PacketBatch) (*PacketBatch, error) {
	return fromProtoBatchE(pb, grpcadapter.FromPacketBatch)
}

// FromProtoBatchWithLiveFragmentOriginalsE verifies each physical group before
// converting it to the ordinary live source pipeline. It grants no authority.
func FromProtoBatchWithLiveFragmentOriginalsE(pb *data.PacketBatch) (*PacketBatch, error) {
	batch, err := fromProtoBatchE(pb, grpcadapter.FromPacketBatchWithLiveFragmentOriginals)
	if err != nil || batch == nil {
		return batch, err
	}
	for i, packet := range pb.GetPackets() {
		if sidecar := packet.GetLiveFragmentOriginals(); sidecar != nil {
			if batch.liveFragmentSidecars == nil {
				batch.liveFragmentSidecars = make(map[*pipeline.PacketEnvelope]*data.LiveFragmentOriginals)
			}
			batch.liveFragmentSidecars[batch.Envelopes[i]] = sidecar
		}
	}
	return batch, nil
}

func (b *PacketBatch) HasLiveTransportFragments() bool {
	return b != nil && len(b.liveFragmentSidecars) != 0
}

// FromProtoBatchWithLiveTCPOriginalsE verifies remote physical TCP SIP groups
// while keeping the ordinary synthesized packet as the processing projection.
func FromProtoBatchWithLiveTCPOriginalsE(pb *data.PacketBatch) (*PacketBatch, error) {
	return FromProtoBatchWithLiveTCPOriginalsForVersionE(pb, packetwire.LiveTCPOriginalsVersion)
}

// FromProtoBatchWithLiveTCPOriginalsForVersionE verifies physical TCP SIP groups
// under the selected profile before their admission to the local pipeline.
func FromProtoBatchWithLiveTCPOriginalsForVersionE(pb *data.PacketBatch, version uint32) (*PacketBatch, error) {
	batch, err := fromProtoBatchE(pb, func(wire *data.PacketBatch) (*pipeline.PacketBatch, error) {
		return grpcadapter.FromPacketBatchWithLiveTCPOriginalsForVersion(wire, version)
	})
	if err == nil && batch != nil {
		batch.liveTCPOriginals = packetwire.HasLiveTCPOriginals(pb)
	}
	return batch, err
}

func (b *PacketBatch) HasLiveTransportTCPOriginals() bool {
	return b != nil && b.liveTCPOriginals
}

// FromProtoBatchWithOfflineProvenanceE is an explicit internal conversion. It
// does not advertise or enable the external profile. File facts remain remote
// evidence and never establish local capture or current media authority.
func FromProtoBatchWithOfflineProvenanceE(pb *data.PacketBatch) (*PacketBatch, error) {
	return fromFileProtoBatch(pb, grpcadapter.FromPacketBatchWithOfflineProvenance)
}

// FromProtoBatchWithOfflineFragmentOriginalsE verifies the physical members
// of finite replay datagrams under an explicitly selected receiver profile.
func FromProtoBatchWithOfflineFragmentOriginalsE(pb *data.PacketBatch) (*PacketBatch, error) {
	return FromProtoBatchWithOfflineFragmentViewsE(pb, 0)
}

// FromProtoBatchWithOfflineFragmentViewsE verifies reassembly and any selected
// view recipe before handing its logical packet and physical members to sinks.
func FromProtoBatchWithOfflineFragmentViewsE(pb *data.PacketBatch, recipeVersion uint32) (*PacketBatch, error) {
	return fromFragmentProtoBatch(pb, recipeVersion, func(wire *data.PacketBatch) (*pipeline.PacketBatch, error) {
		return grpcadapter.FromPacketBatchWithOfflineFragmentViews(wire, recipeVersion)
	})
}

// FromProtoBatchWithDurableFragmentViewsE verifies physical groups while
// preserving ordinary records that were committed before groups were supported.
func FromProtoBatchWithDurableFragmentViewsE(pb *data.PacketBatch, recipeVersion uint32) (*PacketBatch, error) {
	return fromFragmentProtoBatch(pb, recipeVersion, func(wire *data.PacketBatch) (*pipeline.PacketBatch, error) {
		return grpcadapter.FromPacketBatchWithDurableFragmentViews(wire, recipeVersion)
	})
}

func fromFragmentProtoBatch(pb *data.PacketBatch, recipeVersion uint32, decode func(*data.PacketBatch) (*pipeline.PacketBatch, error)) (*PacketBatch, error) {
	batch, err := fromFileProtoBatch(pb, decode)
	if batch != nil {
		batch.FragmentOriginalsVersion = packetwire.FragmentOriginalsVersion
		batch.FragmentViewRecipeVersion = recipeVersion
	}
	return batch, err
}

// FromProtoBatchWithOfflineTCPOriginalsE verifies the physical TCP members and
// their logical SIP attribution at the selected direct finite input boundary.
func FromProtoBatchWithOfflineTCPOriginalsE(pb *data.PacketBatch) (*PacketBatch, error) {
	return fromFileProtoBatch(pb, grpcadapter.FromPacketBatchWithOfflineTCPOriginals)
}

// FromProtoBatchWithOfflineTCPOriginalsForVersionE uses the TCP profile pinned
// by authenticated direct finite best-effort registration.
func FromProtoBatchWithOfflineTCPOriginalsForVersionE(pb *data.PacketBatch, version uint32) (*PacketBatch, error) {
	return fromFileProtoBatch(pb, func(wire *data.PacketBatch) (*pipeline.PacketBatch, error) {
		return grpcadapter.FromPacketBatchWithOfflineTCPOriginalsForVersion(wire, version)
	})
}

func fromFileProtoBatch(pb *data.PacketBatch, decode func(*data.PacketBatch) (*pipeline.PacketBatch, error)) (*PacketBatch, error) {
	batch, err := fromProtoBatchE(pb, decode)
	if err != nil || batch == nil {
		return batch, err
	}
	batch.OfflineProvenanceVersion = packetwire.OfflineProvenanceVersion
	for _, envelope := range batch.Envelopes {
		if envelope.Source.PacketProvenance != nil {
			batch.HistoricalReplay = true
			break
		}
	}
	return batch, nil
}

func fromProtoBatchE(pb *data.PacketBatch, decode func(*data.PacketBatch) (*pipeline.PacketBatch, error)) (*PacketBatch, error) {
	if pb == nil {
		return nil, nil
	}
	normalized, err := decode(pb)
	if err != nil {
		return nil, fmt.Errorf("normalize gRPC packet batch: %w", err)
	}
	var stats *data.BatchStats
	if pb.Stats != nil {
		stats = proto.Clone(pb.Stats).(*data.BatchStats)
		stats.PacketQueues = packetqueuetelemetry.Clone(pb.Stats.PacketQueues)
	}

	return &PacketBatch{
		SourceID:            pb.HunterId,
		ProducerSessionID:   pb.ProducerSessionId,
		CaptureEpoch:        pb.CaptureEpoch,
		SignedCapturePolicy: append([]byte(nil), pb.SignedCapturePolicy...),
		Envelopes:           normalized.Packets,
		Sequence:            pb.Sequence,
		TimestampNs:         pb.TimestampNs,
		Stats:               stats,
	}, nil
}

// ToProtoBatch converts the internal PacketBatch to a protobuf PacketBatch.
func (b *PacketBatch) ToProtoBatch() *data.PacketBatch {
	pb, err := b.ToProtoBatchE()
	if err != nil {
		panic(err)
	}
	return pb
}

// ToProtoBatchE performs transport encoding in the gRPC adapter.
func (b *PacketBatch) ToProtoBatchE() (*data.PacketBatch, error) {
	if b == nil {
		return nil, nil
	}
	if b.OfflineProvenanceVersion != 0 {
		return nil, fmt.Errorf("encode external packet batch profile %d: %w", b.OfflineProvenanceVersion, packetwire.ErrOfflineProvenanceUnsupported)
	}
	if b.HasLiveTransportFragments() {
		return nil, packetwire.ErrLiveFragmentOriginalsUnsupported
	}
	if b.HasLiveTransportTCPOriginals() {
		return nil, packetwire.ErrLiveTCPOriginalsUnsupported
	}
	return b.toProtoBatchE(grpcadapter.ToPacketBatch)
}

// ToLiveFragmentMonitorBatchE keeps the received sidecars on an internal
// broadcast batch. Each monitor refuses unsupported groups at its final send.
// Any ordinary packets use their usual processed representation.
func (b *PacketBatch) ToLiveFragmentMonitorBatchE() (*data.PacketBatch, error) {
	if !b.HasLiveTransportFragments() {
		return nil, packetwire.ErrLiveFragmentOriginalsUnsupported
	}
	wire, err := b.toProtoBatchE(grpcadapter.ToPacketBatch)
	if err != nil {
		return nil, err
	}
	for i, envelope := range b.Envelopes {
		wire.Packets[i].LiveFragmentOriginals = b.liveFragmentSidecars[envelope]
	}
	return wire, nil
}

// ToOfflineTransportProtoBatchE preserves file facts for outputs whose peer has
// explicitly negotiated the offline provenance profile. Callers must validate
// each peer selection; ordinary ToProtoBatchE remains fail-closed.
func (b *PacketBatch) ToOfflineTransportProtoBatchE() (*data.PacketBatch, error) {
	if b == nil {
		return nil, nil
	}
	if b.OfflineProvenanceVersion != packetwire.OfflineProvenanceVersion {
		return nil, packetwire.ErrOfflineProvenanceUnsupported
	}
	if b.FragmentOriginalsVersion != 0 {
		for _, envelope := range b.Envelopes {
			if envelope != nil && envelope.FragmentOriginals != nil {
				return nil, packetwire.ErrFragmentOriginalsUnsupported
			}
		}
	}
	return b.toProtoBatchE(grpcadapter.ToPacketBatchWithOfflineProvenance)
}

// ToFragmentTransportProtoBatchE preserves verified originals for per-subscriber
// capability checks. A subscriber must refuse a frame it cannot represent.
func (b *PacketBatch) ToFragmentTransportProtoBatchE() (*data.PacketBatch, error) {
	if b == nil || b.FragmentOriginalsVersion != packetwire.FragmentOriginalsVersion || b.OfflineProvenanceVersion != packetwire.OfflineProvenanceVersion {
		return nil, packetwire.ErrFragmentOriginalsUnsupported
	}
	return b.toProtoBatchE(func(batch *pipeline.PacketBatch) (*data.PacketBatch, error) {
		// A recovered durable batch may also carry an older representative
		// record. Only real physical groups need the subscriber's capability.
		return grpcadapter.ToPacketBatchWithDurableFragmentViews(batch, b.FragmentViewRecipeVersion)
	})
}

// ToProcessingProtoBatchE projects immutable source envelopes for local processor
// consumers using the explicitly selected profile. It does not enable transport.
func (b *PacketBatch) ToProcessingProtoBatchE() (*data.PacketBatch, error) {
	if b == nil {
		return nil, nil
	}
	switch b.OfflineProvenanceVersion {
	case 0:
		if b.HasLiveTransportTCPOriginals() {
			return b.toProtoBatchE(grpcadapter.ToPacketBatchWithLogicalView)
		}
		return b.toProtoBatchE(grpcadapter.ToPacketBatch)
	case packetwire.OfflineProvenanceVersion:
		return b.toProtoBatchE(grpcadapter.ToPacketBatchWithOfflineProvenance)
	default:
		return nil, fmt.Errorf("processing packet batch profile %d: %w", b.OfflineProvenanceVersion, packetwire.ErrOfflineProvenanceUnsupported)
	}
}

func (b *PacketBatch) toProtoBatchE(encode func(*pipeline.PacketBatch) (*data.PacketBatch, error)) (*data.PacketBatch, error) {
	normalized := &pipeline.PacketBatch{
		SignedCapturePolicy: append([]byte(nil), b.SignedCapturePolicy...),
		Source:              pipeline.SourceProvenance{NodeID: b.SourceID, ProducerSessionID: b.ProducerSessionID, CaptureEpoch: b.CaptureEpoch}, Sequence: b.Sequence,
		CreatedAt: time.Unix(0, b.TimestampNs), Packets: b.Envelopes,
	}
	if b.Stats != nil {
		normalized.HasStats = true
		normalized.Stats = pipeline.BatchStats{CounterEpoch: b.Stats.CounterEpoch, CountersSaturated: b.Stats.GetCountersSaturated(), CountersSaturatedKnown: b.Stats.CountersSaturated != nil, QueueGaugesAvailable: b.Stats.GetQueueGaugesAvailable(), QueueGaugesAvailableKnown: b.Stats.QueueGaugesAvailable != nil, BufferUsageAvailable: b.Stats.GetBufferUsageAvailable(), BufferUsageAvailableKnown: b.Stats.BufferUsageAvailable != nil, TotalCaptured: b.Stats.TotalCaptured, FilteredMatched: b.Stats.FilteredMatched, Dropped: b.Stats.Dropped, BufferUsage: b.Stats.BufferUsage, CaptureBufferRegularDrops: b.Stats.CaptureBufferRegularDrops, CaptureBufferSIPDrops: b.Stats.CaptureBufferSipDrops, CaptureBufferSIPDemotions: b.Stats.CaptureBufferSipDemotions, CaptureQueueRetiredPacketProducts: b.Stats.GetCaptureQueueRetiredPacketProducts(), CaptureQueueRetiredPacketProductsKnown: b.Stats.CaptureQueueRetiredPacketProducts != nil, BatchChannelDrops: b.Stats.BatchChannelDrops, BatchQueueRefusedPacketProducts: b.Stats.GetBatchQueueRefusedPacketProducts(), BatchQueueRefusedPacketProductsKnown: b.Stats.BatchQueueRefusedPacketProducts != nil, SelectionRevalidationRejectedPacketProducts: b.Stats.GetSelectionRevalidationRejectedPacketProducts(), SelectionRevalidationRejectedPacketProductsKnown: b.Stats.SelectionRevalidationRejectedPacketProducts != nil, QueuedBoundaryRefusedPacketProducts: b.Stats.GetQueuedBoundaryRefusedPacketProducts(), QueuedBoundaryRefusedPacketProductsKnown: b.Stats.QueuedBoundaryRefusedPacketProducts != nil, BestEffortHandedOffPacketProducts: b.Stats.GetBestEffortHandedOffPacketProducts(), BestEffortHandedOffPacketProductsKnown: b.Stats.BestEffortHandedOffPacketProducts != nil, SendErrorPacketProducts: b.Stats.GetSendErrorPacketProducts(), SendErrorPacketProductsKnown: b.Stats.SendErrorPacketProducts != nil, ObservedCaptureBoundaryRefusedAttempts: b.Stats.GetObservedCaptureBoundaryRefusedAttempts(), ObservedCaptureBoundaryRefusedAttemptsKnown: b.Stats.ObservedCaptureBoundaryRefusedAttempts != nil, RetirementDiscards: b.Stats.GetRetirementDiscards(), RetirementDiscardsKnown: b.Stats.RetirementDiscards != nil, CaptureBufferRegularLen: b.Stats.CaptureBufferRegularLen, CaptureBufferRegularCapacity: b.Stats.CaptureBufferRegularCapacity, CaptureBufferSIPLen: b.Stats.CaptureBufferSipLen, CaptureBufferSIPCapacity: b.Stats.CaptureBufferSipCapacity, CaptureBufferOutputLen: b.Stats.CaptureBufferOutputLen, CaptureBufferOutputCapacity: b.Stats.CaptureBufferOutputCapacity}
		normalized.Stats.NativeOriginalConversionFailedAttempts = b.Stats.GetNativeOriginalConversionFailedAttempts()
		normalized.Stats.NativeSIPMetadataRetentionRefusedPacketProducts = b.Stats.GetNativeSipMetadataRetentionRefusedPacketProducts()
		normalized.Stats.ApplicationFilterRejectedPacketProducts = b.Stats.GetApplicationFilterRejectedPacketProducts()
		normalized.Stats.CaptureQueueDestinationRefusedPacketProducts = b.Stats.GetCaptureQueueDestinationRefusedPacketProducts()
		normalized.Stats.CaptureQueueShutdownRefusedPacketProducts = b.Stats.GetCaptureQueueShutdownRefusedPacketProducts()
		normalized.Stats.NativeOriginalConversionFailedAttemptsKnown = b.Stats.NativeOriginalConversionFailedAttempts != nil
		normalized.Stats.NativeSIPMetadataRetentionRefusedPacketProductsKnown = b.Stats.NativeSipMetadataRetentionRefusedPacketProducts != nil
		normalized.Stats.ApplicationFilterRejectedPacketProductsKnown = b.Stats.ApplicationFilterRejectedPacketProducts != nil
		normalized.Stats.CaptureQueueDestinationRefusedPacketProductsKnown = b.Stats.CaptureQueueDestinationRefusedPacketProducts != nil
		normalized.Stats.CaptureQueueShutdownRefusedPacketProductsKnown = b.Stats.CaptureQueueShutdownRefusedPacketProducts != nil
		normalized.Stats.ForwardingMetadataEncodingErrorPacketProducts = b.Stats.GetForwardingMetadataEncodingErrorPacketProducts()
		normalized.Stats.ForwardingMetadataEncodingErrorPacketProductsKnown = b.Stats.ForwardingMetadataEncodingErrorPacketProducts != nil
		normalized.Stats.NativeAnalysisLostOriginalRecords = b.Stats.GetNativeAnalysisLostOriginalRecords()
		normalized.Stats.NativeAnalysisLostOriginalRecordsKnown = b.Stats.NativeAnalysisLostOriginalRecords != nil
		normalized.Stats.PrequeueBoundaryRefusedPacketProducts = b.Stats.GetPrequeueBoundaryRefusedPacketProducts()
		normalized.Stats.PrequeueBoundaryRefusedPacketProductsKnown = b.Stats.PrequeueBoundaryRefusedPacketProducts != nil
		normalized.Stats.RawDestinationRefusedPacketProducts = b.Stats.GetRawDestinationRefusedPacketProducts()
		normalized.Stats.ShutdownDiscardedPacketProducts = b.Stats.GetShutdownDiscardedPacketProducts()
		normalized.Stats.ShutdownDiscardedPacketProductsKnown = b.Stats.ShutdownDiscardedPacketProducts != nil
		normalized.Stats.ManagerRetirementDiscardedPacketProducts = b.Stats.GetManagerRetirementDiscardedPacketProducts()
		normalized.Stats.ForwardingRepresentationRefusedPacketProducts = b.Stats.GetForwardingRepresentationRefusedPacketProducts()
		normalized.Stats.ManagerRetirementDiscardedPacketProductsKnown = b.Stats.ManagerRetirementDiscardedPacketProducts != nil
		normalized.Stats.ForwardingRepresentationRefusedPacketProductsKnown = b.Stats.ForwardingRepresentationRefusedPacketProducts != nil
		normalized.Stats.BestEffortNoStreamPacketProducts = b.Stats.GetBestEffortNoStreamPacketProducts()
		normalized.Stats.BestEffortNoStreamPacketProductsKnown = b.Stats.BestEffortNoStreamPacketProducts != nil
		normalized.Stats.BestEffortEncodingErrorPacketProducts = b.Stats.GetBestEffortEncodingErrorPacketProducts()
		normalized.Stats.BestEffortDiskWriteFailedPacketProducts = b.Stats.GetBestEffortDiskWriteFailedPacketProducts()
		normalized.Stats.BestEffortDiskCapacityRefusedPacketProducts = b.Stats.GetBestEffortDiskCapacityRefusedPacketProducts()
		normalized.Stats.DnsAnalysisLostOriginalRecords = b.Stats.GetDnsAnalysisLostOriginalRecords()
		normalized.Stats.PacketAnalysisLostOriginalRecords = b.Stats.GetPacketAnalysisLostOriginalRecords()
		normalized.Stats.BestEffortDiskReplayDiscardedPacketProducts = b.Stats.GetBestEffortDiskReplayDiscardedPacketProducts()
		normalized.Stats.ForwardingPayloadRefusedPacketProducts = b.Stats.GetForwardingPayloadRefusedPacketProducts()
		normalized.Stats.ForwardingMetadataRefusedPacketProducts = b.Stats.GetForwardingMetadataRefusedPacketProducts()
		normalized.Stats.BestEffortDiskReplayDiscardedUnknownRecords = b.Stats.GetBestEffortDiskReplayDiscardedUnknownRecords()
		normalized.Stats.BestEffortDiskShutdownDiscardedUnknownRecords = b.Stats.GetBestEffortDiskShutdownDiscardedUnknownRecords()
		normalized.Stats.BestEffortDiskRetirementDiscardedUnknownRecords = b.Stats.GetBestEffortDiskRetirementDiscardedUnknownRecords()
		normalized.Stats.BestEffortEncodingErrorPacketProductsKnown = b.Stats.BestEffortEncodingErrorPacketProducts != nil
		normalized.Stats.BestEffortDiskWriteFailedPacketProductsKnown = b.Stats.BestEffortDiskWriteFailedPacketProducts != nil
		normalized.Stats.BestEffortDiskCapacityRefusedPacketProductsKnown = b.Stats.BestEffortDiskCapacityRefusedPacketProducts != nil
		normalized.Stats.DnsAnalysisLostOriginalRecordsKnown = b.Stats.DnsAnalysisLostOriginalRecords != nil
		normalized.Stats.PacketAnalysisLostOriginalRecordsKnown = b.Stats.PacketAnalysisLostOriginalRecords != nil
		normalized.Stats.BestEffortDiskReplayDiscardedPacketProductsKnown = b.Stats.BestEffortDiskReplayDiscardedPacketProducts != nil
		normalized.Stats.ForwardingPayloadRefusedPacketProductsKnown = b.Stats.ForwardingPayloadRefusedPacketProducts != nil
		normalized.Stats.ForwardingMetadataRefusedPacketProductsKnown = b.Stats.ForwardingMetadataRefusedPacketProducts != nil
		normalized.Stats.BestEffortDiskReplayDiscardedUnknownRecordsKnown = b.Stats.BestEffortDiskReplayDiscardedUnknownRecords != nil
		normalized.Stats.BestEffortDiskShutdownDiscardedUnknownRecordsKnown = b.Stats.BestEffortDiskShutdownDiscardedUnknownRecords != nil
		normalized.Stats.BestEffortDiskRetirementDiscardedUnknownRecordsKnown = b.Stats.BestEffortDiskRetirementDiscardedUnknownRecords != nil
		normalized.Stats.SelectedPacketProducts = b.Stats.GetSelectedPacketProducts()
		normalized.Stats.RawDestinationRefusedPacketProductsKnown = b.Stats.RawDestinationRefusedPacketProducts != nil
		normalized.Stats.SelectedPacketProductsKnown = b.Stats.SelectedPacketProducts != nil
		normalized.Stats.PacketQueues = packetqueuetelemetry.FromProto(b.Stats.PacketQueues)
	}
	pb, err := encode(normalized)
	if err != nil {
		return nil, fmt.Errorf("encode gRPC packet batch: %w", err)
	}
	return pb, nil
}

func (b *PacketBatch) startHolding(products int) {
	b.holdingMu.Lock()
	begin := b.beginHolding
	b.beginHolding = nil
	finished := b.holdingFinished
	b.holdingMu.Unlock()
	if begin == nil || finished {
		return
	}
	end := begin(products)
	b.holdingMu.Lock()
	finished = b.holdingFinished
	if !finished {
		b.endHolding = end
	}
	b.holdingMu.Unlock()
	if finished && end != nil {
		end()
	}
}
func (b *PacketBatch) finishReleasedHolding() {
	b.holdingMu.Lock()
	if b.afterProcessing {
		b.holdingMu.Unlock()
		return
	}
	end := b.detachHoldingLocked()
	b.holdingMu.Unlock()
	if end != nil {
		end()
	}
}
func (b *PacketBatch) detachHoldingLocked() func() {
	if b.holdingFinished {
		return nil
	}
	b.holdingFinished = true
	end := b.endHolding
	b.endHolding = nil
	b.beginHolding = nil
	return end
}
func (b *PacketBatch) finishHolding() {
	b.holdingMu.Lock()
	end := b.detachHoldingLocked()
	b.holdingMu.Unlock()
	if end != nil {
		end()
	}
}

// Package pipeline contains protocol- and transport-neutral packet pipeline contracts.
package pipeline

import (
	"fmt"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/learnedevidence"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// SourceKind identifies the topology adapter that produced a packet.
type SourceKind uint8

const (
	SourceUnknown SourceKind = iota
	SourceLiveCapture
	SourcePCAPReplay
	SourceGRPC
)

// SourceProvenance describes where a packet was observed. Batch fields are set
// only for transports that batch packets.
type SourceProvenance struct {
	// ObservationScope is immutable local capture identity, independent of
	// transport/selection authority. Current wire adapters do not serialize it.
	ObservationTime      time.Time // Local replay admission high-water; never a wire authority.
	ObservationTimeKnown bool
	ObservationScope     observationscope.Scope
	// NativeEncapsulationScope retains only the independently checked local
	// ordered encapsulation prefix, including known-empty availability. It is
	// not a capture-source claim or external authority.
	NativeEncapsulationScope observationscope.Scope `json:"-"`
	ObservationDomain        uint32
	ObservationDomainKnown   bool
	// CapturePolicyGeneration is a local producer capability, never serialized.
	CapturePolicyGeneration uint64
	// NativeCallDomain is the immutable local VoIP routing owner, separately
	// from captured observation facts. It supplies isolation, never authority,
	// and is excluded from external encodings.
	NativeCallDomain      uint32 `json:"-"`
	NativeCallDomainKnown bool   `json:"-"`
	// OfflineRepresentation retains the checked file sidecar representation.
	// Zero means unavailable for native owners; explicit adapters accept only
	// original (1) or derived representative (2). It supplies no authority.
	OfflineRepresentation uint32
	PacketProvenance      *offline.PacketProvenance
	ArgumentIndex         uint32
	LogicalSequence       uint64
	Kind                  SourceKind
	NodeID                string
	ProducerSessionID     string
	CaptureEpoch          string
	InterfaceName         string
	InputFile             string
	// InterfaceIndex is scoped to this source: a backend interface index for
	// live capture, or an input-file interface ID for PCAP replay.
	InterfaceIndex uint32
	BatchSequence  uint64
	BatchTimestamp time.Time
}

// Stage is a named pipeline capability. It is deliberately a bit set rather
// than an open-ended collection of strings.
type Stage uint32

const (
	StageDecoded Stage = 1 << iota
	StageDefragmented
	StageDetected
	StageReassembled
	StageAnalyzed
	StageFiltered
)

// StageProvenance records operations already performed upstream.
type StageProvenance uint32

func (p StageProvenance) Has(stage Stage) bool { return uint32(p)&uint32(stage) != 0 }
func (p StageProvenance) With(stage Stage) StageProvenance {
	return StageProvenance(uint32(p) | uint32(stage))
}

// MetadataEncoding identifies a stable transport representation retained at an
// ingress boundary. Adapters own encoding/decoding; pipeline stages use Summary.
type MetadataEncoding uint8

const (
	MetadataNone MetadataEncoding = iota
	MetadataProtobuf
)

// MetadataSummary exposes routing fields without coupling the pipeline to a
// generated transport package. Payload preserves every transport metadata field.
type Metadata struct {
	Protocol, SourceIP, DestinationIP, Transport, Info string
	SourcePort, DestinationPort                        uint32
	Details                                            map[string]string
	Encoding                                           MetadataEncoding
	Payload                                            []byte
}

// TLSSessionKeys is transport-neutral key material associated with a packet.
type TLSSessionKeys struct {
	ClientRandom, ServerRandom, PreMasterSecret                   []byte
	ClientHandshakeSecret, ServerHandshakeSecret                  []byte
	ClientTrafficSecret0, ServerTrafficSecret0                    []byte
	ExporterSecret, EarlyExporterSecret, ClientEarlyTrafficSecret []byte
	TLSVersion, CipherSuite, SourcePort, DestinationPort          uint32
	SourceIP, DestinationIP                                       string
}

// PacketEnvelope is the normalized unit passed between ingress and stages.
type PacketEnvelope struct {
	// SIPRetention and ReleaseSIPResult retain local analyzer ownership through
	// the final native queue consumer; they never cross a transport boundary.
	SIPRetention     *sipretention.Lease `json:"-" yaml:"-"`
	ReleaseSIPResult func()              `json:"-" yaml:"-"`
	sipReleaseOnce   sync.Once

	// ReleaseRetainedPacket ends a native original contributor lease when its
	// final local queue consumer retires, including abandoned batch cleanup.
	ReleaseRetainedPacket func() `json:"-" yaml:"-"`
	retainedReleaseOnce   sync.Once

	// Original owns physical bytes; Data and Packet remain the verified analysis view.
	Original *packetview.OriginalRecord `json:"-" yaml:"-"`
	// FragmentOriginals retains each physical record behind a native finite
	// reassembly. Transport and analysis retain their single datagram view.
	FragmentOriginals *packetview.FragmentOriginals `json:"-" yaml:"-"`
	// NativeLiveUDPOriginals is selector-qualified local connection evidence.
	// Packet writers and transports use only FragmentOriginals.
	NativeLiveUDPOriginals *packetview.FragmentOriginals `json:"-" yaml:"-"`
	// ReceivedUDPFragments is derived locally from verified physical originals.
	ReceivedUDPFragments *capture.VerifiedUDPFragments `json:"-" yaml:"-"`
	// TCPOriginals borrows physical contributors for exact PCAP output. The result
	// lease holds them through the writer without changing the analysis view.
	TCPOriginals []*packetview.OriginalRecord `json:"-" yaml:"-"`
	// LiveTCPProvenance accompanies physical originals on the negotiated live profile.
	LiveTCPProvenance *packetview.LiveTCPProvenance `json:"-" yaml:"-"`
	// NativeLiveTCPProvenance is the local event proof installed after source
	// handoff revalidation. A retired group keeps its logical packet output.
	NativeLiveTCPProvenance       packetview.LiveTCPProvenance `json:"-" yaml:"-"`
	NativeLiveTCPOriginalsRetired bool                         `json:"-" yaml:"-"`
	// TCPOriginalOrdinals carries the physical indices for a transport group.
	TCPOriginalOrdinals []uint64 `json:"-" yaml:"-"`
	// TCPOriginalFragmentCompletions is parallel to TCPOriginals when a
	// direct capture carries IP fragments backing a TCP segment.
	TCPOriginalFragmentCompletions []packetview.TCPFragmentCompletion `json:"-" yaml:"-"`

	// CallLifecycleRejected is a trusted native or central validation verdict.
	// Raw forensic output can retain the packet independently of call ownership.
	CallLifecycleRejected bool `json:"-" yaml:"-"`
	// CallLifecycleRetired records a verified retired origin. It can
	// qualify an observation for independent signaling authorization only.
	CallLifecycleRetired bool `json:"-" yaml:"-"`
	// CallLifecycleSignalingOnly records a verified rejected retry observation.
	// It requires separate current SIP task authorization for signaling output.
	CallLifecycleSignalingOnly bool `json:"-" yaml:"-"`
	// CaptureSelectionProof owns an original legacy signed-media artifact.
	CaptureSelectionProof []byte
	// LearnedCaptureEvidence owns typed candidate references and original proofs.
	// It is mutually exclusive with CaptureSelectionProof.
	LearnedCaptureEvidence *learnedevidence.LearnedCaptureEvidence
	// CurrentCaptureAssociation validates an original local analysis association
	// before producer acceptance. Accepted observations retain value-only rule
	// evidence; later analysis expiry must not revoke already admitted records.
	CurrentCaptureAssociation func() bool
	// CurrentCaptureSelection rechecks continuing selection authority.
	// It is local-only and is never decoded from a transport metadata claim.
	CurrentCaptureSelection func() bool
	// SelectionRevalidationOpaque suppresses diagnostic classification only;
	// a local callback may fail opaque authority validation. It never grants
	// selection and is never transported or restored from packet metadata.
	SelectionRevalidationOpaque bool `json:"-" yaml:"-"`
	// LocalSelection owns original ordinary selecting lifetimes independently
	// of callback reservations. Sealing releases callbacks, never these values.
	LocalSelection *LocalSelectionProof `json:"-" yaml:"-"`
	// ReleaseCaptureSelection releases reservations retained by the local
	// selection callback. Admission transfers this responsibility to the
	// producer, including rejection. It runs once after the final selection
	// check or discard, before sealed packets leave the producer.
	ReleaseCaptureSelection   func()
	Data                      []byte
	LinkType                  layers.LinkType
	CaptureTime               time.Time
	CaptureLength             int
	OriginalLength            int
	Source                    SourceProvenance
	Stages                    StageProvenance
	MatchedFilterIDs          []string
	DirectMatchedFilterIDs    []string
	InheritedMatchedFilterIDs []string
	Metadata                  *Metadata
	TLSKeys                   *TLSSessionKeys
	RADIUS                    *radius.Observation
	// RADIUSValidationError rejects metadata claims without suppressing raw packet sinks.
	RADIUSValidationError error

	forwardingPayload              *payloadbudget.Lease
	filterAttributionCredit        *payloadbudget.MetadataCredit
	forwardingPayloadMu            sync.Mutex
	forwardingPayloadClaimed       bool
	forwardingPayloadReleased      bool
	preparedMetadataReleased       bool
	preparedMetadata               *preparedMetadata
	captureSelectionProofBorrowed  bool
	captureSelectionProofLease     *payloadbudget.Lease
	learnedCaptureEvidenceBorrowed bool
	learnedCaptureEvidenceCredit   *payloadbudget.MetadataCredit
	radiusMetadataCredit           *payloadbudget.MetadataCredit
	radiusReplayPacket             *payloadbudget.Lease
	localSelectionCredit           *payloadbudget.MetadataCredit
	localSelectionDetached         bool
	decodeOnce                     sync.Once
	selectionReleaseOnce           sync.Once
	packet                         gopacket.Packet
	// nativeAncillaryData borrows immutable producer metadata captured before
	// publication; reading it never initializes or advances a packet decoder.
	nativeAncillaryData []any
}

// SetCaptureSelectionChecks separates analysis expiry only when original owner
// tokens survive independently. Callers without that evidence retain both checks
// as continuing authority, including legacy and remote-only selection paths.
func (p *PacketEnvelope) SetCaptureSelectionChecks(association, authority func() bool) {
	owners := p.LocalSelection != nil && len(p.LocalSelection.Owners) > 0
	if owners {
		for _, owner := range p.LocalSelection.Owners {
			owners = owners && len(owner) > 0
		}
	}
	p.CurrentCaptureAssociation = association
	p.CurrentCaptureSelection = authority
	if association != nil && !owners {
		p.CurrentCaptureSelection = func() bool { return association() && (authority == nil || authority()) }
	}
}

// ReleaseLocalSelection ends process-local selection ownership. The owning
// stage must serialize this operation with callback evaluation and must not
// reuse the envelope for another admission. Release callbacks may reserve or
// release owner metadata; callers invoke them outside the packet batching lock.
// They must not initiate another producer seal or enter capture-policy mutation,
// whose boundaries can enclose this final release.
func (p *PacketEnvelope) ReleaseLocalSelection() {
	if p == nil {
		return
	}
	p.selectionReleaseOnce.Do(func() {
		release := p.ReleaseCaptureSelection
		p.CurrentCaptureAssociation = nil
		p.CurrentCaptureSelection = nil
		p.ReleaseCaptureSelection = nil
		if release != nil {
			release()
		}
	})
}

// PacketBatch preserves transport ordering provenance while keeping packets normalized.
type PacketBatch struct {
	diskSourceText      *payloadbudget.MetadataCredit
	capturePolicyLease  *payloadbudget.Lease
	SignedCapturePolicy []byte
	Source              SourceProvenance
	Sequence            uint64
	CreatedAt           time.Time
	Packets             []*PacketEnvelope
	HasStats            bool
	Stats               BatchStats
}

type BatchStats struct {
	PacketQueues                              *packetqueuetelemetry.Snapshot
	CounterEpoch                              string
	CountersSaturated, CountersSaturatedKnown bool
	TotalCaptured, FilteredMatched, Dropped   uint64
	CaptureBufferRegularDrops                 uint64
	CaptureBufferSIPDrops                     uint64
	CaptureBufferSIPDemotions                 uint64
	// BatchChannelDrops preserves the legacy aggregate of post-capture failures.
	BatchChannelDrops uint64
	// BatchQueueRefusedPacketProducts is a subset of the legacy aggregate, not
	// an additional loss stage. Known distinguishes measured zero from absence.
	BatchQueueRefusedPacketProducts      uint64
	BatchQueueRefusedPacketProductsKnown bool
	// SelectionRevalidationRejectedPacketProducts is the nonadditive subset of
	// queued products refused by captured local selection revalidation. Unknown
	// availability from an older producer must not become a measured zero.
	SelectionRevalidationRejectedPacketProducts      uint64
	SelectionRevalidationRejectedPacketProductsKnown bool
	// SendErrorPacketProducts counts packet products in failed RPC send attempts.
	// It is a nonadditive subset of the legacy post-capture drop aggregate.
	SendErrorPacketProducts      uint64
	SendErrorPacketProductsKnown bool
	// Surviving products in a best-effort batch refused before RPC because
	// its packet representation was unsupported by the negotiated peer.
	ForwardingRepresentationRefusedPacketProducts      uint64
	ForwardingRepresentationRefusedPacketProductsKnown bool
	// Products lost before a best-effort send because no stream was available
	// or the surviving batch could not be encoded, respectively.
	BestEffortNoStreamPacketProducts           uint64
	BestEffortNoStreamPacketProductsKnown      bool
	BestEffortEncodingErrorPacketProducts      uint64
	BestEffortEncodingErrorPacketProductsKnown bool
	// Terminal capacity refusals at selected packet staging.
	ForwardingPayloadRefusedPacketProducts      uint64
	ForwardingPayloadRefusedPacketProductsKnown bool
	// Separate metadata preparation may precede final selection in native sources.
	ForwardingMetadataRefusedPacketProducts      uint64
	ForwardingMetadataRefusedPacketProductsKnown bool
	// Terminal disk replay settlements carry separate units for known products
	// and records whose original product count is unknown.
	BestEffortDiskWriteFailedPacketProducts          uint64
	BestEffortDiskCapacityRefusedPacketProducts      uint64
	DnsAnalysisLostOriginalRecords                   uint64
	PacketAnalysisLostOriginalRecords                uint64
	BestEffortDiskReplayDiscardedPacketProducts      uint64
	BestEffortDiskWriteFailedPacketProductsKnown     bool
	BestEffortDiskCapacityRefusedPacketProductsKnown bool
	DnsAnalysisLostOriginalRecordsKnown              bool
	PacketAnalysisLostOriginalRecordsKnown           bool
	BestEffortDiskReplayDiscardedPacketProductsKnown bool
	BestEffortDiskReplayDiscardedUnknownRecords      uint64
	BestEffortDiskReplayDiscardedUnknownRecordsKnown bool
	// Disk shutdown and retirement count abandoned records with unknown packet
	// cardinality under the corresponding route's latched close cause.
	BestEffortDiskShutdownDiscardedUnknownRecords        uint64
	BestEffortDiskShutdownDiscardedUnknownRecordsKnown   bool
	BestEffortDiskRetirementDiscardedUnknownRecords      uint64
	BestEffortDiskRetirementDiscardedUnknownRecordsKnown bool
	// ObservedCaptureBoundaryRefusedAttempts counts refused observed-boundary
	// calls, not packet products. It is a nonadditive legacy dropped subset.
	ObservedCaptureBoundaryRefusedAttempts      uint64
	ObservedCaptureBoundaryRefusedAttemptsKnown bool
	// PrequeueBoundaryRefusedPacketProducts counts concrete envelopes refused
	// during initial validation before they can become queue-owned.
	PrequeueBoundaryRefusedPacketProducts      uint64
	PrequeueBoundaryRefusedPacketProductsKnown bool
	// QueuedBoundaryRefusedPacketProducts counts known queued envelope products
	// refused outside the classified ordinary selection-revalidation stage.
	QueuedBoundaryRefusedPacketProducts      uint64
	QueuedBoundaryRefusedPacketProductsKnown bool
	// NativeAnalysisLostOriginalRecords counts original capture records lost
	// during native analysis or its publication. It can overlap legacy losses.
	NativeAnalysisLostOriginalRecords                    uint64
	NativeAnalysisLostOriginalRecordsKnown               bool
	ForwardingMetadataEncodingErrorPacketProducts        uint64
	NativeOriginalConversionFailedAttempts               uint64
	NativeSIPMetadataRetentionRefusedPacketProducts      uint64
	ApplicationFilterRejectedPacketProducts              uint64
	CaptureQueueDestinationRefusedPacketProducts         uint64
	CaptureQueueShutdownRefusedPacketProducts            uint64
	ForwardingMetadataEncodingErrorPacketProductsKnown   bool
	NativeOriginalConversionFailedAttemptsKnown          bool
	NativeSIPMetadataRetentionRefusedPacketProductsKnown bool
	ApplicationFilterRejectedPacketProductsKnown         bool
	CaptureQueueDestinationRefusedPacketProductsKnown    bool
	CaptureQueueShutdownRefusedPacketProductsKnown       bool
	// BestEffortHandedOffPacketProducts counts successful local whole-message
	// Send products, not remote receipt/custody. Absence is not measured zero.
	ShutdownDiscardedPacketProducts               uint64
	ShutdownDiscardedPacketProductsKnown          bool
	ManagerRetirementDiscardedPacketProducts      uint64
	ManagerRetirementDiscardedPacketProductsKnown bool
	BestEffortHandedOffPacketProducts             uint64
	BestEffortHandedOffPacketProductsKnown        bool
	// RawDestinationRefusedPacketProducts counts selected products refused by
	// the reliable raw destination gate before custody admission.
	RawDestinationRefusedPacketProducts      uint64
	RawDestinationRefusedPacketProductsKnown bool
	// SelectedPacketProducts counts sealed source products before queue admission.
	SelectedPacketProducts      uint64
	SelectedPacketProductsKnown bool
	// CaptureQueueRetiredPacketProducts counts abandoned queue-owned PacketInfo
	// products before selection. It is independent of legacy drop aggregates.
	CaptureQueueRetiredPacketProducts      uint64
	CaptureQueueRetiredPacketProductsKnown bool
	RetirementDiscards                     uint64
	RetirementDiscardsKnown                bool
	BufferUsage                            uint32
	// Availability is independent of a numeric zero. Unknown preserves legacy
	// producers that did not report whether a queue owner was sampled.
	QueueGaugesAvailable, QueueGaugesAvailableKnown bool
	BufferUsageAvailable, BufferUsageAvailableKnown bool
	CaptureBufferRegularLen                         uint64
	CaptureBufferRegularCapacity                    uint64
	CaptureBufferSIPLen                             uint64
	CaptureBufferSIPCapacity                        uint64
	CaptureBufferOutputLen                          uint64
	CaptureBufferOutputCapacity                     uint64
}

// NewDecodedPacketEnvelope creates an envelope that retains an already-decoded
// packet. The packet and its data must remain immutable after this call. Keeping
// the packet avoids copying and decoding local capture records a second time.
func NewDecodedPacketEnvelope(packet gopacket.Packet, linkType layers.LinkType) *PacketEnvelope {
	e := &PacketEnvelope{}
	e.ResetDecodedPacket(packet, linkType)
	return e
}

// ResetDecodedPacket reuses an exclusively owned envelope between synchronous
// callbacks. All consumers of the previous envelope must have finished; neither
// the envelope nor its decoded packet may be used concurrently with this reset.
func (e *PacketEnvelope) ResetDecodedPacket(packet gopacket.Packet, linkType layers.LinkType) {
	*e = PacketEnvelope{LinkType: linkType}
	if packet == nil {
		return
	}

	e.Data = packet.Data()
	if metadata := packet.Metadata(); metadata != nil {
		e.nativeAncillaryData = metadata.AncillaryData
		e.CaptureTime = metadata.Timestamp
		e.CaptureLength = metadata.CaptureLength
		e.OriginalLength = metadata.Length
	}
	e.decodeOnce.Do(func() {
		e.packet = packet
	})
	e.Stages = e.Stages.With(StageDecoded)
}

// NativePacketAncillaryData borrows the immutable metadata supplied at decoded
// native ingress. Callers must not modify its slice or referents. Bare envelopes
// return nil without creating or advancing a decoder; ResetDecodedPacket clears
// the snapshot before accepting another exclusively owned observation.
func (e *PacketEnvelope) NativePacketAncillaryData() []any {
	if e == nil {
		return nil
	}
	return e.nativeAncillaryData
}

// Packet lazily decodes the captured bytes and returns the same packet thereafter.
func (e *PacketEnvelope) Packet() gopacket.Packet {
	if e == nil {
		return nil
	}
	e.decodeOnce.Do(func() {
		e.packet = gopacket.NewPacket(e.Data, e.LinkType, gopacket.NoCopy)
		interfaceIndex := int(e.Source.InterfaceIndex)
		if interfaceIndex < 0 {
			// A wire/file ID can exceed int on 32-bit hosts. Retain the
			// original scoped ID on Source without inventing a negative index.
			interfaceIndex = 0
		}
		e.packet.Metadata().CaptureInfo = gopacket.CaptureInfo{
			Timestamp:      e.CaptureTime,
			CaptureLength:  e.CaptureLength,
			Length:         e.OriginalLength,
			InterfaceIndex: interfaceIndex,
		}
		e.Stages = e.Stages.With(StageDecoded)
	})
	return e.packet
}

// Outcome distinguishes normal filtering and pressure from delivery failures.
type Outcome uint8

const (
	OutcomeAccepted Outcome = iota
	OutcomeFiltered
	OutcomeDropped
	OutcomeRetryableFailure
	OutcomePermanentFailure
	OutcomeShutdown
)

// DropReason attributes bounded-data loss.
type DropReason uint8

const (
	DropNone DropReason = iota
	DropQueueFull
	DropBufferFull
	DropRateLimited
	DropExpired
	DropShutdown
)

// Result is returned by stages and sinks. Err is set for actionable failures;
// intentionally filtered and pressure-drop outcomes need not carry an error.
type Result struct {
	Outcome    Outcome
	DropReason DropReason
	Err        error
}

// PhysicalBacking returns the immutable record storage held alongside the analysis view.
func (p *PacketEnvelope) PhysicalBacking() payloadbudget.PhysicalBacking {
	if p.FragmentOriginals != nil {
		return p.FragmentOriginals
	}
	if p.NativeLiveUDPOriginals != nil {
		return p.NativeLiveUDPOriginals
	}
	return p.Original
}

// ReserveForwardingPayload admits this envelope once to its queue owner. Parser
// owners are independent; reservation never waits while producer locks are held.
func (p *PacketEnvelope) ReserveForwardingPayload(pool *payloadbudget.Pool) error {
	return p.ReserveForwardingPayloadWithPolicy(pool, nil)
}

// ReserveForwardingPayloadWithPolicy also funds the detached policy of a new batch.
func (p *PacketEnvelope) ReserveForwardingPayloadWithPolicy(pool *payloadbudget.Pool, policy *BatchCapturePolicy) error {
	if p == nil {
		return fmt.Errorf("reserve forwarding payload: nil envelope")
	}
	p.forwardingPayloadMu.Lock()
	defer p.forwardingPayloadMu.Unlock()
	if p.forwardingPayloadClaimed || p.forwardingPayloadReleased || p.preparedMetadataReleased {
		return fmt.Errorf("packet envelope already admitted to forwarding payload owner")
	}
	if pool != nil && p.preparedMetadata != nil && p.preparedMetadata.pool != pool {
		return fmt.Errorf("packet metadata belongs to another forwarding payload owner")
	}
	evidenceBytes, err := p.captureEvidenceAdmissionBytes(0)
	if err != nil {
		return err
	}
	needed, err := policy.withBytes(evidenceBytes)
	if err != nil {
		return err
	}
	var inline [4][]byte
	lease, credit, err := pool.TryAcquireSpansWithMetadataCredit(p.AppendForwardingPayloadSpans(inline[:0]), needed)
	if err != nil {
		return err
	}
	defer credit.Close()
	evidence, err := p.prepareForwardingCaptureEvidence(credit, pool != nil)
	if err != nil {
		lease.Release()
		return err
	}
	if err := policy.detach(credit); err != nil {
		evidence.release()
		lease.Release()
		return err
	}
	p.installForwardingCaptureEvidence(evidence)
	p.forwardingPayload, p.forwardingPayloadClaimed = lease, pool != nil
	return nil
}

// ReleaseForwardingPayload ends queue ownership without affecting parser owners.
func (p *PacketEnvelope) ReleaseForwardingPayload() {
	if p == nil {
		return
	}
	p.forwardingPayloadMu.Lock()
	lease := p.forwardingPayload
	proofLease := p.captureSelectionProofLease
	p.captureSelectionProofLease = nil
	learnedCredit := p.learnedCaptureEvidenceCredit
	p.learnedCaptureEvidenceCredit = nil
	radiusCredit, radiusLease := p.radiusMetadataCredit, p.radiusReplayPacket
	p.radiusMetadataCredit, p.radiusReplayPacket = nil, nil
	filterCredit := p.filterAttributionCredit
	p.filterAttributionCredit = nil
	localCredit := p.localSelectionCredit
	p.localSelectionCredit = nil
	prepared := p.preparedMetadata
	p.preparedMetadata = nil
	p.forwardingPayloadReleased = true
	p.forwardingPayloadMu.Unlock()
	prepared.release()
	proofLease.Release()
	learnedCredit.Close()
	radiusCredit.Close()
	radiusLease.Release()
	localCredit.Close()
	filterCredit.Close()
	lease.Release()
	p.retainedReleaseOnce.Do(func() {
		if p.ReleaseRetainedPacket != nil {
			p.ReleaseRetainedPacket()
		}
		p.ReleaseRetainedPacket = nil
	})
	p.sipReleaseOnce.Do(func() {
		p.SIPRetention.Release()
		if p.ReleaseSIPResult != nil {
			p.ReleaseSIPResult()
		}
		p.ReleaseSIPResult = nil
	})
}

// ReserveForwardingPayloadCredit transfers a replay preallocation reservation.
func (p *PacketEnvelope) ReserveForwardingPayloadCredit(credit *payloadbudget.Credit) error {
	if p == nil {
		return fmt.Errorf("reserve forwarding payload: nil envelope")
	}
	p.forwardingPayloadMu.Lock()
	defer p.forwardingPayloadMu.Unlock()
	if p.forwardingPayloadClaimed || p.forwardingPayloadReleased || p.preparedMetadataReleased {
		return fmt.Errorf("packet envelope already admitted to forwarding payload owner")
	}
	if credit == nil {
		return nil
	}
	if p.preparedMetadata != nil && !credit.OwnedBy(p.preparedMetadata.pool) {
		return fmt.Errorf("packet metadata belongs to another forwarding payload owner")
	}
	var inline [4][]byte
	lease, err := credit.AcquireSpans(p.AppendForwardingPayloadSpans(inline[:0]))
	if err != nil {
		return err
	}
	var proofLease *payloadbudget.Lease
	if len(p.CaptureSelectionProof) != 0 {
		proofLease, err = credit.Acquire(nil, p.CaptureSelectionProof)
		if err != nil {
			lease.Release()
			return err
		}
	}
	learnedCredit, err := credit.TransferMetadata(p.learnedCaptureEvidenceBytes())
	if err != nil {
		proofLease.Release()
		lease.Release()
		return err
	}
	p.captureSelectionProofLease = proofLease
	p.learnedCaptureEvidenceCredit = learnedCredit
	p.forwardingPayload, p.forwardingPayloadClaimed = lease, true
	return nil
}

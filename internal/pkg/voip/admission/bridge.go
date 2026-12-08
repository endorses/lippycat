// Package admission joins validated local SIP metadata, authoritative call
// lifetimes, and optional kernel candidate admission. Output selection remains
// owned by the caller's existing SIP/VoIP pipeline.
package admission

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sip"
)

var ErrCallUnavailable = errors.New("selected local call lifetime is unavailable")
var bridgeSessions atomic.Uint64

type Registry interface {
	Call(string) (callregistry.Call, bool)
	EndpointSnapshot(string) (callregistry.EndpointObservation, bool)
	TryAssociateEndpointForLifetime(string, callregistry.Lifetime, string) bool
	TryDissociateEndpointsForLifetime(string, callregistry.Lifetime, []string) bool
	AddObserver(callregistry.LifecycleObserver)
	AddEndpointObserver(callregistry.EndpointObserver)
}

type Diagnostics interface {
	RecordSelection(mediaadmission.OwnerID, mediaadmission.DomainID, bool, bool, time.Time)
	RecordAttributedMedia(mediaadmission.OwnerID)
	RecordFinalized(mediaadmission.OwnerID)
}

type Config struct {
	// NativeCorrelation enables only the checked local registry projection.
	NativeCorrelation NativeCorrelationMode
	// AcceptSource is an explicit composition boundary for authenticated remote
	// observations. The caller must validate transport identity and observation
	// scope before invoking the bridge. Nil retains local-capture-only behavior.
	AcceptSource func(pipeline.SourceProvenance) bool
	// Now is an optional monotonic-clock source for deterministic lifecycle tests.
	Now func() time.Time
	// ProofNow ages pending SIP metadata and unmatched reliable offer/answer
	// proof. It defaults to Now, the receipt clock used for lifetime guards.
	ProofNow        func() time.Time
	RetirementGrace time.Duration
	Diagnostics     Diagnostics
	Domain          mediaadmission.DomainID
	Limits          mediaadmission.Config
	Registry        Registry
	Controller      *mediaadmission.Controller
	Metadata        *mediaadmission.MetadataStore
	OnError         func(error)
}

func (b *Bridge) now() time.Time {
	if b.cfg.Now != nil {
		return b.cfg.Now()
	}
	return time.Now()
}

func (b *Bridge) proofNow() time.Time {
	if b.cfg.ProofNow != nil {
		return b.cfg.ProofNow()
	}
	return b.now()
}

type Stats struct {
	IgnoredNonlocal      uint64
	UnkeyedMetadata      uint64
	MetadataErrors       uint64
	PromotionUnavailable uint64
	AssociationRejected  uint64
	StaleObservations    uint64
	SelectedLifetimes    int
	UnknownDerivations   int
	SDP                  sip.SDPParseStats
}

type selectedCall struct {
	quarantine            *selectedCall
	quarantineExpires     time.Time
	quarantineGeneration  uint64
	lifetimeAmbiguous     bool
	replayBlockedUntil    time.Time
	replayEvidenceMissing bool
	replayMissingCutoff   uint64
	forkAmbiguous         bool
	repairRetire          []mediaadmission.EndpointKey
	completing            bool
	retirements           map[mediaadmission.EndpointKey]time.Time
	retirementFailed      bool
	retirementFailureAt   time.Time
	derivations           map[derivationSide]*derivationState
	contextLost           bool
	unknown               bool
	known                 bool
	mediaRevision         uint64
	mediaSet              map[mediaadmission.EndpointKey]struct{}
	promote               []mediaadmission.EndpointKey
	retry                 bool
	answered              bool
	activeMedia           bool
	selectedAt            time.Time
	lifetime              callregistry.Lifetime
	owner                 mediaadmission.OwnerID
	revision              uint64
	metadataCutoff        uint64
}

type Bridge struct {
	signalingCounterEpoch                                string
	signalingCountersSaturated                           bool
	replayUnrecorded                                     uint64
	malformedRSeq, malformedRAck                         uint64
	identicalDuplicateGroups, conflictingDuplicateGroups uint64
	proofHistory                                         lifetimeProofHistory
	retrying                                             atomic.Bool
	derivationCount                                      int
	derivationBytes                                      int
	derivationEndpoints                                  int
	needsSnapshot                                        bool
	lostSelection                                        bool
	sdpParseCounters                                     sip.SDPParseCounters
	stop                                                 chan struct{}
	done                                                 chan struct{}
	mu                                                   sync.Mutex
	publicationMu                                        sync.Mutex
	cfg                                                  Config
	session                                              uint64
	nextMetadata                                         uint64
	selected                                             map[string]*selectedCall
	stats                                                Stats
	closed                                               bool
}

func New(cfg Config) (*Bridge, error) {
	if cfg.Registry == nil || cfg.Controller == nil || cfg.Metadata == nil {
		return nil, errors.New("SIP admission requires registry, controller and metadata store")
	}
	if err := cfg.Limits.Validate(); err != nil {
		return nil, err
	}
	if cfg.RetirementGrace < 0 {
		return nil, errors.New("negative endpoint retirement grace")
	}
	if cfg.NativeCorrelation > NativeCorrelationTap {
		return nil, errors.New("unsupported native correlation mode")
	}
	if cfg.NativeCorrelation != NativeCorrelationDisabled {
		cfg.Registry = &nativeRegistry{parent: cfg.Registry, mode: cfg.NativeCorrelation}
	}
	b := &Bridge{cfg: cfg, signalingCounterEpoch: rand.Text(), session: bridgeSessions.Add(1), selected: make(map[string]*selectedCall), stop: make(chan struct{}), done: make(chan struct{})}
	cfg.Registry.AddObserver(b)
	cfg.Registry.AddEndpointObserver(b)
	go b.retryLoop()
	return b, nil
}

func (b *Bridge) local(result pipeline.SIPResult) bool {
	if result.Packet != nil && b.cfg.AcceptSource != nil {
		return b.cfg.AcceptSource(result.Packet.Source)
	}
	return result.Packet != nil && result.Packet.Source.Kind == pipeline.SourceLiveCapture && b.cfg.Limits.DomainForInterface(result.Packet.Source.InterfaceName) == b.cfg.Domain
}
func (b *Bridge) report(err error) error {
	if err != nil && b.cfg.OnError != nil && !b.retrying.Load() {
		b.cfg.OnError(err)
	}
	return err
}

// ObserveValidated retains only bounded normalized metadata. It is called after
// SIP framing/security validation, before a non-selected message returns.
type validatedObservation struct {
	key        mediaadmission.DialogKey
	capturedAt int64
}

func (validatedObservation) SIPObservationReceipt() {}

func (*Bridge) ObservationReceiptBytes() uint64 { return uint64(unsafe.Sizeof(validatedObservation{})) }

// ObserveValidated retains compatibility with value observers through staging.
// Callers that may delay selection should carry the receipt returned in result
// by ObserveValidatedReceipt; staging alone cannot prove receipt after eviction.
func (b *Bridge) ObserveValidated(result pipeline.SIPResult) error {
	projected, err := b.nativeResult(result)
	if err != nil {
		return b.report(err)
	}
	return b.observeValidated(&projected)
}

func (b *Bridge) ObserveValidatedReceipt(result *pipeline.SIPResult) error {
	if result == nil {
		return errors.New("nil validated SIP observation")
	}
	projected, err := b.nativeResult(*result)
	if err != nil {
		return b.report(err)
	}
	err = b.observeValidated(&projected)
	result.ObservationReceipt = projected.ObservationReceipt
	return err
}

func (b *Bridge) observeValidated(result *pipeline.SIPResult) error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return mediaadmission.ErrClosed
	}
	if !b.local(*result) {
		b.stats.IgnoredNonlocal++
		b.mu.Unlock()
		return nil
	}
	b.countDuplicateGroupsLocked(*result)
	now := b.proofNow()
	candidates := b.cfg.Metadata.Candidates(b.cfg.Domain, b.session, result.CallID, now)
	receiptKey := b.key(*result, candidates)
	result.ObservationReceipt = validatedObservation{key: receiptKey, capturedAt: observationCapturedAt(*result)}
	// A final unsuccessful initial transaction cannot later be promoted. Existing
	// selected endpoint retirement remains the authoritative registry's policy.
	if result.ResponseCode >= 300 || (result.ResponseCode >= 200 && (result.CSeqMethod == "BYE" || result.CSeqMethod == "CANCEL")) {
		for _, record := range candidates {
			if sameTransaction(record.Key, *result) {
				b.cfg.Metadata.Delete(record.Key)
			}
		}
		b.mu.Unlock()
		return nil
	}
	// A tag-bearing response binds an earlier untagged offer to this fork. Keep
	// the original for other forks; each alias is charged to the same store bounds.
	var errs []error
	if result.ResponseCode > 100 && result.ResponseCode < 300 && result.FromTag != "" && result.ToTag != "" {
		for _, record := range candidates {
			if record.Key.ToTag != "" || !sameTransaction(record.Key, *result) {
				continue
			}
			key := record.Key
			key.ToTag = result.ToTag
			key.Generation = 0
			key = b.metadataKey(key, candidates)
			if err := b.cfg.Metadata.ObserveDerived(key, record.Endpoints, record.Complete, now); err != nil {
				b.stats.MetadataErrors++
				errs = append(errs, err)
			}
		}
	}
	if len(result.SDP) > 0 {
		if result.FromTag == "" && result.ViaBranch == "" {
			b.stats.UnkeyedMetadata++
		} else {
			parsed := sip.ParseSDPResult(string(result.SDP), b.cfg.Limits.MaxEndpointsPerOwner)
			b.sdpParseCounters.Observe(parsed)
			if err := parsed.Err(); err != nil {
				b.stats.MetadataErrors++
				errs = append(errs, err)
			}
			endpoints := make([]mediaadmission.EndpointKey, 0, len(parsed.Endpoints))
			for _, endpoint := range parsed.Endpoints {
				key, keyErr := mediaadmission.NewEndpoint(b.cfg.Domain, endpoint.Address.Addr(), endpoint.Address.Port())
				if keyErr != nil {
					errs = append(errs, keyErr)
					continue
				}
				endpoints = append(endpoints, key)
			}
			key := receiptKey
			if err := b.cfg.Metadata.ObserveDerived(key, endpoints, parsed.Complete, now); err != nil {
				b.stats.MetadataErrors++
				errs = append(errs, err)
			}

		}
	} else if result.CSeqMethod == "INVITE" || result.CSeqMethod == "UPDATE" || result.CSeqMethod == "PRACK" {
		key := receiptKey
		if err := b.cfg.Metadata.ObserveDerived(key, nil, true, now); err != nil {
			b.stats.MetadataErrors++
			errs = append(errs, err)
		}
	}
	b.mu.Unlock()
	return b.report(errors.Join(errs...))
}

func (b *Bridge) key(result pipeline.SIPResult, candidates []mediaadmission.MetadataRecord) mediaadmission.DialogKey {
	key := mediaadmission.DialogKey{Domain: b.cfg.Domain, Session: b.session, CallID: result.CallID, FromTag: result.FromTag, ToTag: result.ToTag, Branch: admissionViaBranch(result), CSeq: result.CSeqNumber, CSeqMethod: result.CSeqMethod, ResponseCode: result.ResponseCode, DescriptorOnly: len(result.SDP) == 0, CSeqValid: validRecoveryCSeq(result)}
	if (result.CSeqMethod == "INVITE" || result.CSeqMethod == "CANCEL") && result.ViaTopBranch != "" {
		key.ViaChain = result.ViaChain
	}
	if call, exists := b.cfg.Registry.Call(result.CallID); exists {
		key.LifetimeSession, key.LifetimeGeneration = call.Lifetime.Session, call.Lifetime.Generation
	}
	key.CapturedAtUnixNano = observationCapturedAt(result)
	reliable := sip.ParseReliableHeadersWithEvidence(result.Headers, result.ReliableHeaderEvidence)
	if result.ReliableHeaderEvidence == (sip.ReliableHeaderEvidence{}) {
		reliable = sip.ParseReliableHeaders(result.Headers, result.DuplicateReliableHeaders)
	}
	key.HeaderConflict = result.ReliableHeaderEvidence.Conflicts.CSeq || result.ReliableHeaderEvidence.Conflicts.RSeq || result.ReliableHeaderEvidence.Conflicts.RAck
	key.CSeqConflict = result.ReliableHeaderEvidence.Conflicts.CSeq
	key.CSeqBoundsValid, key.CSeqMaximum = result.ReliableHeaderEvidence.CSeqBoundsValid, uint64(result.ReliableHeaderEvidence.CSeqMax)
	key.ReliableResponse = reliable.ResponseValid && result.ResponseCode > 100 && result.ResponseCode < 200 && result.CSeqMethod == "INVITE"
	key.ReliableEvidence = result.Headers["rseq"] != "" || result.Headers["rack"] != "" || result.ReliableHeaderEvidence.RSeqMalformed || result.ReliableHeaderEvidence.RAckMalformed
	for _, option := range strings.Split(result.Headers["require"], ",") {
		if strings.TrimSpace(option) == "100rel" {
			key.ReliableEvidence = true
		}
	}
	key.RSeq, key.RAckValid, key.RAckRSeq, key.RAckCSeq = reliable.RSeq, reliable.RAckValid && result.ResponseCode == 0 && result.Method == "PRACK", reliable.RAckRSeq, reliable.RAckCSeq
	if len(result.SDP) != 0 && len(result.SDP) <= sip.MaxMessageSize {
		key.SDPDigest = sha256.Sum256(result.SDP)
	}
	b.stampReplayEligibilityLocked(&key)
	return b.metadataKey(key, candidates)
}

func observationCapturedAt(result pipeline.SIPResult) int64 {
	captured := result.Timestamp
	if captured.IsZero() && result.Packet != nil {
		captured = result.Packet.CaptureTime
	}
	if captured.IsZero() {
		return 0
	}
	return captured.UnixNano()
}

func (b *Bridge) metadataKey(key mediaadmission.DialogKey, candidates []mediaadmission.MetadataRecord) mediaadmission.DialogKey {
	for _, record := range candidates {
		old := record.Key
		old.Generation = 0
		compare := key
		compare.CapturedAtUnixNano = old.CapturedAtUnixNano
		if old == compare {
			return record.Key
		}
	}
	b.nextMetadata++
	key.Generation = b.nextMetadata
	return key
}

// Selection consumes the eligibility stamp made by ObserveValidated for this
// observation, rather than stamping an asynchronously selected packet afresh.
// A newly observed retransmission goes through key() first and may acquire a
// new, eligible generation after protection expires.
func (b *Bridge) selectedObservationKeyLocked(result pipeline.SIPResult, candidates []mediaadmission.MetadataRecord) mediaadmission.DialogKey {
	key := b.key(result, nil)
	if receipt, ok := result.ObservationReceipt.(validatedObservation); ok {
		expected, observed := key, receipt.key
		expected.Generation = observed.Generation
		expected.LifetimeSession, expected.LifetimeGeneration = observed.LifetimeSession, observed.LifetimeGeneration
		expected.ReplayRejected, expected.ReplayPressureGeneration = observed.ReplayRejected, observed.ReplayPressureGeneration
		expected.CapturedAtUnixNano = observed.CapturedAtUnixNano
		if expected == observed && receipt.capturedAt == observationCapturedAt(result) {
			return observed
		}
		key.ReplayReceiptMissing = true
		return key
	}
	if result.ObservationReceipt != nil {
		key.ReplayReceiptMissing = true
		return key
	}
	var matched mediaadmission.DialogKey
	for _, record := range candidates {
		old, compare := record.Key, key
		compare.Generation = old.Generation
		compare.ReplayRejected, compare.ReplayPressureGeneration = old.ReplayRejected, old.ReplayPressureGeneration
		compare.LifetimeSession, compare.LifetimeGeneration = old.LifetimeSession, old.LifetimeGeneration
		if compare == old && old.Generation > matched.Generation {
			matched = old
		}
	}
	if matched.Generation != 0 {
		return matched
	}
	if call := b.selected[result.CallID]; call != nil && !b.newMediaProofLocked(call, key) {
		// A receipt-free proof-free message may preserve independently retained
		// healthy derivation, but cannot supply a new offer/answer observation.
		return key
	}
	// Missing bounded provenance is uncertainty, never a new receipt.
	key.ReplayReceiptMissing = true
	return key
}

func admissionViaBranch(result pipeline.SIPResult) string {
	if (result.CSeqMethod == "INVITE" || result.CSeqMethod == "CANCEL") && result.ViaTopBranch != "" {
		return result.ViaTopBranch
	}
	return result.ViaBranch
}

func sameTransaction(key mediaadmission.DialogKey, result pipeline.SIPResult) bool {
	return key.CallID == result.CallID && key.FromTag == result.FromTag && key.Branch != "" && key.Branch == admissionViaBranch(result) && key.CSeq == result.CSeqNumber && key.CSeqMethod == result.CSeqMethod
}
func compatible(key mediaadmission.DialogKey, result pipeline.SIPResult) bool {
	if key.CallID != result.CallID {
		return false
	}
	if key.FromTag != "" && key.ToTag != "" && result.FromTag != "" && result.ToTag != "" {
		return (key.FromTag == result.FromTag && key.ToTag == result.ToTag) || (key.FromTag == result.ToTag && key.ToTag == result.FromTag)
	}
	// Without two established tags require exact transaction evidence, so an
	// unrelated later request cannot inherit an early offer from Call-ID alone.
	return sameTransaction(key, result) && (key.ToTag == "" || key.ToTag == result.ToTag)
}

// Selected runs after the authoritative local registry has accepted a selected
// message. Hunter adapters without a sipflow.Registry call it explicitly after
// creating/updating their tracker. It never manufactures a registry lifetime.
func (b *Bridge) Selected(result pipeline.SIPResult) error {
	projected, projectionErr := b.nativeResult(result)
	if projectionErr != nil {
		return b.report(projectionErr)
	}
	result = projected
	// Serialize endpoint publication as well as derivation updates. Otherwise a
	// delayed promotion could reinstall endpoints retired by a newer exchange.
	b.publicationMu.Lock()
	publicationLocked := true
	releasePublication := func() {
		if publicationLocked {
			publicationLocked = false
			b.publicationMu.Unlock()
		}
	}
	defer releasePublication()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return mediaadmission.ErrClosed
	}
	if !b.local(result) {
		b.stats.IgnoredNonlocal++
		b.mu.Unlock()
		return nil
	}
	call, ok := b.cfg.Registry.Call(result.CallID)
	if !ok || call.Lifetime.Session == 0 || call.Lifetime.Generation == 0 {
		b.mu.Unlock()
		return b.report(ErrCallUnavailable)
	}
	current := b.selected[result.CallID]
	var errs []error
	if current != nil && current.lifetime != call.Lifetime {
		if err := b.cfg.Controller.EndOwner(context.Background(), b.cfg.Domain, current.owner); err != nil && !errors.Is(err, mediaadmission.ErrStaleOwner) {
			errs = append(errs, err)
		}
		b.clearMetadata(result.CallID, current.metadataCutoff)
		if b.cfg.Diagnostics != nil {
			b.cfg.Diagnostics.RecordFinalized(current.owner)
		}
		delete(b.selected, result.CallID)
		errs = append(errs, b.retireLifetimeLocked(result.CallID, current))
		current = nil
	}
	if current == nil {
		owner, err := b.cfg.Controller.BeginOwner(b.cfg.Domain, b.ownerLabel(result.CallID))
		if err != nil {
			errs = append(errs, err)
			if owner.Session == 0 {
				b.lostSelection = true
				b.needsSnapshot = true
				// The bounded pending-token pool is exhausted or unavailable.
				// Controller keeps unknown desired state blocked; never retain an
				// unowned bridge entry or acknowledge this as complete recovery.
				b.mu.Unlock()
				return b.report(errors.Join(errs...))
			}
		}
		current = &selectedCall{lifetime: call.Lifetime, owner: owner, metadataCutoff: b.nextMetadata, selectedAt: b.now(), retry: err != nil}
		b.selected[result.CallID] = current

	}
	now := b.now()
	b.recoverPressureCallLocked(result.CallID, current, now)
	proofNow := b.proofNow()
	observationKey := b.selectedObservationKeyLocked(result, b.cfg.Metadata.Candidates(b.cfg.Domain, b.session, result.CallID, proofNow))
	previousDerivations := make(map[derivationSide]*derivationState, len(current.derivations))
	current.repairRetire = nil
	for side, state := range current.derivations {
		previousDerivations[side] = state
	}
	var promote []mediaadmission.EndpointKey
	var derived []mediaadmission.EndpointKey
	known := false
	for _, candidate := range b.cfg.Metadata.Candidates(b.cfg.Domain, b.session, result.CallID, proofNow) {
		if !compatible(candidate.Key, result) {
			continue
		}
		if !b.checkKeyLifetimeLocked(current, candidate.Key) {
			b.observeRejectedConflictLocked(current, candidate)
			// Keep rejected pending observations until their bounded TTL. A
			// later Selected call for the same validated response must consume
			// its receipt-time rejection, not stamp it as new after expiry.
			continue
		}
		record, found := b.cfg.Metadata.TakeRecord(candidate.Key, proofNow)
		if found {
			if !b.observeSelectedRecordLocked(current, record) {
				continue
			}
			promote = append(promote, record.Endpoints...)
			derived = append(derived, record.Endpoints...)
			known = known || !record.Key.DescriptorOnly
			current.metadataCutoff = b.nextMetadata
		}
	}
	if len(result.SDP) > 0 && result.ResponseCode < 300 {
		parsed := sip.ParseSDPResult(string(result.SDP), b.cfg.Limits.MaxEndpointsPerOwner)
		b.sdpParseCounters.Observe(parsed)
		derived = nil
		for _, endpoint := range parsed.Endpoints {
			key, err := mediaadmission.NewEndpoint(b.cfg.Domain, endpoint.Address.Addr(), endpoint.Address.Port())
			if err != nil {
				continue
			}
			derived = append(derived, key)
		}
		// Direct selected metadata is available even if pending staging was lost.
		directKey := observationKey
		if b.observeSelectedRecordLocked(current, mediaadmission.MetadataRecord{Key: directKey, Complete: parsed.Complete, Endpoints: derived}) {
			known = true
			promote = append(promote, derived...)
		}
		if err := parsed.Err(); err != nil {
			errs = append(errs, err)
		}
	} else if result.ResponseCode == 0 && result.CSeqMethod == "PRACK" {
		// A directly selected bodyless acknowledgment remains observable even
		// when pending staging was unavailable; it never supplies a media body.
		directKey := observationKey
		b.observeSelectedRecordLocked(current, mediaadmission.MetadataRecord{Key: directKey, Complete: true})
	}
	derived = uniqueEndpoints(derived, b.cfg.Limits.MaxEndpointsPerOwner+1)
	promote = uniqueEndpoints(promote, b.cfg.Limits.MaxEndpointsPerOwner+1)
	if len(derived) > b.cfg.Limits.MaxEndpointsPerOwner || len(promote) > b.cfg.Limits.MaxEndpointsPerOwner {
		current.contextLost = true
		derived = derived[:min(len(derived), b.cfg.Limits.MaxEndpointsPerOwner)]
		promote = promote[:min(len(promote), b.cfg.Limits.MaxEndpointsPerOwner)]
	}
	if len(promote) == 0 && !known {
		b.stats.PromotionUnavailable++
	}
	retireSuperseded, retirementCSeq := false, uint64(0)
	recoveryKey := observationKey
	lifetimePermitted := b.checkKeyLifetimeLocked(current, recoveryKey)
	if !lifetimePermitted {
		b.observeRejectedConflictLocked(current, mediaadmission.MetadataRecord{Key: recoveryKey, Complete: true})
	}
	if lifetimePermitted && (b.now().Before(b.proofHistory.blockedUntil) || current.quarantine != nil) && b.newMediaProofLocked(current, recoveryKey) {
		if len(result.SDP) == 0 {
			b.quarantineRecordLocked(current, mediaadmission.MetadataRecord{Key: recoveryKey, Complete: true})
		}
		if current.quarantine != nil {
			if result.ResponseCode >= 300 {
				b.rejectDerivation(current.quarantine, result)
			} else {
				b.requireRequestDerivationForResponseLocked(current.quarantine, result)
				b.acceptDerivation(current.quarantine, result)
			}
		}
		lifetimePermitted = false
	}
	if lifetimePermitted && result.ResponseCode >= 300 && !recoveryKey.HeaderConflict {
		if !b.recordLinkedInviteFailure(current, recoveryKey) {
			b.rejectDerivation(current, result)
		}
	} else if lifetimePermitted && validRecoveryCSeq(result) && !recoveryKey.HeaderConflict && result.ResponseCode > 100 && result.ResponseCode < 300 && (result.CSeqMethod == "INVITE" || result.CSeqMethod == "UPDATE") {
		if !b.recordLinkedInviteAnswer(current, recoveryKey) {
			b.requireRequestDerivation(current, result)
			retireSuperseded, retirementCSeq = b.acceptDerivation(current, result)
		}
	}
	if lifetimePermitted && !known && !current.known && (result.Method == "INVITE" || result.CSeqMethod == "INVITE") {
		// An absent/expired pending offer cannot prove a selected call has no
		// media. A later valid offer/answer or lifetime retirement supplies the
		// missing derivation; a registry snapshot alone does not.
		if result.ResponseCode == 0 {
			b.observeDerivation(current, mediaadmission.MetadataRecord{Key: observationKey, Complete: true})
		}
	}
	if lifetimePermitted && result.ResponseCode == 0 && validRecoveryCSeq(result) && !recoveryKey.HeaderConflict && (result.CSeqMethod == "INVITE" || result.CSeqMethod == "UPDATE" || result.CSeqMethod == "ACK") {
		recoveryKey = b.bindRequestKey(current, recoveryKey)
		retireSuperseded, retirementCSeq = b.finishConfirmedNegotiation(current, recoveryKey)
	}
	if result.ResponseCode >= 200 && result.ResponseCode < 300 && result.CSeqMethod == "INVITE" {
		current.answered = true
	}
	b.recoverPressureCallLocked(result.CallID, current, now)
	contextKnown, contextUnknown, mediaSet := b.derivationSummary(current)
	previousUnknown := current.unknown
	incomplete := contextUnknown
	current.unknown = contextUnknown
	if contextKnown || known {
		previousKnown := current.known
		current.known = true
		next := mediaSet
		if !sameMediaSet(current.mediaSet, next) || current.mediaRevision == 0 || !previousKnown || previousUnknown != incomplete {
			current.mediaRevision++
		}
		current.mediaSet = next
		current.activeMedia = len(next) > 0
	}
	combined := mergePromotions(current, previousDerivations, promote, b.cfg.Limits.MaxEndpointsPerOwner+1)
	if len(combined) > b.cfg.Limits.MaxEndpointsPerOwner {
		current.contextLost = true
		incomplete = true
		current.unknown = true
		combined = combined[:b.cfg.Limits.MaxEndpointsPerOwner]
	}
	current.promote = combined
	if incomplete {
		b.needsSnapshot = true
		errs = append(errs, b.cfg.Controller.MarkUnsynchronized(b.cfg.Domain, errors.New("selected media derivation incomplete")))
	}
	if incomplete {
		b.recordExpectationLocked(current, false)
	}
	if b.cfg.Diagnostics != nil {
		b.cfg.Diagnostics.RecordSelection(current.owner, b.cfg.Domain, current.answered, current.activeMedia, current.selectedAt)
	}
	if diagnostic, ok := b.cfg.Diagnostics.(interface {
		RecordSelectionLifetime(mediaadmission.OwnerID, mediaadmission.DomainID, time.Time, time.Time)
	}); ok {
		diagnostic.RecordSelectionLifetime(current.owner, b.cfg.Domain, call.Created, current.selectedAt)
	}
	lifetime := call.Lifetime
	var retire []mediaadmission.EndpointKey
	if retireSuperseded && b.cfg.Limits.Mode == mediaadmission.ModeEnforce {
		obsolete := make(map[mediaadmission.EndpointKey]struct{})
		requestSide := derivationSide{recoveryKey.FromTag, recoveryKey.ToTag, recoveryKey.FromTag, false}
		responseSide := derivationSide{recoveryKey.ToTag, recoveryKey.FromTag, recoveryKey.FromTag, false}
		answerSide := requestSide
		answerSide.prack = true
		for side, state := range previousDerivations {
			if side != requestSide && side != responseSide && side != answerSide {
				continue
			}
			for _, endpoint := range state.retirementEndpoints {
				obsolete[endpoint] = struct{}{}
			}
			for _, prior := range []*derivationState{state, state.previous} {
				if prior == nil || prior.cseq < retirementCSeq {
					continue
				}
				for _, endpoint := range prior.endpoints {
					obsolete[endpoint] = struct{}{}
				}
			}
		}
		protected := make(map[mediaadmission.EndpointKey]bool)
		for _, state := range current.derivations {
			for _, endpoint := range state.retainedEndpoints {
				protected[endpoint] = true
			}
		}
		for endpoint := range obsolete {
			if _, required := current.mediaSet[endpoint]; !required && !protected[endpoint] {
				retire = append(retire, endpoint)
			}
		}
	}
	for _, endpoint := range current.repairRetire {
		if _, required := current.mediaSet[endpoint]; !required {
			retire = append(retire, endpoint)
		}
	}
	retire = uniqueEndpoints(retire, b.cfg.Limits.MaxEndpointsPerOwner+1)
	current.repairRetire = nil
	if result.Method == "BYE" || result.Method == "CANCEL" && (!lifetimePermitted || !b.linkedInviteCancel(current, observationKey)) {
		current.completing = true
		errs = append(errs, b.releaseRetirementsLocked(current))
	}
	errs = append(errs, b.scheduleRetirementsLocked(current, retire, now))
	errs = append(errs, b.cancelRequiredRetirementsLocked(current))
	b.publishUncertaintyLocked()
	b.mu.Unlock()
	// Registry endpoint callbacks reenter this bridge, so promotion happens with
	// no bridge lock held. The registry enforces the exact captured lifetime.
	if b.cfg.RetirementGrace == 0 {
		errs = append(errs, b.expireRetirements(now))
	}
	if err := b.promoteCurrent(result.CallID, lifetime); err != nil {
		errs = append(errs, err)
	}
	// Snapshot callbacks can wait on independent lifecycle changes. Publication
	// is complete; do not hold the writer lock through snapshot confirmation.
	releasePublication()
	if snapshot, exists := b.cfg.Registry.EndpointSnapshot(result.CallID); exists && snapshot.Call.Lifetime == lifetime {
		if err := b.apply(snapshot); err != nil {
			errs = append(errs, err)
		}
	} else {
		errs = append(errs, ErrCallUnavailable)
	}
	b.mu.Lock()
	recovering := b.needsSnapshot
	if err := b.recoverLocked(); err != nil {
		errs = append(errs, err)
	} else if recovering {
		// Intermediate controller updates remain blocked by unknownDesired until
		// this complete atomic snapshot succeeds. Final confirmation supersedes
		// those transitional errors.
		errs = nil
	}
	b.mu.Unlock()
	return b.report(errors.Join(errs...))
}

func parseEndpoint(domain mediaadmission.DomainID, endpoint string) (mediaadmission.EndpointKey, error) {
	address, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		// Legacy tracker indexes concatenate IPv6 and port without brackets.
		if split := strings.LastIndexByte(endpoint, ':'); split > 0 {
			address, err = netip.ParseAddrPort("[" + endpoint[:split] + "]" + endpoint[split:])
		}
	}
	if err != nil {
		return mediaadmission.EndpointKey{}, err
	}
	return mediaadmission.NewEndpoint(domain, address.Addr(), address.Port())
}
func (b *Bridge) apply(observation callregistry.EndpointObservation) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	state := b.selected[observation.Call.CallID]
	if state == nil || state.lifetime != observation.Call.Lifetime {
		return nil
	}
	current, active := b.cfg.Registry.EndpointSnapshot(observation.Call.CallID)
	if !active || current.Call.Lifetime != observation.Call.Lifetime || observation.Revision < state.revision || current.Revision < state.revision {
		b.stats.StaleObservations++
		return nil
	}
	// Endpoint revisions are registry-wide. An unrelated call can advance the
	// sequence between callback delivery and this read without invalidating
	// this call's accepted endpoints. Publish the freshly captured exact-lifetime
	// snapshot; never discard a required update solely for global sequence drift.
	observation = current
	endpoints := make([]mediaadmission.EndpointKey, 0, len(observation.Endpoints))
	for _, endpoint := range observation.Endpoints {
		// Port-only entries remain non-authoritative diagnostics; never admit them.
		if !strings.Contains(endpoint, ":") {
			continue
		}
		key, err := parseEndpoint(b.cfg.Domain, endpoint)
		if err != nil {
			state.retry = true
			b.needsSnapshot = true
			return b.cfg.Controller.MarkUnsynchronized(b.cfg.Domain, errors.New("invalid authoritative media endpoint"))
		}
		endpoints = append(endpoints, key)
	}
	state.revision = observation.Revision
	err := b.cfg.Controller.UpdateOwner(context.Background(), b.cfg.Domain, state.owner, endpoints)
	state.retry = err != nil || len(state.promote) > 0
	b.recordExpectationLocked(state, err == nil)
	return err
}
func (b *Bridge) OnEndpointsChanged(observation callregistry.EndpointObservation) {
	b.report(b.apply(observation))
}
func (b *Bridge) OnCallStarted(call callregistry.Call) {
	b.mu.Lock()
	old := b.selected[call.CallID]
	// A delayed start notification is not evidence of a new active lifetime.
	active, ok := b.cfg.Registry.Call(call.CallID)
	if b.closed || !ok || active.Lifetime != call.Lifetime || old == nil || old.lifetime == call.Lifetime {
		b.mu.Unlock()
		return
	}
	delete(b.selected, call.CallID)
	if err := b.retireLifetimeLocked(call.CallID, old); err != nil {
		logger.Debug("Retired proof history is incomplete", "domain", b.cfg.Domain)
	}
	err := b.cfg.Controller.EndOwner(context.Background(), b.cfg.Domain, old.owner)
	b.clearMetadata(call.CallID, old.metadataCutoff)
	if b.cfg.Diagnostics != nil {
		b.cfg.Diagnostics.RecordFinalized(old.owner)
	}
	err = errors.Join(err, b.recoverLocked())
	b.publishUncertaintyLocked()
	b.mu.Unlock()
	if !errors.Is(err, mediaadmission.ErrStaleOwner) {
		b.report(err)
	}
}
func (b *Bridge) OnCallEnded(call callregistry.Call, _ callregistry.EndReason) {
	b.mu.Lock()
	old := b.selected[call.CallID]
	if b.closed || old == nil || old.lifetime != call.Lifetime {
		b.mu.Unlock()
		return
	}
	delete(b.selected, call.CallID)
	if err := b.retireLifetimeLocked(call.CallID, old); err != nil {
		logger.Debug("Retired proof history is incomplete", "domain", b.cfg.Domain)
	}
	err := b.cfg.Controller.EndOwner(context.Background(), b.cfg.Domain, old.owner)
	b.clearMetadata(call.CallID, old.metadataCutoff)
	if b.cfg.Diagnostics != nil {
		b.cfg.Diagnostics.RecordFinalized(old.owner)
	}
	err = errors.Join(err, b.recoverLocked())
	b.publishUncertaintyLocked()
	b.mu.Unlock()
	if !errors.Is(err, mediaadmission.ErrStaleOwner) {
		b.report(err)
	}
}
func (b *Bridge) Stats() Stats {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.publishUncertaintyLocked()
	stats := b.stats
	stats.SelectedLifetimes = len(b.selected)
	stats.SDP = b.sdpParseCounters.Snapshot()
	for _, state := range b.selected {
		if state.unknown || state.retirementFailed {
			stats.UnknownDerivations++
		}
	}
	return stats
}
func (b *Bridge) Close() error {
	b.mu.Lock()
	// The retry worker never invokes user callbacks. Release its lock before
	// joining so a pending retry can observe closed and exit.
	defer func() { b.mu.Unlock(); <-b.done }()
	if b.closed {
		return nil
	}
	b.closed = true
	close(b.stop)
	var errs []error
	for _, state := range b.selected {
		b.releaseDerivations(state)
		if b.cfg.Diagnostics != nil {
			b.cfg.Diagnostics.RecordFinalized(state.owner)
		}
		if err := b.cfg.Controller.EndOwner(context.Background(), b.cfg.Domain, state.owner); err != nil && !errors.Is(err, mediaadmission.ErrStaleOwner) {
			errs = append(errs, err)
		}
	}
	b.selected = make(map[string]*selectedCall)
	proofErr := b.releaseLifetimeProofLocked()
	b.publishUncertaintyLocked()
	if len(errs) > 0 {
		// Retiring one owner can remain incomplete until the other pending
		// owners are retired too. Validate the final current set once, rather
		// than treating those intermediate transitions as failed cleanup.
		if err := b.cfg.Controller.Reconcile(context.Background(), b.cfg.Domain); err != nil {
			return errors.Join(proofErr, errors.Join(append(errs, err)...))
		}
		logger.Debug("Media admission cleanup reconciled incomplete transitions", "domain", b.cfg.Domain, "transitions", len(errs))
	}
	return proofErr
}

// clearMetadata never deletes a newer observation created after this selected
// lifetime's last metadata transition, even if its completion callback is late.
// Taken records need no per-call bookkeeping: the store already removed them.
func (b *Bridge) clearMetadata(callID string, cutoff uint64) {
	for _, record := range b.cfg.Metadata.Candidates(b.cfg.Domain, b.session, callID, b.proofNow()) {
		if record.Key.Generation <= cutoff {
			b.cfg.Metadata.Delete(record.Key)
		}
	}
}

// RecordAttributedMedia is called only after the caller's authoritative exact
// endpoint resolution. A retired/reused lifetime cannot update the new owner's
// diagnostic record through a delayed callback.
func (b *Bridge) RecordAttributedMedia(callID string, lifetime callregistry.Lifetime) {
	if !b.mu.TryLock() {
		if diagnostic, ok := b.cfg.Diagnostics.(interface{ RecordMediaAttributionUnavailable() }); ok {
			diagnostic.RecordMediaAttributionUnavailable()
		} else if diagnostic, ok := b.cfg.Diagnostics.(interface{ RecordAttributionUnavailable() }); ok {
			diagnostic.RecordAttributionUnavailable()
		}
		return
	}
	defer b.mu.Unlock()
	if b.closed || b.cfg.Diagnostics == nil {
		return
	}
	state := b.selected[callID]
	if state == nil {
		return
	}
	call, ok := b.cfg.Registry.Call(callID)
	if !ok || call.Lifetime != state.lifetime || lifetime != state.lifetime {
		return
	}
	b.cfg.Diagnostics.RecordAttributedMedia(state.owner)
}

// retryLoop restores rejected eligible observations even when a dialog sends no
// further SDP. Only stable tokens are retained; the registry owns all endpoints.
func (b *Bridge) retryLoop() {
	defer close(b.done)
	ticker := time.NewTicker(b.cfg.Limits.RetryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-b.stop:
			return
		case <-ticker.C:
			if err := b.retrySelected(); err != nil {
				// Errors and effective failure policy are already in controller
				// status. Do not reenter OnError here: it may synchronously Close.
				logger.Debug("Media admission retry remains incomplete", "domain", b.cfg.Domain)
			}
		}
	}
}

func (b *Bridge) retrySelected() error {
	// A selected publication already drives reconciliation. Do not let the
	// retry worker wait behind its callbacks, which may synchronously Close.
	if !b.publicationMu.TryLock() {
		return nil
	}
	defer b.publicationMu.Unlock()
	b.retrying.Store(true)
	defer b.retrying.Store(false)
	retirementErr := b.expireRetirements(b.now())
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.expireLifetimeProofLocked(b.now())
	pending := make(map[string]callregistry.Lifetime)
	for id, state := range b.selected {
		if state.retry || len(state.promote) > 0 {
			pending[id] = state.lifetime
		}
	}
	b.mu.Unlock()
	var errs []error
	for id, lifetime := range pending {
		if err := b.promoteCurrent(id, lifetime); err != nil {
			errs = append(errs, err)
		}
		observation, ok := b.cfg.Registry.EndpointSnapshot(id)
		if !ok || observation.Call.Lifetime != lifetime {
			continue
		}
		if err := b.apply(observation); err != nil {
			errs = append(errs, err)
		}
	}
	b.mu.Lock()
	recovering := b.needsSnapshot
	if err := b.recoverLocked(); err != nil {
		errs = append(errs, err)
	} else if recovering {
		// Intermediate controller updates remain blocked by unknownDesired until
		// this complete atomic snapshot succeeds. Final confirmation supersedes
		// those transitional errors.
		errs = nil
	}
	b.mu.Unlock()
	b.mu.Lock()
	b.publishUncertaintyLocked()
	b.mu.Unlock()
	return errors.Join(retirementErr, errors.Join(errs...))
}

func uniqueEndpoints(keys []mediaadmission.EndpointKey, limit int) []mediaadmission.EndpointKey {
	set := make(map[mediaadmission.EndpointKey]bool)
	var result []mediaadmission.EndpointKey
	for _, key := range keys {
		if !set[key] && len(result) < limit {
			set[key] = true
			result = append(result, key)
		}
	}
	return result
}

func sameMediaSet(a, b map[mediaadmission.EndpointKey]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for key := range a {
		if _, ok := b[key]; !ok {
			return false
		}
	}
	return true
}

// mergePromotions preserves rejected associations independently of the latest
// SDP message. Only a complete same-side supersession or exact transaction
// rejection retires its prior requirements; other current contexts still apply.
func mergePromotions(call *selectedCall, previous map[derivationSide]*derivationState, observed []mediaadmission.EndpointKey, limit int) []mediaadmission.EndpointKey {
	retired := make(map[mediaadmission.EndpointKey]bool)
	for side, old := range previous {
		next := call.derivations[side]
		if next == nil {
			if side.prack {
				for _, key := range old.endpoints {
					retired[key] = true
				}
			}
			continue // Binding an early dialog tag does not retire its endpoints.
		}
		rejected := next.rejected && !old.rejected && next.cseq == old.cseq && next.branch == old.branch && next.method == old.method
		superseded := side.peer != "" && next.cseq > old.cseq && next.complete && next.hasSDP && !next.missing && !next.rejected
		if !rejected && !superseded {
			continue
		}
		for _, key := range old.endpoints {
			retired[key] = true
		}
		if superseded && old.previous != nil {
			for _, key := range old.previous.endpoints {
				retired[key] = true
			}
		}
	}
	keys := make([]mediaadmission.EndpointKey, 0, len(call.promote)+len(observed)+len(call.mediaSet))
	for _, key := range call.promote {
		_, required := call.mediaSet[key]
		if !retired[key] || required {
			keys = append(keys, key)
		}
	}
	keys = append(keys, observed...)
	// A rejection can restore a complete predecessor whose failed associations
	// were superseded. Reconstruct every current requirement, including these
	// restored endpoints; the registry confirms already accepted keys idempotently.
	for key := range call.mediaSet {
		keys = append(keys, key)
	}
	return uniqueEndpoints(keys, limit)
}

func (b *Bridge) promoteCurrent(id string, lifetime callregistry.Lifetime) error {
	b.mu.Lock()
	state := b.selected[id]
	if b.closed || state == nil || state.lifetime != lifetime {
		b.mu.Unlock()
		return nil
	}
	keys := append([]mediaadmission.EndpointKey(nil), state.promote...)
	b.mu.Unlock()
	var rejected []mediaadmission.EndpointKey
	for _, key := range keys {
		if !b.cfg.Registry.TryAssociateEndpointForLifetime(id, lifetime, netip.AddrPortFrom(key.Addr, key.Port).String()) {
			rejected = append(rejected, key)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	state = b.selected[id]
	call, active := b.cfg.Registry.Call(id)
	if state == nil || state.lifetime != lifetime || !active || call.Lifetime != lifetime {
		b.stats.StaleObservations++
		return nil // legitimate retirement/reuse does not open admission
	}
	// Remove only keys actually accepted by this attempt. A concurrent selected
	// update may have appended more keys while registry observers reentered us.
	accepted := make(map[mediaadmission.EndpointKey]bool)
	for _, key := range keys {
		accepted[key] = true
	}
	for _, key := range rejected {
		delete(accepted, key)
	}
	pending := state.promote[:0]
	for _, key := range state.promote {
		if !accepted[key] {
			pending = append(pending, key)
		}
	}
	state.promote = pending
	if len(rejected) > 0 {
		b.stats.AssociationRejected += uint64(len(rejected))
		state.retry = true
		b.needsSnapshot = true
		return b.cfg.Controller.MarkUnsynchronized(b.cfg.Domain, errors.New("selected media association rejected"))
	}
	return nil
}

// recoverLocked publishes the complete current eligible owner set only once all
// derivations and registry promotions are known. The registry read lock spans
// publication so concurrent lifetimes/revisions cannot supersede this snapshot.
func (b *Bridge) recoverLocked() error {
	if !b.needsSnapshot || b.closed {
		return nil
	}
	if b.now().Before(b.proofHistory.blockedUntil) {
		return errors.New("replay protection remains capacity degraded")
	}
	if b.lostSelection {
		counter, ok := b.cfg.Registry.(interface{ ActiveCallCount() int })
		if !ok || counter.ActiveCallCount() != 0 {
			return errors.New("selected owner overflow remains unresolved")
		}
		b.lostSelection = false
	}
	for _, state := range b.selected {
		if state.unknown || state.retirementFailed || len(state.promote) > 0 {
			return errors.New("selected media derivation remains incomplete")
		}
	}
	registry, ok := b.cfg.Registry.(interface {
		WithEndpointSnapshots([]string, func([]callregistry.EndpointObservation) error) error
	})
	if !ok {
		return errors.New("registry cannot confirm atomic admission snapshot")
	}
	ids := make([]string, 0, len(b.selected))
	for id := range b.selected {
		ids = append(ids, id)
	}
	return registry.WithEndpointSnapshots(ids, func(observations []callregistry.EndpointObservation) error {
		if len(observations) != len(ids) {
			return errors.New("selected lifetime retired during reconciliation")
		}
		snapshot := make([]mediaadmission.OwnerEndpoints, 0, len(observations))
		for _, observation := range observations {
			state := b.selected[observation.Call.CallID]
			if state == nil || state.lifetime != observation.Call.Lifetime {
				return ErrCallUnavailable
			}
			item := mediaadmission.OwnerEndpoints{Owner: state.owner}
			for _, endpoint := range observation.Endpoints {
				if !strings.Contains(endpoint, ":") {
					continue
				}
				key, err := parseEndpoint(b.cfg.Domain, endpoint)
				if err != nil {
					return errors.New("invalid authoritative media endpoint")
				}
				item.Endpoints = append(item.Endpoints, key)
			}
			snapshot = append(snapshot, item)
		}
		if err := b.cfg.Controller.ReplaceDesired(context.Background(), b.cfg.Domain, snapshot); err != nil {
			return err
		}
		b.needsSnapshot = false
		for _, observation := range observations {
			state := b.selected[observation.Call.CallID]
			state.retry = false
			state.revision = observation.Revision
			b.recordExpectationLocked(state, true)
		}
		return nil
	})
}

func (b *Bridge) recordExpectationLocked(state *selectedCall, synchronized bool) {
	if diagnostic, ok := b.cfg.Diagnostics.(interface {
		RecordMediaExpectation(mediaadmission.OwnerID, mediaadmission.DomainID, bool, bool, uint64, time.Time)
	}); ok {
		diagnostic.RecordMediaExpectation(state.owner, b.cfg.Domain, synchronized && state.known && !state.unknown && len(state.promote) == 0, state.activeMedia, state.mediaRevision, b.now())
	}
}

// RecordAttributedPacket supplies bounded sampled diagnostic evidence only after
// authoritative attribution to a current selected lifetime. It never authorizes output.
func (b *Bridge) RecordAttributedPacket(callID string, lifetime callregistry.Lifetime, frame []byte) {
	if diagnostic, ok := b.cfg.Diagnostics.(interface {
		ShadowFrameEligible(mediaadmission.DomainID, []byte) bool
	}); ok && !diagnostic.ShadowFrameEligible(b.cfg.Domain, frame) {
		return
	}
	if !b.mu.TryLock() {
		if diagnostic, ok := b.cfg.Diagnostics.(interface{ RecordAttributionUnavailable() }); ok {
			diagnostic.RecordAttributionUnavailable()
		}
		return
	}
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	state := b.selected[callID]
	if state == nil || state.lifetime != lifetime {
		return
	}
	call, ok := b.cfg.Registry.Call(callID)
	if !ok || call.Lifetime != lifetime {
		return
	}
	if diagnostic, ok := b.cfg.Diagnostics.(interface {
		RecordAttributedPacket(mediaadmission.OwnerID, mediaadmission.DomainID, []byte)
	}); ok {
		diagnostic.RecordAttributedPacket(state.owner, b.cfg.Domain, frame)
	}
}

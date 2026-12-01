//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/batchreport"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/downstream"
	"github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type PacketCustodyConfig struct {
	Enabled            bool                      `mapstructure:"enabled"`
	Store              packetreceipt.StoreConfig `mapstructure:"store"`
	AuthorityID        string                    `mapstructure:"authority"`
	SigningCertificate string                    `mapstructure:"signing_cert"`
	SigningKey         string                    `mapstructure:"signing_key"`
}

type packetCustody struct {
	// Current authority is deliberately volatile and bounded by accepted records.
	// Restoring retained payload never restores current capture selection.
	currentMu sync.Mutex
	current   map[currentPacketKey]bool
	consumers map[currentPacketKey]*rawConsumerOwner
	started   bool
	closing   bool
	rawReceiverCounters
	watermarks map[string]time.Time // bounded by the store's permanent session limit
	store      *packetreceipt.Store
	signer     *packetreceipt.Signer
	wake       chan struct{}
	cancel     context.CancelFunc
	wg         sync.WaitGroup
}

type currentPacketKey struct {
	source, session, epoch, destination, scope string
	sequence                                   uint64
}

func captureRecordKey(id *data.RawPacketIdentity, sequence uint64) currentPacketKey {
	return currentPacketKey{id.SourceId, id.ProducerSessionId, id.CaptureEpoch, id.DestinationId, id.AckScope, sequence}
}

func (p *Processor) initPacketCustody() error {
	config := p.config.PacketCustody
	if !config.Enabled {
		return nil
	}
	if !p.config.TLSEnabled || !p.config.TLSClientAuth {
		return errors.New("reliable raw custody requires mutual TLS")
	}
	if p.config.LIEnabled && config.Store.Protection != "encrypted" {
		return errors.New("LI raw custody requires encrypted storage")
	}
	if config.AuthorityID != config.Store.DestinationID {
		return errors.New("raw receipt authority must match the logical destination")
	}
	signer, err := packetreceipt.LoadSigner(config.AuthorityID, config.SigningCertificate, config.SigningKey)
	if err != nil {
		return err
	}
	store, err := packetreceipt.Open(config.Store)
	if err != nil {
		return err
	}
	p.packetCustody = &packetCustody{
		rawReceiverCounters: rawReceiverCounters{epoch: rand.Text()},
		store:               store, signer: signer, wake: make(chan struct{}, 1),
		watermarks: make(map[string]time.Time), current: make(map[currentPacketKey]bool),
		consumers: make(map[currentPacketKey]*rawConsumerOwner),
	}
	return nil
}

// retainedOfflineTCPVersion selects the batch's exact TCP sidecar version
// within the terminal store's committed durable capability.
func (runtime *packetCustody) retainedOfflineTCPVersion(batch *data.PacketBatch) (uint32, error) {
	version, err := packetwire.OfflineTCPOriginalsBatchVersion(batch)
	if err != nil {
		return 0, err
	}
	if version == 0 || version > runtime.store.OfflineTCPOriginalsVersion() {
		return 0, packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	return version, nil
}

// decodePending checks the store's committed durable capability before
// reconstructing the exact retained batch representation.
func (runtime *packetCustody) decodePending(batch *data.PacketBatch) (*source.PacketBatch, error) {
	if packetwire.HasLiveTCPOriginals(batch) {
		version, err := packetwire.LiveTCPOriginalsBatchVersion(batch)
		if err != nil {
			return nil, err
		}
		if version > runtime.store.LiveTCPOriginalsVersion() {
			return nil, packetwire.ErrLiveTCPOriginalsUnsupported
		}
		return source.FromProtoBatchWithLiveTCPOriginalsForVersionE(batch, version)
	}
	if packetwire.HasOfflineTCPOriginals(batch) {
		version, err := runtime.retainedOfflineTCPVersion(batch)
		if err != nil {
			return nil, err
		}
		return source.FromProtoBatchWithOfflineTCPOriginalsForVersionE(batch, version)
	}
	if packetwire.HasLiveFragmentOriginals(batch) {
		if runtime.store.LiveFragmentOriginalsVersion() != packetwire.LiveFragmentOriginalsVersion {
			return nil, packetwire.ErrLiveFragmentOriginalsUnsupported
		}
		return source.FromProtoBatchWithLiveFragmentOriginalsE(batch)
	}
	if hasWireFragmentOriginals(batch) {
		if runtime.store.FragmentOriginalsVersion() != packetwire.FragmentOriginalsVersion {
			return nil, packetwire.ErrFragmentOriginalsUnsupported
		}
		return source.FromProtoBatchWithDurableFragmentViewsE(batch, packetwire.FragmentViewRecipeVersion)
	}
	return decodeTransportBatch(batch, runtime.store.OfflineProvenanceVersion())
}

func hasWireFragmentOriginals(batch *data.PacketBatch) bool {
	for _, packet := range batch.GetPackets() {
		if packet.GetOfflineFragmentOriginals() != nil {
			return true
		}
	}
	return false
}

func hasHistoricalPacketFacts(batch *data.PacketBatch) bool {
	return hasOfflinePacketFacts(batch) || packetwire.HasLiveFragmentOriginals(batch) || packetwire.HasLiveTCPOriginals(batch)
}

func (p *Processor) supportsReliableFragmentCustody() bool {
	return !p.config.LIHandover.Enabled && !p.isLIEnabled()
}

func (p *Processor) checkReliableFragmentCustodyPolicy(batch *data.PacketBatch) error {
	if !p.supportsReliableFragmentCustody() {
		return errors.New("physical fragment groups are unavailable to LI consumers")
	}
	if len(batch.SignedCapturePolicy) != 0 {
		owner, err := filterpolicy.DecodeSignedSnapshot(batch.SignedCapturePolicy)
		if err != nil || owner.GetSnapshot().GetOwnerKind() == "li" {
			return errors.New("physical fragment groups require an ordinary capture policy")
		}
	}
	return nil
}

func (p *Processor) startPacketCustody(ctx context.Context) {
	runtime := p.packetCustody
	if runtime == nil {
		return
	}
	runtime.currentMu.Lock()
	if runtime.started || runtime.closing {
		runtime.currentMu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	runtime.cancel = cancel
	runtime.started = true
	runtime.wg.Add(1)
	runtime.currentMu.Unlock()
	go func() {
		defer runtime.wg.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for ctx.Err() == nil {
			if !p.filterProcessingBlocked() {
				if err := p.settleRawRetirements(ctx); err != nil {
					if ctx.Err() == nil {
						logger.Error("Raw custody retirement failed", "error", err)
						p.blockFilterProcessing()
					}
					return
				}
				runtime.currentMu.Lock()
				pending, err := runtime.store.Pending(1)
				current := false
				if len(pending) > 0 {
					current = runtime.current[captureRecordKey(pending[0].Identity, pending[0].Batch.Sequence)]
				}
				runtime.currentMu.Unlock()
				if err != nil {
					logger.Error("Raw custody replay fault", "error", err)
					p.blockFilterProcessing()
					return
				}
				if len(pending) > 0 {
					item := pending[0]
					if packetwire.HasLiveTCPOriginals(item.Batch) {
						if !p.supportsReliableLiveTCPIngress() {
							logger.Error("Accepted live TCP SIP originals require ordinary local custody")
							p.blockFilterProcessing()
							return
						}
						if err := checkLiveTCPIngressPolicy(item.Batch); err != nil {
							logger.Error("Accepted live TCP SIP originals cannot reach consumers", "error", err)
							p.blockFilterProcessing()
							return
						}
					}
					if packetwire.HasOfflineTCPOriginals(item.Batch) {
						if err := p.checkReliableOfflineTCPPolicy(item.Batch, packetwire.FullLinkTypeBits); err != nil {
							logger.Error("Accepted TCP SIP originals require ordinary local custody", "error", err)
							p.blockFilterProcessing()
							return
						}
					}
					if packetwire.HasLiveFragmentOriginals(item.Batch) {
						if !p.supportsReliableLiveFragmentIngress() {
							logger.Error("Accepted live physical fragments require ordinary local custody")
							p.blockFilterProcessing()
							return
						}
						if err := p.checkLiveFragmentIngressPolicy(item.Batch, packetwire.FullLinkTypeBits); err != nil {
							logger.Error("Accepted live physical fragment group cannot reach consumers", "error", err)
							p.blockFilterProcessing()
							return
						}
					}
					if hasWireFragmentOriginals(item.Batch) {
						if err := p.checkReliableFragmentCustodyPolicy(item.Batch); err != nil {
							logger.Error("Accepted physical fragment group cannot reach consumers", "error", err)
							p.blockFilterProcessing()
							return
						}
					}
					batch, err := runtime.decodePending(item.Batch)
					if err != nil {
						logger.Error("Accepted raw packet conversion failed", "error", err)
						p.blockFilterProcessing()
						return
					}
					batch.RADIUSSourceTrusted = true // verified identity/delegation was required before durable acceptance
					batch.MediaSourceTrusted = true
					owner, err := p.rawCustodyConsumer(item.Identity)
					if err != nil {
						logger.Error("Accepted raw consumer ownership failed", "error", err)
						p.blockFilterProcessing()
						return
					}
					batch.DeferredConsumerAdmission = owner.Admit
					if err := runtime.applyObservationTimes(item.Identity, item.Batch, batch, current); err != nil {
						logger.Error("Accepted raw observation clock failed", "error", err)
						p.blockFilterProcessing()
						return
					}
					if p.mediaControl != nil {
						for _, envelope := range batch.Envelopes {
							if envelope.CaptureTime.Before(p.mediaControl.started) {
								batch.HistoricalReplay = true
								break
							}
						}
					}
					var processErr error
					if batch.OfflineProvenanceVersion != 0 {
						var capture *preparedCallCapture
						capture, processErr = p.beginPreparedCallCaptureForSession(batch, item.Identity)
						if processErr == nil {
							processErr = capture.ProcessBatch(batch)
						}
					} else {
						processErr = p.processBatchChecked(batch)
					}
					if err := processErr; err != nil {
						logger.Error("Accepted raw packet processing refused", "error", err)
						p.blockFilterProcessing()
						return
					}
					if p.filterProcessingBlocked() {
						continue
					}
					digest, err := packetreceipt.BatchDigest(item.Batch)
					if err == nil {
						err = runtime.store.Processed(item.Identity, item.Batch.Sequence, digest)
					}
					if err != nil {
						logger.Error("Raw custody processing checkpoint failed", "error", err)
						p.blockFilterProcessing()
						return
					}
					runtime.currentMu.Lock()
					delete(runtime.current, captureRecordKey(item.Identity, item.Batch.Sequence))
					runtime.currentMu.Unlock()
					runtime.record(&runtime.replayed, uint64(len(item.Batch.Packets)))
					continue
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-runtime.wake:
			case <-ticker.C:
			}
		}
	}()
}

func (p *Processor) closePacketCustody() error {
	if p.packetCustody == nil {
		return nil
	}
	p.packetCustody.currentMu.Lock()
	p.packetCustody.closing = true
	if p.packetCustody.cancel != nil {
		p.packetCustody.cancel()
	}
	p.packetCustody.currentMu.Unlock()
	p.packetCustody.wg.Wait()
	return p.packetCustody.store.Close()
}

func (p *Processor) registerPacketCustody(registrar grpc.ServiceRegistrar) {
	data.RegisterReliablePacketServiceServer(registrar, p)
}

func (p *Processor) rawPacketStatus() *management.RawPacketStatus {
	status := &management.RawPacketStatus{Profile: "best_effort"}
	if p.sharedPolicy != nil {
		status.PolicyRevision = p.sharedPolicy.state.Revision()
	}
	if p.packetCustody == nil {
		return status
	}
	stats := p.packetCustody.store.Stats()
	status.Profile = "reliable"
	status.DestinationId = p.config.PacketCustody.Store.DestinationID
	status.QueuedRecords = uint64(stats.PendingRecords)
	status.QueuedBytes = stats.PendingBytes
	status.OldestAgeNs = int64(stats.OldestAge)
	p.packetCustody.publishReceiverCounters(status)
	return status
}

func (p *Processor) StreamReliablePackets(stream data.ReliablePacketService_StreamReliablePacketsServer) error {
	open, err := stream.Recv()
	if err != nil {
		return err
	}
	if open == nil || len(open.ProtoReflect().GetUnknown()) != 0 || open.CurrentCapture || open.ProtocolVersion != packetreceipt.ProtocolVersion || packetreceipt.ValidIdentity(open.Identity) != nil || open.Batch != nil || len(open.Losses) > 0 || open.LossGeneration != 0 || open.RetireSession {
		return status.Error(codes.InvalidArgument, "reliable raw stream requires version 1 identity open")
	}
	if _, err := packetwire.NormalizeLinkTypeBits(open.RawLinkTypeBits); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if _, err := packetwire.NormalizePacketViewProfile(open.PacketViewProfile); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if err := packetreceipt.ValidateSessionRetirementVersion(open.SessionRetirementVersion); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	retirementVersion := open.SessionRetirementVersion
	fragments, recipe := open.FragmentOriginalsVersion, open.FragmentViewRecipeVersion
	liveFragments := open.LiveFragmentOriginalsVersion
	tcpOriginals := open.OfflineTcpOriginalsVersion
	liveTCP := open.LiveTcpOriginalsVersion
	if tcpOriginals != 0 && (!packetwire.SupportsBestEffortOfflineTCPOriginalsVersion(tcpOriginals) || len(open.LearnedEvidenceVersions) != 0) {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	if tcpOriginals == packetwire.OfflineTCPFragmentOriginalsVersion && (fragments != 0 || recipe != 0 || liveFragments != 0 || liveTCP != 0) {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	if liveTCP != 0 && (!packetwire.SupportsBestEffortLiveTCPOriginalsVersion(liveTCP) || len(open.LearnedEvidenceVersions) != 0) {
		return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
	}
	if liveTCP == packetwire.LiveTCPFragmentOriginalsVersion && (open.OfflineProvenanceVersion != 0 ||
		fragments != 0 || recipe != 0 || liveFragments != 0 || tcpOriginals != 0) {
		return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
	}
	if err := packetwire.ValidateReliableFragmentVersions(fragments, recipe); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	id := open.Identity
	registeredBits := packetwire.LegacyLinkTypeBits
	var registeredProfile uint32
	var registeredOffline uint32
	var contract *hunter.PacketStreamContract
	var relayReceiptContract *downstream.PacketStreamContract
	ctx := stream.Context()
	if liveFragments != 0 && liveFragments != packetwire.LiveFragmentOriginalsVersion {
		return status.Error(codes.FailedPrecondition, packetwire.ErrLiveFragmentOriginalsUnsupported.Error())
	}
	if open.RelayId == "" {
		trusted := radiusStreamSourceTrusted(ctx, id.SourceId)
		if !trusted && !streamregistration.Packet.Presented(ctx) {
			return status.Error(codes.Unauthenticated, "reliable raw source must match verified client certificate")
		}
		contract, err = p.hunterManager.PinPacketOpen(ctx, id.SourceId, lossPeerFingerprint(ctx))
		if err != nil {
			return err
		}
		if !trusted {
			return status.Error(codes.Unauthenticated, "reliable raw source must match verified client certificate")
		}
		if tcpOriginals != contract.OfflineTCPOriginalsVersion() || (tcpOriginals != 0) != contract.ReliableOfflineTCPOriginals() {
			return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
		}
		if contract.LiveTCPOriginalsVersion() != liveTCP || (liveTCP != 0) != contract.ReliableLiveTCPCapture() {
			return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
		}
		registeredBits = contract.RawLinkTypeBits()
		registeredProfile = contract.PacketViewProfile()
		registeredOffline = contract.OfflineProvenanceVersion()
		if contract.LiveFragmentOriginalsVersion() != liveFragments || (liveFragments != 0) != contract.ReliableLiveFragmentCapture() {
			return status.Error(codes.FailedPrecondition, "reliable live fragment offer differs from the registered transport")
		}
		if fragments != contract.FragmentOriginalsVersion() || recipe != contract.FragmentViewRecipeVersion() {
			return status.Error(codes.FailedPrecondition, "reliable physical fragment offer differs from the registered versions")
		}
	} else {
		if !p.relayOriginAuthorized(ctx, open.RelayId, id.SourceId) {
			return status.Error(codes.PermissionDenied, "reliable raw relay origin delegation rejected")
		}
		var relayContract downstream.ForwardingContract
		relayReceiptContract, relayContract, err = p.downstreamManager.PinPacketOpen(ctx, open.RelayId, lossPeerFingerprint(ctx))
		if err != nil {
			if status.Code(err) == codes.FailedPrecondition {
				// Legacy reliable relays treated an unavailable registration as
				// a delegation refusal. Versioned stale Opens return Aborted.
				return status.Error(codes.PermissionDenied, "reliable raw relay origin delegation rejected")
			}
			return err
		}
		registeredBits = relayContract.RawLinkTypeBits
		registeredProfile = relayContract.PacketViewProfile
		registeredOffline = relayContract.OfflineProvenanceVersion
		if fragments != 0 && (id.AckScope != "central" || fragments != relayContract.FragmentOriginalsVersion || recipe != relayContract.FragmentViewRecipeVersion) {
			return status.Error(codes.FailedPrecondition, "physical fragment relay requires central scope and both registered versions")
		}
		if liveFragments != 0 && (id.AckScope != "central" || liveFragments != relayContract.LiveFragmentOriginalsVersion) {
			return status.Error(codes.FailedPrecondition, "live physical fragment relay requires central scope and an exact registered version")
		}
		if tcpOriginals != 0 && (id.AckScope != "central" || relayContract.ReliableOfflineTCPOriginalsVersion != packetwire.OfflineTCPOriginalsVersion ||
			tcpOriginals == packetwire.OfflineTCPFragmentOriginalsVersion && !relayContract.ReliableOfflineTCPOriginalsV2) {
			return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
		}
		if liveTCP != 0 && (id.AckScope != "central" || relayContract.ReliableLiveTCPOriginalsVersion != packetwire.LiveTCPOriginalsVersion ||
			liveTCP == packetwire.LiveTCPFragmentOriginalsVersion && !relayContract.ReliableLiveTCPOriginalsV2) {
			return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
		}
	}
	bits, err := packetwire.NegotiateLinkTypeBits(open.RawLinkTypeBits, registeredBits, packetwire.FullLinkTypeBits)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	profile, err := packetwire.NegotiatePacketViewProfile(open.PacketViewProfile, registeredProfile, packetwire.OriginalPacketViewProfile)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	offline, err := packetwire.NegotiateOfflineProvenanceVersion(open.OfflineProvenanceVersion, registeredOffline, packetwire.OfflineProvenanceVersion)
	if err != nil || offline != 0 && (profile != packetwire.OriginalPacketViewProfile || retirementVersion == 0) {
		return status.Error(codes.InvalidArgument, "offline provenance requires original packet view and session retirement")
	}
	if fragments != 0 && (offline != packetwire.OfflineProvenanceVersion || retirementVersion != packetreceipt.SessionRetirementVersion) {
		return status.Error(codes.InvalidArgument, "reliable physical fragment custody requires exact file provenance and session retirement")
	}
	if fragments != 0 && !p.supportsReliableFragmentCustody() {
		return status.Error(codes.FailedPrecondition, "physical fragment groups are unavailable to LI consumers")
	}
	if liveFragments != 0 && (profile != packetwire.OriginalPacketViewProfile || !streamregistration.Packet.Presented(ctx) || !p.supportsReliableLiveFragmentRoute()) {
		return status.Error(codes.FailedPrecondition, "reliable live physical fragments require a versioned custody route and original packet view")
	}
	if tcpOriginals != 0 && (offline != packetwire.OfflineProvenanceVersion || profile != packetwire.OriginalPacketViewProfile ||
		retirementVersion != packetreceipt.SessionRetirementVersion || !streamregistration.Packet.Presented(ctx)) {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	if liveTCP != 0 && (profile != packetwire.OriginalPacketViewProfile || !streamregistration.Packet.Presented(ctx) || !p.supportsReliableLiveTCPVersion(liveTCP)) {
		return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
	}
	var retired <-chan struct{}
	if contract != nil {
		retired = contract.Retired()
	} else {
		retired = relayReceiptContract.Retired()
	}
	validateGeneration := func() bool {
		if contract != nil {
			return p.hunterManager.ValidatePacketStream(id.SourceId, contract)
		}
		return p.downstreamManager.WithPacketCustodyRegistration(ctx, open.RelayId, relayReceiptContract, func() error { return nil }) == nil
	}
	// Only validated network receipts refresh their immediate registration.
	// Local custody consumers never use this observer. Relayed origin identity
	// must not mutate an unrelated direct hunter with the same source name.
	recordReceipt := func(packets uint64) error {
		if contract != nil {
			if err := p.hunterManager.RecordPacketReceipt(stream.Context(), id.SourceId, contract, packets); err != nil {
				if errors.Is(err, hunter.ErrPacketStreamRegistration) {
					return streamregistration.Packet.Retired(stream.Context(), codes.FailedPrecondition, "raw source registration replaced")
				}
				return status.FromContextError(err).Err()
			}
			return nil
		}
		if err := p.downstreamManager.RecordPacketReceipt(stream.Context(), open.RelayId, relayReceiptContract); err != nil {
			if errors.Is(err, downstream.ErrPacketStreamRegistration) {
				return streamregistration.Packet.Retired(stream.Context(), codes.FailedPrecondition, "raw relay registration replaced")
			}
			return status.FromContextError(err).Err()
		}
		return nil
	}
	recordReport := func(batch *data.PacketBatch, receivedAt time.Time, current bool, duplicate *bool) {
		if batch == nil {
			return // Loss and retirement controls are not packet batches.
		}
		replay := reportBatchReplay(current && !hasHistoricalPacketFacts(batch))
		if contract != nil {
			reportPacketBatchError(p.hunterManager.RecordPacketBatchReport(stream.Context(), id.SourceId, contract, batchreport.New(batch, management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT, id.SourceId, receivedAt, replay, duplicate), receivedAt))
			return
		}
		reportPacketBatchError(p.downstreamManager.RecordPacketBatchReport(stream.Context(), open.RelayId, relayReceiptContract, batchreport.New(batch, management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY, open.RelayId, receivedAt, replay, duplicate), receivedAt))
	}
	// Central scope traverses relays without claiming local custody. Only the
	// configured destination can sign the receipt that retires origin data.
	if id.AckScope == "central" && (p.packetCustody == nil || p.config.PacketCustody.Store.DestinationID != id.DestinationId) {
		if tcpOriginals != 0 && (!p.supportsReliableOfflineTCPPacketRelay() || !p.upstreamManager.SupportsReliableOfflineTCPOriginalsVersion(tcpOriginals)) {
			return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
		}
		if liveTCP != 0 && (!p.supportsLiveFragmentPacketRelay() || !p.upstreamManager.SupportsReliableLiveTCPOriginalsVersion(liveTCP)) {
			return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
		}
		return p.proxyReliablePackets(stream, open, validateGeneration, recordReceipt, recordReport, retired, bits, profile, offline)
	}
	if p.packetCustody == nil || p.config.PacketCustody.Store.DestinationID != id.DestinationId {
		return status.Error(codes.FailedPrecondition, "requested durable raw destination unavailable")
	}
	if p.upstreamManager != nil && p.upstreamManager.Configured() {
		return status.Error(codes.FailedPrecondition, "receiver custody with an external upstream requires retained upstream delivery; use central scope")
	}
	if liveFragments != 0 && !p.supportsReliableLiveFragmentIngress() {
		return status.Error(codes.FailedPrecondition, "reliable live physical fragments require ordinary local custody at the requested destination")
	}
	if tcpOriginals != 0 && !p.supportsReliableOfflineTCPOriginals() {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	if liveTCP != 0 && !p.supportsReliableLiveTCPIngress() {
		return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
	}
	// Local commits hold the immediate registration across the store write.
	// Receive, send and retirement polling waits run outside this guard.
	withRegistration := func(fn func() error) error {
		var err error
		if contract != nil {
			err = p.hunterManager.WithPacketStreamRegistration(stream.Context(), id.SourceId, contract, fn)
		} else {
			err = p.downstreamManager.WithPacketCustodyRegistration(stream.Context(), open.RelayId, relayReceiptContract, fn)
		}
		if errors.Is(err, hunter.ErrPacketStreamRegistration) || errors.Is(err, downstream.ErrPacketStreamRegistration) {
			return streamregistration.Packet.Retired(ctx, codes.FailedPrecondition, "raw source registration replaced")
		}
		return rawDestinationRegistrationError(err)
	}
	var learnedEvidenceVersions []uint32
	if liveFragments == 0 && tcpOriginals == 0 && liveTCP == 0 {
		learnedEvidenceVersions = p.acceptLearnedEvidenceVersions(open.LearnedEvidenceVersions)
	}
	ready := &data.RawPacketReceipt{Identity: proto.Clone(id).(*data.RawPacketIdentity)}
	if tcpOriginals == packetwire.OfflineTCPFragmentOriginalsVersion {
		ready.OfflineTcpOriginalsVersion = tcpOriginals
	}
	if liveTCP == packetwire.LiveTCPFragmentOriginalsVersion {
		ready.LiveTcpOriginalsVersion = liveTCP
	}
	if err := p.packetCustody.withRegistration(stream.Context(), withRegistration, func() error {
		if liveTCP != 0 {
			if err := p.packetCustody.store.PrepareLiveTCPOriginals(liveTCP); err != nil {
				return status.Error(codes.FailedPrecondition, "prepare reliable live TCP SIP original custody format failed")
			}
		}
		if liveFragments != 0 {
			if err := p.packetCustody.store.PrepareLiveFragmentOriginals(liveFragments); err != nil {
				return status.Error(codes.FailedPrecondition, "prepare live physical fragment custody format failed")
			}
		}
		if tcpOriginals != 0 {
			if err := p.packetCustody.store.PrepareOfflineTCPOriginals(tcpOriginals); err != nil {
				return status.Error(codes.FailedPrecondition, "prepare reliable TCP SIP original custody format failed")
			}
		}
		if fragments != 0 {
			if err := p.packetCustody.store.PrepareFragmentOriginals(fragments); err != nil {
				return status.Error(codes.FailedPrecondition, "prepare physical fragment custody format failed")
			}
		} else if offline != 0 && tcpOriginals == 0 {
			if err := p.packetCustody.store.PrepareOfflineProvenance(offline); err != nil {
				return status.Error(codes.FailedPrecondition, "prepare offline custody format failed")
			}
		}
		if err := p.packetCustody.signer.Sign(ready); err != nil {
			return status.Error(codes.Internal, "raw receipt signing unavailable")
		}
		return nil
	}); err != nil {
		return err
	}
	if err := confirmPacketStream(stream); err != nil {
		return err
	}
	recv, send, stop := packetStreamIO(ctx, retired, stream)
	defer stop()
	if err := send(&data.ReliablePacketControl{ProtocolVersion: 1, Identity: id, Receipt: ready, SessionRetirementVersion: retirementVersion, RawLinkTypeBits: packetwire.WireLinkTypeSelection(open.RawLinkTypeBits, bits), PacketViewProfile: profile, OfflineProvenanceVersion: offline, FragmentOriginalsVersion: fragments, FragmentViewRecipeVersion: recipe, LiveFragmentOriginalsVersion: liveFragments, OfflineTcpOriginalsVersion: tcpOriginals, LiveTcpOriginalsVersion: liveTCP, LearnedEvidenceVersions: learnedEvidenceVersions, Control: &data.StreamControl{FlowControl: p.flowController.Determine()}}); err != nil {
		return err
	}
	for {
		message, err := recv()
		receivedAt := time.Now()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if message == nil || len(message.ProtoReflect().GetUnknown()) != 0 || message.ProtocolVersion != 1 || !proto.Equal(message.Identity, id) || message.RelayId != open.RelayId || message.RawLinkTypeBits != 0 || message.PacketViewProfile != 0 || message.OfflineProvenanceVersion != 0 || message.SessionRetirementVersion != 0 || message.FragmentOriginalsVersion != 0 || message.FragmentViewRecipeVersion != 0 || message.LiveFragmentOriginalsVersion != 0 || message.OfflineTcpOriginalsVersion != 0 || message.LiveTcpOriginalsVersion != 0 {
			return status.Error(codes.InvalidArgument, "reliable raw stream contract changed")
		}
		if liveFragments != 0 && len(message.LearnedEvidenceVersions) != 0 {
			return status.Error(codes.InvalidArgument, "learned evidence cannot be negotiated on a reliable live fragment stream")
		}
		if (tcpOriginals != 0 || liveTCP != 0) && (len(message.LearnedEvidenceVersions) != 0 || len(message.Batch.GetLearnedEvidenceVersions()) != 0) {
			return status.Error(codes.InvalidArgument, "learned evidence cannot be negotiated on a reliable TCP SIP original stream")
		}
		if !validateGeneration() {
			return streamregistration.Packet.Retired(stream.Context(), codes.FailedPrecondition, "raw source registration replaced")
		}
		if open.RelayId != "" && !p.relayOriginAuthorized(stream.Context(), open.RelayId, id.SourceId) {
			return status.Error(codes.PermissionDenied, "raw origin delegation revoked")
		}
		if p.filterProcessingBlocked() {
			return status.Error(codes.Unavailable, "raw policy not ready")
		}
		if message.Batch != nil {
			if tcpOriginals == packetwire.OfflineTCPFragmentOriginalsVersion && message.CurrentCapture {
				return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
			}
			if err := packetwire.ValidateBatchLinkTypes(message.Batch, bits); err != nil {
				return status.Error(codes.FailedPrecondition, err.Error())
			}
			switch {
			case packetwire.HasLiveTCPOriginals(message.Batch):
				if liveTCP == 0 || message.CurrentCapture || !p.supportsReliableLiveTCPIngress() {
					return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
				}
				if err := verifyReliableLiveTCPBatch(message.Batch, offline, fragments, liveFragments, tcpOriginals, liveTCP); err != nil {
					return err
				}
			case packetwire.HasOfflineTCPOriginals(message.Batch):
				if tcpOriginals == 0 || message.CurrentCapture {
					return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
				}
				if err := p.verifyReliableOfflineTCPBatch(message.Batch, bits, tcpOriginals); err != nil {
					return err
				}
			case packetwire.HasLiveFragmentOriginals(message.Batch):
				if liveFragments == 0 || message.CurrentCapture || !p.supportsReliableLiveFragmentIngress() {
					return status.Error(codes.FailedPrecondition, "live physical fragments require negotiated historical durable custody")
				}
				if _, err := p.decodeLiveFragmentIngress(message.Batch, bits); err != nil {
					return err
				}
			default:
				if liveTCP == packetwire.LiveTCPFragmentOriginalsVersion {
					if err := packetwire.ValidateDurableLiveTCPBatch(message.Batch, liveTCP); err != nil {
						return status.Error(codes.FailedPrecondition, err.Error())
					}
				}
				if err := p.validateReliableCustodyBatch(message.Batch, profile, offline, fragments, recipe, learnedEvidenceVersions); err != nil {
					return err
				}
			}
		}
		receipt, duplicate, err := p.acceptRawCustody(stream.Context(), message, withRegistration)
		retirementPending := errors.Is(err, packetreceipt.ErrRetirementPending)
		if retirementPending {
			p.packetCustody.notify()
			// The durable seal is the accepted network control. Its eventual
			// settlement is local work and must not create a newer contact time.
			if err := recordReceipt(0); err != nil {
				return err
			}
			receipt, err = p.waitRawRetirement(stream.Context(), message, withRegistration)
			if err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if duplicate && message.Batch != nil {
			p.packetCustody.record(&p.packetCustody.duplicates, uint64(len(message.Batch.Packets)))
		}
		// Committed custody remains the receiver's work even if the network
		// registration retires before receipt telemetry can be published.
		p.packetCustody.notify()
		var received uint64
		if !duplicate && message.Batch != nil {
			received = uint64(len(message.Batch.Packets))
		}
		if !retirementPending {
			if err := recordReceipt(received); err != nil {
				return err
			}
		}
		recordReport(message.Batch, receivedAt, message.CurrentCapture, &duplicate)
		if receipt.Retired && retirementVersion != 0 {
			// A retained tombstone may have been written by a legacy receiver. Never
			// upgrade its guarantee without joining this receiver's configured outputs.
			if duplicate {
				if err := p.flushRawCustodyOutputs(stream.Context()); err != nil {
					return status.Errorf(codes.FailedPrecondition, "flush retained raw retirement: %v", err)
				}
			}
			receipt.SessionRetirementVersion = retirementVersion
		}
		if err := p.packetCustody.withRegistration(stream.Context(), withRegistration, func() error {
			if err := p.packetCustody.signer.Sign(receipt); err != nil {
				return status.Error(codes.Internal, "raw receipt signing unavailable")
			}
			return nil
		}); err != nil {
			return err
		}
		if err := send(&data.ReliablePacketControl{ProtocolVersion: 1, Identity: id, Receipt: receipt, Control: &data.StreamControl{AckSequence: receipt.Sequence, FlowControl: p.flowController.Determine()}}); err != nil {
			return err
		}
	}
}

// Serialize custody changes with shutdown and current-capture publication. After
// waiting for the store, check cancellation again before starting a transaction.
func (runtime *packetCustody) withRegistration(ctx context.Context, pin func(func() error) error, fn func() error) error {
	return pin(func() error {
		runtime.currentMu.Lock()
		defer runtime.currentMu.Unlock()
		if err := ctx.Err(); err != nil {
			return status.FromContextError(err).Err()
		}
		if runtime.closing {
			return status.Error(codes.Unavailable, "raw destination is closing")
		}
		return fn()
	})
}

func (p *Processor) validateReliableCustodyBatch(batch *data.PacketBatch, view, offline, fragments, recipe uint32, learnedEvidenceVersions []uint32) error {
	grouped := hasWireFragmentOriginals(batch)
	if grouped {
		if err := p.verifyReliableFragmentBatch(batch, fragments, recipe); err != nil {
			return err
		}
	} else if err := packetwire.ValidateBatchRepresentations(batch, view, offline); err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	if err := learnedwire.ValidateBatchEvidence(batch, p.acceptLearnedEvidenceVersions(learnedEvidenceVersions)); err != nil {
		return status.Errorf(codes.FailedPrecondition, "reliable evidence contract: %v", err)
	}
	if err := p.validateLICapturePolicy(batch); err != nil {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	if !grouped {
		if _, err := decodeTransportBatch(batch, offline); err != nil {
			return status.Error(codes.InvalidArgument, "invalid raw packet batch")
		}
	}
	return nil
}

func (p *Processor) verifyReliableFragmentBatch(batch *data.PacketBatch, fragments, recipe uint32) error {
	if fragments != packetwire.FragmentOriginalsVersion {
		return status.Error(codes.FailedPrecondition, packetwire.ErrFragmentOriginalsUnsupported.Error())
	}
	if err := p.checkReliableFragmentCustodyPolicy(batch); err != nil {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	if _, err := source.FromProtoBatchWithDurableFragmentViewsE(batch, recipe); err != nil {
		return status.Error(codes.InvalidArgument, "invalid raw physical fragment group")
	}
	return nil
}

func (p *Processor) acceptRawCustody(ctx context.Context, message *data.ReliablePacketMessage, pin func(func() error) error) (*data.RawPacketReceipt, bool, error) {
	runtime := p.packetCustody
	var receipt *data.RawPacketReceipt
	var duplicate bool
	err := runtime.withRegistration(ctx, pin, func() error {
		var err error
		receipt, duplicate, err = runtime.store.Accept(message)
		if err != nil {
			if errors.Is(err, packetreceipt.ErrRetirementPending) {
				return err
			}
			return status.Errorf(codes.FailedPrecondition, "raw custody rejected: %v", err)
		}
		if !duplicate && message.Batch != nil {
			runtime.record(&runtime.committed, uint64(len(message.Batch.Packets)))
			if message.CurrentCapture && !hasHistoricalPacketFacts(message.Batch) && len(runtime.current) < p.config.PacketCustody.Store.MaxRecords {
				runtime.current[captureRecordKey(message.Identity, message.Batch.Sequence)] = true
			}
		}
		return nil
	})
	return receipt, duplicate, err
}

func (p *Processor) proxyReliablePackets(stream data.ReliablePacketService_StreamReliablePacketsServer, open *data.ReliablePacketMessage, validateGeneration func() bool, recordReceipt func(uint64) error, recordReport func(*data.PacketBatch, time.Time, bool, *bool), retired <-chan struct{}, bits, profile, offline uint32) error {
	if p.upstreamManager == nil {
		return status.Error(codes.FailedPrecondition, "central receipt route unavailable")
	}
	downstreamCtx := stream.Context()
	ctx, cancel := context.WithCancel(downstreamCtx)
	defer cancel()
	upstream, err := p.upstreamManager.OpenReliablePacketStream(ctx)
	if err != nil {
		return status.Error(codes.Unavailable, "central receipt route unavailable")
	}
	// Returning the handler closes the gRPC server stream, which releases a
	// blocked downstream Recv or Send. Waiting for the worker here on retirement
	// would deadlock. The upstream generation joins it through CloseSend.
	finished := make(chan error, 1)
	routeDone := upstream.RouteDone()
	go func() {
		err := p.forwardReliablePackets(stream, upstream, open, validateGeneration, recordReceipt, recordReport, bits, profile, offline)
		if closeErr := upstream.CloseSend(); closeErr != nil {
			logger.Error("Close reliable relay upstream", "error", closeErr)
		}
		finished <- err
	}()
	select {
	case <-retired:
	case <-routeDone:
	case <-downstreamCtx.Done():
	case err = <-finished:
	}
	// A cancelled transport can wake the worker before this handler observes
	// retirement. Report the actual route state even when both are ready.
	select {
	case <-retired:
		return streamregistration.Packet.Retired(downstreamCtx, codes.FailedPrecondition, "raw source registration replaced")
	default:
	}
	select {
	case <-routeDone:
		return status.Error(codes.Unavailable, "central receipt route retired")
	default:
	}
	if ctxErr := downstreamCtx.Err(); ctxErr != nil {
		return status.FromContextError(ctxErr).Err()
	}
	return err
}

func (p *Processor) forwardReliablePackets(stream data.ReliablePacketService_StreamReliablePacketsServer, upstream data.ReliablePacketService_StreamReliablePacketsClient, open *data.ReliablePacketMessage, validateGeneration func() bool, recordReceipt func(uint64) error, recordReport func(*data.PacketBatch, time.Time, bool, *bool), limit, profileLimit, offlineLimit uint32) error {
	tcpOriginals := open.OfflineTcpOriginalsVersion
	liveTCP := open.LiveTcpOriginalsVersion
	if tcpOriginals != 0 && (!packetwire.SupportsBestEffortOfflineTCPOriginalsVersion(tcpOriginals) || open.Identity.AckScope != "central" || !p.supportsReliableOfflineTCPPacketRelay()) {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	if liveTCP != 0 && (!packetwire.SupportsBestEffortLiveTCPOriginalsVersion(liveTCP) || open.Identity.AckScope != "central" || !p.supportsLiveFragmentPacketRelay()) {
		return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
	}
	if liveTCP == packetwire.LiveTCPFragmentOriginalsVersion && (offlineLimit != 0 || open.OfflineProvenanceVersion != 0 ||
		open.FragmentOriginalsVersion != 0 || open.FragmentViewRecipeVersion != 0 || open.LiveFragmentOriginalsVersion != 0 || tcpOriginals != 0) {
		return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
	}
	message := proto.Clone(open).(*data.ReliablePacketMessage)
	message.RelayId = p.config.ProcessorID
	message.RawLinkTypeBits = packetwire.WireLinkTypeSelection(open.RawLinkTypeBits, limit)
	message.PacketViewProfile = profileLimit
	message.OfflineProvenanceVersion = offlineLimit
	if err := upstream.Send(message); err != nil {
		return reliableRouteError(err)
	}
	ready, err := upstream.Recv()
	if err != nil {
		return reliableRouteError(err)
	}
	if ready == nil || ready.ProtocolVersion != packetreceipt.ProtocolVersion || !proto.Equal(ready.Identity, open.Identity) || len(ready.ProtoReflect().GetUnknown()) != 0 || ready.Control != nil && (ready.Control.RawLinkTypeBits != 0 || ready.Control.PacketViewProfile != 0 || ready.Control.OfflineProvenanceVersion != 0 || ready.Control.FragmentOriginalsVersion != 0 || ready.Control.FragmentViewRecipeVersion != 0 || ready.Control.LiveFragmentOriginalsVersion != 0 || ready.Control.OfflineTcpOriginalsVersion != 0 || ready.Control.LiveTcpOriginalsVersion != 0 || len(ready.Control.ProtoReflect().GetUnknown()) != 0) {
		return status.Error(codes.FailedPrecondition, "invalid upstream reliable readiness")
	}
	if ready.OfflineTcpOriginalsVersion != tcpOriginals || tcpOriginals != 0 && len(ready.LearnedEvidenceVersions) != 0 {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	if ready.LiveTcpOriginalsVersion != liveTCP || liveTCP != 0 && len(ready.LearnedEvidenceVersions) != 0 {
		return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
	}
	fragments, recipe := open.FragmentOriginalsVersion, open.FragmentViewRecipeVersion
	if ready.FragmentOriginalsVersion != fragments || ready.FragmentViewRecipeVersion != recipe {
		return status.Error(codes.FailedPrecondition, "central route did not confirm both physical fragment versions")
	}
	liveFragments := open.LiveFragmentOriginalsVersion
	if ready.LiveFragmentOriginalsVersion != liveFragments || liveFragments != 0 && len(ready.LearnedEvidenceVersions) != 0 {
		return status.Error(codes.FailedPrecondition, "central route did not confirm the reliable live fragment profile")
	}
	if err := packetreceipt.ValidateSessionRetirementSelection(message.SessionRetirementVersion, ready.SessionRetirementVersion); err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	retirementVersion := ready.SessionRetirementVersion
	if r := ready.Receipt; r != nil && (r.SessionRetirementVersion != 0 || r.Retired || r.Sequence != 0 || r.LossGeneration != 0 || len(r.Losses) != 0 || len(r.ContentSha256) != 0) {
		return status.Error(codes.FailedPrecondition, "invalid upstream retirement readiness receipt")
	}
	var signedTCPVersion uint32
	if tcpOriginals == packetwire.OfflineTCPFragmentOriginalsVersion {
		signedTCPVersion = tcpOriginals
	}
	if ready.GetReceipt().GetOfflineTcpOriginalsVersion() != signedTCPVersion {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	var signedLiveTCPVersion uint32
	if liveTCP == packetwire.LiveTCPFragmentOriginalsVersion {
		signedLiveTCPVersion = liveTCP
	}
	if ready.GetReceipt().GetLiveTcpOriginalsVersion() != signedLiveTCPVersion {
		return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
	}
	bits, err := packetwire.ValidateLinkTypeSelection(message.RawLinkTypeBits, ready.RawLinkTypeBits)
	if err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	bits, err = packetwire.NegotiateLinkTypeBits(bits, limit, packetwire.PeerLinkTypeBits(upstream))
	if err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	profile, err := packetwire.ValidatePacketViewSelection(message.PacketViewProfile, ready.PacketViewProfile)
	if err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	profile, err = packetwire.NegotiatePacketViewProfile(profile, profileLimit, packetwire.PeerPacketViewProfile(upstream))
	if err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	offline, err := packetwire.ValidateOfflineProvenanceSelection(message.OfflineProvenanceVersion, ready.OfflineProvenanceVersion)
	if err != nil {
		return status.Error(codes.FailedPrecondition, "invalid upstream offline provenance selection")
	}
	offline, err = packetwire.NegotiateOfflineProvenanceVersion(offline, offlineLimit, packetwire.PeerOfflineProvenanceVersion(upstream))
	if err != nil || offline != 0 && (profile != packetwire.OriginalPacketViewProfile || retirementVersion == 0) {
		return status.Error(codes.FailedPrecondition, "invalid upstream offline provenance contract")
	}
	if fragments != 0 && (offline != packetwire.OfflineProvenanceVersion || retirementVersion != packetreceipt.SessionRetirementVersion) {
		return status.Error(codes.FailedPrecondition, "central physical fragment route requires exact file provenance and session retirement")
	}
	if liveFragments != 0 && profile != packetwire.OriginalPacketViewProfile {
		return status.Error(codes.FailedPrecondition, "central live physical fragment route requires original packet view")
	}
	if tcpOriginals != 0 && (offline != packetwire.OfflineProvenanceVersion || profile != packetwire.OriginalPacketViewProfile || retirementVersion != packetreceipt.SessionRetirementVersion) {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	if liveTCP != 0 && profile != packetwire.OriginalPacketViewProfile {
		return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
	}
	ready = proto.Clone(ready).(*data.ReliablePacketControl)
	ready.RawLinkTypeBits = packetwire.WireLinkTypeSelection(open.RawLinkTypeBits, bits)
	ready.PacketViewProfile = profile
	ready.OfflineProvenanceVersion = offline
	learnedEvidenceVersions := learnedwire.AcceptEvidenceVersions(ready.LearnedEvidenceVersions)
	if len(learnedwire.AcceptEvidenceVersions(open.LearnedEvidenceVersions)) == 0 {
		learnedEvidenceVersions = nil
	}
	ready.LearnedEvidenceVersions = learnedEvidenceVersions
	if fragments != 0 || liveFragments != 0 || tcpOriginals != 0 || liveTCP != 0 || streamregistration.Packet.Presented(stream.Context()) {
		r := ready.GetReceipt()
		if ready.GetControl().GetAckSequence() != 0 || len(ready.GetControl().GetLearnedEvidenceVersions()) != 0 || r == nil || r.ProtocolVersion != packetreceipt.ProtocolVersion || !proto.Equal(r.Identity, open.Identity) || r.AuthorityId != open.Identity.DestinationId || len(r.Signature) == 0 || len(r.ProtoReflect().GetUnknown()) != 0 {
			return status.Error(codes.FailedPrecondition, "invalid central raw readiness receipt")
		}
	}
	if !validateGeneration() {
		return streamregistration.Packet.Retired(stream.Context(), codes.FailedPrecondition, "raw source registration replaced")
	}
	if err := confirmPacketStream(stream); err != nil {
		return err
	}
	if err := stream.Send(ready); err != nil {
		return err
	}
	for {
		message, err := stream.Recv()
		receivedAt := time.Now()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := upstream.Context().Err(); err != nil {
			return status.FromContextError(err).Err()
		}
		if message == nil || len(message.ProtoReflect().GetUnknown()) != 0 || message.ProtocolVersion != 1 || !proto.Equal(message.Identity, open.Identity) || message.RelayId != open.RelayId || message.RawLinkTypeBits != 0 || message.PacketViewProfile != 0 || message.OfflineProvenanceVersion != 0 || message.SessionRetirementVersion != 0 || message.FragmentOriginalsVersion != 0 || message.FragmentViewRecipeVersion != 0 || message.LiveFragmentOriginalsVersion != 0 || message.OfflineTcpOriginalsVersion != 0 || message.LiveTcpOriginalsVersion != 0 {
			return status.Error(codes.InvalidArgument, "raw relay stream contract changed")
		}
		if liveFragments != 0 && len(message.LearnedEvidenceVersions) != 0 {
			return status.Error(codes.InvalidArgument, "learned evidence cannot be negotiated on a reliable live fragment stream")
		}
		if (tcpOriginals != 0 || liveTCP != 0) && (len(message.LearnedEvidenceVersions) != 0 || len(message.Batch.GetLearnedEvidenceVersions()) != 0) {
			return status.Error(codes.InvalidArgument, "learned evidence cannot be negotiated on a reliable TCP SIP original stream")
		}
		if !validateGeneration() {
			return streamregistration.Packet.Retired(stream.Context(), codes.FailedPrecondition, "raw source registration replaced")
		}
		if open.RelayId != "" && !p.relayOriginAuthorized(stream.Context(), open.RelayId, open.Identity.SourceId) {
			return status.Error(codes.PermissionDenied, "raw relay delegation revoked")
		}
		if err := packetreceipt.ValidateIngressShape(message); err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
		if message.Batch != nil {
			if tcpOriginals == packetwire.OfflineTCPFragmentOriginalsVersion && message.CurrentCapture {
				return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
			}
			if err := packetwire.ValidateBatchLinkTypes(message.Batch, bits); err != nil {
				return status.Error(codes.FailedPrecondition, err.Error())
			}
			switch {
			case packetwire.HasLiveTCPOriginals(message.Batch):
				if liveTCP == 0 || message.CurrentCapture {
					return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
				}
				if err := verifyReliableLiveTCPBatch(message.Batch, offline, fragments, liveFragments, tcpOriginals, liveTCP); err != nil {
					return err
				}
			case packetwire.HasOfflineTCPOriginals(message.Batch):
				if tcpOriginals == 0 || message.CurrentCapture {
					return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
				}
				if err := p.verifyReliableOfflineTCPBatch(message.Batch, bits, tcpOriginals); err != nil {
					return err
				}
			case packetwire.HasLiveFragmentOriginals(message.Batch):
				if liveFragments == 0 || message.CurrentCapture {
					return status.Error(codes.FailedPrecondition, "live physical fragments require negotiated historical durable custody")
				}
				if _, err := p.decodeLiveFragmentIngress(message.Batch, bits); err != nil {
					return err
				}
			case hasWireFragmentOriginals(message.Batch):
				if err := p.verifyReliableFragmentBatch(message.Batch, fragments, recipe); err != nil {
					return err
				}
			default:
				if liveTCP == packetwire.LiveTCPFragmentOriginalsVersion {
					if err := packetwire.ValidateDurableLiveTCPBatch(message.Batch, liveTCP); err != nil {
						return status.Error(codes.FailedPrecondition, err.Error())
					}
				}
				if err := packetwire.ValidateBatchRepresentations(message.Batch, profile, offline); err != nil {
					return status.Error(codes.FailedPrecondition, err.Error())
				}
				if _, err := decodeTransportBatch(message.Batch, offline); err != nil {
					return status.Error(codes.InvalidArgument, "invalid relayed raw packet batch")
				}
			}
			if err := learnedwire.ValidateBatchEvidence(message.Batch, learnedEvidenceVersions); err != nil {
				return status.Errorf(codes.FailedPrecondition, "central relay evidence contract: %v", err)
			}
		}
		if recordReceipt != nil {
			// This validated downstream input is contact even if its upstream
			// later refuses or stalls. It grants no local products or custody.
			if err := recordReceipt(0); err != nil {
				return err
			}
		}
		if recordReport != nil {
			recordReport(message.Batch, receivedAt, message.CurrentCapture, nil)
		}
		// Only the hop envelope changes. The validated batch stays immutable
		// through marshaling, so physical payload and its custody digest agree.
		forwarded := &data.ReliablePacketMessage{
			ProtocolVersion: message.ProtocolVersion, Identity: message.Identity, RelayId: p.config.ProcessorID,
			Batch: message.Batch, Losses: message.Losses, LossGeneration: message.LossGeneration, RetireSession: message.RetireSession,
			CurrentCapture: message.CurrentCapture && !hasHistoricalPacketFacts(message.Batch), LearnedEvidenceVersions: message.LearnedEvidenceVersions,
		}
		if err := upstream.Send(forwarded); err != nil {
			return reliableRouteError(err)
		}
		receipt, err := upstream.Recv()
		if err != nil {
			return reliableRouteError(err)
		}
		if receipt == nil || len(receipt.ProtoReflect().GetUnknown()) != 0 || receipt.ProtocolVersion != packetreceipt.ProtocolVersion || len(receipt.LearnedEvidenceVersions) != 0 || receipt.RawLinkTypeBits != 0 || receipt.PacketViewProfile != 0 || receipt.OfflineProvenanceVersion != 0 || receipt.SessionRetirementVersion != 0 || receipt.FragmentOriginalsVersion != 0 || receipt.FragmentViewRecipeVersion != 0 || receipt.LiveFragmentOriginalsVersion != 0 || receipt.Control != nil && (len(receipt.Control.ProtoReflect().GetUnknown()) != 0 || len(receipt.Control.LearnedEvidenceVersions) != 0 || receipt.Control.RawLinkTypeBits != 0 || receipt.Control.PacketViewProfile != 0 || receipt.Control.OfflineProvenanceVersion != 0 || receipt.Control.FragmentOriginalsVersion != 0 || receipt.Control.FragmentViewRecipeVersion != 0 || receipt.Control.LiveFragmentOriginalsVersion != 0 || receipt.Control.OfflineTcpOriginalsVersion != 0 || receipt.Control.LiveTcpOriginalsVersion != 0) {
			return status.Error(codes.FailedPrecondition, "upstream packet view negotiation changed after readiness")
		}
		if receipt.LiveTcpOriginalsVersion != 0 || receipt.GetReceipt().GetLiveTcpOriginalsVersion() != 0 {
			return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
		}
		if receipt.OfflineTcpOriginalsVersion != 0 || receipt.GetReceipt().GetOfflineTcpOriginalsVersion() != 0 {
			return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
		}
		if tcpOriginals != 0 || liveTCP == packetwire.LiveTCPFragmentOriginalsVersion {
			r := receipt.GetReceipt()
			if r == nil || r.ProtocolVersion != packetreceipt.ProtocolVersion || !proto.Equal(r.Identity, open.Identity) || r.AuthorityId != open.Identity.DestinationId ||
				len(r.Signature) == 0 || len(r.ProtoReflect().GetUnknown()) != 0 || r.Retired != message.RetireSession || receipt.GetControl().GetAckSequence() != r.Sequence {
				return status.Error(codes.FailedPrecondition, "invalid central TCP SIP original receipt")
			}
		}
		if r := receipt.Receipt; r != nil {
			if err := packetreceipt.ValidateSessionRetirementReceipt(r); err != nil {
				return status.Error(codes.FailedPrecondition, err.Error())
			}
			if r.Retired && (!message.RetireSession || r.SessionRetirementVersion != retirementVersion) {
				return status.Error(codes.FailedPrecondition, "central retirement receipt contract mismatch")
			}
		}
		if !proto.Equal(receipt.Identity, open.Identity) {
			return fmt.Errorf("central raw receipt route identity mismatch")
		}
		if !validateGeneration() {
			return streamregistration.Packet.Retired(stream.Context(), codes.FailedPrecondition, "raw source registration replaced")
		}
		if err := upstream.Context().Err(); err != nil {
			return status.FromContextError(err).Err()
		}
		if err := stream.Send(receipt); err != nil {
			return err
		}
	}
}

func reliableRouteError(err error) error {
	if errors.Is(err, packetwire.ErrFragmentOriginalsUnsupported) || errors.Is(err, packetwire.ErrLiveFragmentOriginalsUnsupported) || errors.Is(err, packetwire.ErrOfflineTCPOriginalsUnsupported) || errors.Is(err, packetwire.ErrLiveTCPOriginalsUnsupported) {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	return err
}

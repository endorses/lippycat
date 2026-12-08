//go:build (processor || tap || all) && li

// Package processor - LI Integration (Lawful Interception)
//
// This file provides LI Manager integration when built with -tags li.
// It creates the LI manager with proper filter pusher integration.
package processor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/li/delivery"
	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetdedup"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/uuid"
)

// LI encoders and delivery - initialized when LI is enabled
var (
	liX2Encoder      *x2x3.X2Encoder
	liRADIUSEncoder  *x2x3.RADIUSEncoder
	liX3Encoder      *x2x3.X3Encoder
	liSequencer      *x2x3.Sequencer
	liDeliveryMgr    *delivery.Manager
	liDeliveryClient *delivery.Client
	liReorderBudget  *delivery.ReorderBudget
	liReorderWorkers *sync.WaitGroup
	liReorderBuffers sync.Map // one shared RTP ordering stage per task activation
	// liMediaDirection derives the Payload Direction of RTP media for
	// identity-based targets from the call's observed SIP signalling.
	liMediaDirection *li.MediaDirectionResolver
	liPinnedCalls    sync.Map // map[uuid.UUID]*sync.Map of Call-ID retention leases
)

// LI statistics
var (
	liX2Encoded             = newLIDiagnosticCounter(liEncodingDiagnostics)
	liX3Encoded             = newLIDiagnosticCounter(liEncodingDiagnostics)
	liX2Errors              = newLIDiagnosticCounter(liEncodingDiagnostics)
	liX3Errors              = newLIDiagnosticCounter(liEncodingDiagnostics)
	liX2Skipped             = newLIDiagnosticCounter(liEncodingDiagnostics)
	liX3Skipped             = newLIDiagnosticCounter(liEncodingDiagnostics)
	liNoEncoder             = newLIDiagnosticCounter(liEncodingDiagnostics)
	liX3FinalizedSuppressed = newLIDiagnosticCounter(liEncodingDiagnostics)
	liX3BufferedDiscarded   = newLIDiagnosticCounter(liEncodingDiagnostics)
	liX3LastLateWarning     atomic.Int64
	liIRIPolicySuppressed   = newLIDiagnosticCounter(liPolicyDiagnostics)
	liIRIPolicyErrors       = newLIDiagnosticCounter(liPolicyDiagnostics)
)

const liLateX3WarningInterval = time.Minute

func sanitizedCallID(callID string) string {
	sum := sha256.Sum256([]byte(callID))
	return hex.EncodeToString(sum[:8])
}

// recordLateX3Suppression is the single-owner accounting point for an X3 PDU
// rejected by lifecycle admission. It emits at most one sanitized warning per
// interval across the processor, keeping log cardinality bounded.
func recordLateX3Suppression(callID string, generation uint64, reason string) {
	total := liX3FinalizedSuppressed.Add(1)
	now := time.Now().UnixNano()
	last := liX3LastLateWarning.Load()
	if now-last < liLateX3WarningInterval.Nanoseconds() || !liX3LastLateWarning.CompareAndSwap(last, now) {
		return
	}
	logger.Warn("late X3 content rejected",
		"call_id_hash", sanitizedCallID(callID),
		"generation", generation,
		"reason", reason,
		"suppressed_total", total,
	)
}

func recordBufferedX3Discard(count int) {
	if count > 0 {
		liX3BufferedDiscarded.Add(uint64(count)) // #nosec G115 -- bounded buffer count
	}
}

// processorFilterPusher adapts the processor's filter management system
// to the li.FilterPusher interface.
type processorFilterPusher struct {
	p *Processor
}

// UpdateFilter implements li.FilterPusher.
func (pfp *processorFilterPusher) UpdateFilter(filter *management.Filter) error {
	_, err := pfp.p.updateManagedFilter(filter)
	return err
}

// ListFilterIDs implements li.FilterLister, including filters loaded from disk
// at startup that this process did not create.
func (pfp *processorFilterPusher) ListFilterIDs() []string {
	filters := pfp.p.filterManager.GetAll()
	ids := make([]string, 0, len(filters))
	for _, f := range filters {
		ids = append(ids, f.Id)
	}
	return ids
}

// DeleteFilter implements li.FilterPusher.
func (pfp *processorFilterPusher) DeleteFilter(filterID string) error {
	_, err := pfp.p.deleteManagedFilter(filterID)
	// Recovered cleanup obligations can describe an uncertain add that never
	// reached disk. Its absence already satisfies LI cleanup; RPC deletion keeps
	// the stricter not-found response in deleteManagedFilter's callers.
	if errors.Is(err, filtering.ErrFilterNotFound) {
		return nil
	}
	return err
}

// Ensure processorFilterPusher implements li.FilterPusher.
var _ li.FilterPusher = (*processorFilterPusher)(nil)

// liStoragePreparation retains authenticated owners across New and Start.
// Runtime globals are published only after the complete constructor succeeds.
type liStoragePreparation struct {
	captureCallbacks    liCaptureCallbacks
	iriProfile          iriPolicyProfile
	iriProfileError     error
	sequencer           *x2x3.Sequencer
	x2Encoder           *x2x3.X2Encoder
	x3Encoder           *x2x3.X3Encoder
	radiusEncoder       *x2x3.RADIUSEncoder
	matchedTargetFormat li.MatchedTargetFormat
	correlationContext  uuid.UUID
	correlationStop     chan struct{}
	correlationDone     chan struct{}
	correlationStopOnce sync.Once
	correlation         *li.CallCorrelator
	correlationStore    *li.CallCorrelationStore
	correlationWorkers  sync.WaitGroup
	once                sync.Once
	err                 error
	manager             *delivery.Manager
	client              *delivery.Client
	published           bool
	started             atomic.Bool
	captureEpoch        uuid.UUID
	observationSequence atomic.Uint64
	packetProvenance    sync.Map // active non-call packet only; removed before producer returns
	packetDedup         sync.Map // trusted synchronous observation; cloned at async correlation boundary
}

// initLIManager constructs only this processor's administrative coordinator.
// It neither publishes runtime globals nor restores administrative state.
func (p *Processor) initLIManager() {
	if !p.config.LIEnabled {
		logger.Debug("LI not enabled in config")
		return
	}

	p.liStorage = &liStoragePreparation{}
	iriProfile, iriCapabilities, iriRevision, iriErr := loadIRIPolicyProfile(p.config.LIIRIPolicyProfileFile)
	p.liStorage.iriProfile, p.liStorage.iriProfileError = iriProfile, iriErr

	// Create filter pusher adapter
	filterPusher := &processorFilterPusher{p: p}

	// Parse keepalive interval
	var keepaliveInterval time.Duration
	if p.config.LIADMFKeepalive != "" && p.config.LIADMFKeepalive != "0" {
		var err error
		keepaliveInterval, err = time.ParseDuration(p.config.LIADMFKeepalive)
		if err != nil {
			logger.Warn("Invalid LI ADMF keepalive interval, using default",
				"value", p.config.LIADMFKeepalive,
				"error", err,
			)
			keepaliveInterval = 30 * time.Second
		}
	}

	// Create LI manager config
	config := li.ManagerConfig{
		IRIProfile:                  iriCapabilities,
		IRIPolicyProfileRevision:    iriRevision,
		TaskFilterDistributionScope: p.config.LITaskFilterDistributionScope,
		RADIUSScope:                 p.config.LIRADIUSScope,
		RADIUSMACProfile:            p.config.LIRADIUSMACProfile,
		Enabled:                     true,
		X1ListenAddr:                p.config.LIX1ListenAddr,
		X1TLSCertFile:               p.config.LIX1TLSCertFile,
		X1TLSKeyFile:                p.config.LIX1TLSKeyFile,
		X1TLSCAFile:                 p.config.LIX1TLSCAFile,
		ADMFEndpoint:                p.config.LIADMFEndpoint,
		NEIdentifier:                p.config.ProcessorID,
		X1Client: li.X1ClientConfig{
			TLSCertFile:       p.config.LIADMFTLSCertFile,
			TLSKeyFile:        p.config.LIADMFTLSKeyFile,
			TLSCAFile:         p.config.LIADMFTLSCAFile,
			KeepaliveInterval: keepaliveInterval,
		},
		FilterPusher:               filterPusher,
		SyncOnStartup:              p.config.LIADMFSyncOnStartup,
		SyncTimeout:                p.config.LIADMFSyncTimeout,
		ReconcileInterval:          p.config.LIADMFReconcileInterval,
		ADMFCompleteTaskContract:   p.config.LIADMFCompleteTaskContract,
		StateFile:                  p.config.LIStateFile,
		StateKeys:                  p.config.LIStateKeys,
		RADIUSCorrelationStateFile: p.config.LIRADIUSCorrelationStateFile,
	}

	// Deactivation callback handles explicit ADMF requests, expiry, and faults.
	// The LI Manager reports implicit deactivations to ADMF via the X1 client.
	deactivationCallback := func(task *li.InterceptTask, reason li.DeactivationReason) {
		if liDeliveryClient != nil {
			liDeliveryClient.CancelTask(task.XID, task.ActivationGeneration)
		}
		liPinnedCalls.Delete(task.XID)
		if liSequencer != nil {
			if p.config.LIDeliveryX3SpoolDir != "" {
				// Persistent X3 sequence contexts survive task reactivation.
			} else if p.config.LIDeliveryX2SpoolDir != "" {
				liSequencer.ClearX3XID(task.XID)
			} else {
				liSequencer.ClearXID(task.XID)
			}
		}
		if liMediaDirection != nil {
			liMediaDirection.ClearXID(task.XID)
		}
		prefix := task.XID.String() + "-"
		liReorderBuffers.Range(func(key, value any) bool {
			keyString, ok := key.(string)
			if ok && strings.HasPrefix(keyString, prefix) {
				// Expiry/deactivation is an enforcement boundary. Buffered X3
				// packets must be discarded, not flushed after the task ended.
				recordBufferedX3Discard(value.(*delivery.ReorderBuffer).DiscardCount())
				liReorderBuffers.Delete(key)
			}
			return true
		})
		logLITaskDeactivation(task, reason)
	}

	// Create LI manager
	p.liManager = li.NewManager(config, deactivationCallback)
	p.liManager.SetOnIRIPolicyChanged(func(previous *li.InterceptTask) error {
		if p.liStorage.client != nil {
			return p.liStorage.client.CancelTaskProducts(previous.XID, previous.ActivationGeneration)
		}
		return nil
	})
	p.liManager.SetTaskConflictCallback(func(previous *li.InterceptTask) error {
		if liDeliveryClient != nil {
			return liDeliveryClient.CancelTaskProducts(previous.XID, previous.ActivationGeneration)
		}
		return nil
	})
	p.liManager.SetTaskModifiedCallback(func(previous *li.InterceptTask) {
		liPinnedCalls.Delete(previous.XID)
		if liDeliveryClient != nil {
			liDeliveryClient.CancelTask(previous.XID, previous.ActivationGeneration)
		}
		prefix := previous.XID.String() + "-"
		liReorderBuffers.Range(func(key, value any) bool {
			if name, ok := key.(string); ok && strings.HasPrefix(name, prefix) {
				recordBufferedX3Discard(value.(*delivery.ReorderBuffer).DiscardCount())
				liReorderBuffers.Delete(key)
			}
			return true
		})
		if liMediaDirection != nil {
			liMediaDirection.ClearXID(previous.XID)
		}
	})

}

// initLIRuntime installs encoders and lifecycle callbacks after storage owners
// authenticate and all fallible output construction has completed.
func (p *Processor) initLIRuntime() {
	if p.liManager == nil {
		return
	}
	liDeliveryMgr, liDeliveryClient = p.liStorage.manager, p.liStorage.client
	p.liStorage.published = true
	liReorderWorkers = &sync.WaitGroup{}
	liReorderBudget = nil
	if p.config.LIDeliveryMemoryBudgetBytes > 0 || p.config.LIDeliveryX3SpoolDir != "" {
		liReorderBudget = delivery.NewReorderBudget(delivery.DefaultReorderBudgetBytes)
	}

	// Initialize X2/X3 encoders
	liSequencer = p.liStorage.sequencer
	liX2Encoder = p.liStorage.x2Encoder
	liX3Encoder = p.liStorage.x3Encoder
	liRADIUSEncoder = p.liStorage.radiusEncoder
	liX2Encoder.SetCaptureSourceMetadata(p.config.LIDeliveryCaptureSourceMetadata)
	liX3Encoder.SetCaptureSourceMetadata(p.config.LIDeliveryCaptureSourceMetadata)
	liRADIUSEncoder.SetCaptureSourceMetadata(p.config.LIDeliveryCaptureSourceMetadata)
	p.liManager.SetRADIUSPacketProcessor(p.deliverLIRADIUS)
	logger.Info("LI X2/X3 encoders initialized")

	// Media direction resolver: RTP carries no SIP identity, so the direction of
	// media for an identity target is derived from the call's signalling.
	liMediaDirection = li.NewMediaDirectionResolver(li.MediaDirectionConfig{})
	if p.callLifecycle != nil {
		p.callLifecycle.SubscribeFinalizer(func(event CallFinalizationEvent) error {
			if p.config.LIDeliveryX3SpoolDir != "" || p.isLIReplayCaptureKey(event.CallID) {
				return p.closePersistentLICall(event)
			}
			return nil
		})
		p.callLifecycle.Subscribe(func(event CallFinalizationEvent) {
			p.finalizeLILogicalCall(event)
			if liDeliveryClient != nil && p.config.LIDeliveryX3SpoolDir == "" && !p.isLIReplayCaptureKey(event.CallID) {
				liDeliveryClient.CancelCall(p.liDeliveryCallKey(event.CallID), event.Generation)
			}
			liMediaDirection.ClearCall(event.CallID)
			liPinnedCalls.Range(func(_, value any) bool {
				value.(*sync.Map).Delete(event.CallID)
				return true
			})
			if p.config.LIDeliveryX3SpoolDir == "" && !p.isLIReplayCaptureKey(event.CallID) {
				liReorderBuffers.Range(func(_, value any) bool {
					discarded := value.(*delivery.ReorderBuffer).DiscardCall(p.liDeliveryCallKey(event.CallID), event.Generation)
					liX3BufferedDiscarded.Add(uint64(discarded)) // #nosec G115 -- bounded buffer count
					return true
				})
			}
		})
	}

	// Set packet processor callback for X2/X3 encoding and delivery
	processPacket := func(task *li.InterceptTask, pkt *types.PacketDisplay, decision *li.CallCorrelationDecision) {
		// Raw RADIUS is dispatched through its dedicated observation callback.
		// Never route an admitted RADIUS task into a SIP or RTP encoder.
		if li.IsRADIUSTask(task) {
			return
		}
		deliverX2 := task.DeliveryType == li.DeliveryX2Only || task.DeliveryType == li.DeliveryX2andX3
		deliverX3 := task.DeliveryType == li.DeliveryX3Only || task.DeliveryType == li.DeliveryX2andX3
		if pkt.LISignalingOnly && !deliverX2 {
			return
		}
		claim, suppress := p.beginLITaskDedup(task, pkt)
		if suppress {
			return
		}
		if claim != nil {
			defer claim.Abort()
		}
		metadata := li.DeliveryMetadata{StateIncarnation: p.liManager.StateIncarnation(), AdmittedAt: time.Now(), CapturedAt: pkt.Timestamp, TaskGeneration: task.ActivationGeneration, TaskEndAt: li.TaskAuthorizationCutoff(task)}
		if shared, ok := p.liPacketAdmissions.Load(pkt); ok {
			admission := shared.(*CallAdmission)
			metadata.AdmittedAt = admission.admittedAt
			metadata.CallIncarnation = admission.Incarnation()
		}
		signaling := pkt.VoIPData != nil && !pkt.VoIPData.IsRTP
		if signaling {
			signalingAdmission, active := p.liManager.AcquireTaskAdmission(task.XID, task.ActivationGeneration)
			if !active {
				return
			}
			defer signalingAdmission.Release()
		}

		if deliverX3 && signaling && !pkt.LISignalingOnly && pkt.VoIPData.CallID != "" {
			callsAny, _ := liPinnedCalls.LoadOrStore(task.XID, &sync.Map{})
			calls := callsAny.(*sync.Map)
			calls.LoadOrStore(liCaptureCallKey(pkt, nil), struct{}{})
			if pkt.VoIPData.Method == "BYE" || pkt.VoIPData.Method == "CANCEL" {
				calls.Delete(liCaptureCallKey(pkt, nil))
			}
		}

		// Learn the target's media endpoints from signalling before any delivery
		// gating: X3-only tasks deliver no IRI but their media still needs a
		// direction, which only the signalling can supply.
		if len(task.Targets) == 1 && signaling && !pkt.LISignalingOnly {
			liMediaDirection.ObserveSIPForCapture(task.XID, task.Targets[0], pkt, liCaptureCallKey(pkt, nil))
		}

		// Encode and deliver X2 (IRI - signaling) for SIP packets
		if deliverX2 && signaling {
			if len(task.IRIPolicyReferences) > 0 && !p.allowIRI(task, p.liStorage.iriProfile.sipFacts(pkt)) {
				return
			}
			policy := x2x3.SIPContentFull
			if task.DeliveryType == li.DeliveryX2Only {
				policy = x2x3.SIPContentIRIOnly
			}
			var pdu *x2x3.PDU
			var err error
			if decision != nil && decision.CallID != "" {
				pdu, err = liX2Encoder.EncodeIRIWithPolicyAndCorrelationID(pkt, task.XID, policy, decision.CorrelationID)
			} else {
				pdu, err = liX2Encoder.EncodeIRIWithPolicy(pkt, task.XID, policy)
			}
			if err != nil {
				liX2Errors.Add(1)
				logger.Warn("X2 encode error",
					"xid", task.XID,
					"call_id", voip.SanitizeCallIDForLogging(pkt.VoIPData.CallID),
					"error", err,
				)
			} else if pdu != nil {
				// Matched target identifier (ETSI attr 17) and Payload Direction.
				// Only set when the task has a single target, so the identity is
				// unambiguous; with multiple targets the MDF falls back to the XID
				// and the direction stays Unknown.
				if len(task.Targets) == 1 {
					if err := p.addLIMatchedTarget(pdu, task); err != nil {
						liX2Errors.Add(1)
						logger.Warn("X2 matched target encoding failed", "error", err)
						return
					}
					pdu.Header.PayloadDirection = liMediaDirection.PayloadDirectionForCapture(task.XID, task.Targets[0], pkt, liCaptureCallKey(pkt, nil))
				}
				data, err := pdu.MarshalBinary()
				if err != nil {
					liX2Errors.Add(1)
					logger.Warn("X2 PDU marshal error", "xid", task.XID, "error", err)
					return
				}
				liX2Encoded.Add(1)
				if liDeliveryClient != nil && len(task.DestinationIDs) > 0 {
					if err := liDeliveryClient.SendX2WithMetadataAndPublication(task.XID, task.DestinationIDs, data, metadata, func() {
						p.publishLICorrelation(decision)
						if claim != nil {
							claim.Commit()
						}
					}); err != nil {
						logger.Debug("X2 delivery queued failed", "xid", task.XID, "error", err)
					} else {
						logger.Debug("X2 IRI queued",
							"xid", task.XID,
							"correlation_id", pdu.Header.CorrelationID,
							"size", len(data),
							"destinations", len(task.DestinationIDs),
						)
					}
				} else {
					logger.Debug("X2 IRI encoded (no delivery client or destinations)",
						"xid", task.XID,
						"correlation_id", pdu.Header.CorrelationID,
						"attributes", len(pdu.Attributes),
					)
				}
			} else {
				liX2Skipped.Add(1)
			}
		}

		// Encode and deliver X3 (CC - content) for RTP packets
		if deliverX3 && pkt.VoIPData != nil && pkt.VoIPData.IsRTP {
			taskAdmission, taskActive := p.liManager.AcquireTaskAdmission(task.XID, task.ActivationGeneration)
			if !taskActive {
				return
			}
			defer taskAdmission.Release()

			callID := liCaptureCallKey(pkt, nil)
			var admission *CallAdmission
			ownsAdmission := false
			if callID != "" && p.callLifecycle != nil {
				if shared, ok := p.liPacketAdmissions.Load(pkt); ok {
					admission = shared.(*CallAdmission)
				} else {
					var admissionErr error
					admission, admissionErr = p.callLifecycle.Admit(callID)
					if admissionErr != nil {
						recordLateX3Suppression(callID, 0, "initial_admission")
						return
					}
					ownsAdmission = true
					defer admission.Release()
				}
			}
			if callID != "" {
				callsAny, _ := liPinnedCalls.LoadOrStore(task.XID, &sync.Map{})
				callsAny.(*sync.Map).LoadOrStore(callID, struct{}{})
			}
			var correlationID *uint64
			if decision != nil && decision.CallID != "" {
				correlationID = &decision.CorrelationID
			}
			pdu, sequence, err := liX3Encoder.EncodeCCDeferred(pkt, task.XID, correlationID)
			if err != nil {
				liX3Errors.Add(1)
				logger.Debug("X3 encode error", "xid", task.XID, "error", err)
				return
			}
			if pdu == nil {
				liX3Skipped.Add(1)
				return
			}
			if len(task.Targets) == 1 {
				if err := p.addLIMatchedTarget(pdu, task); err != nil {
					liX3Errors.Add(1)
					logger.Warn("X3 matched target encoding failed", "error", err)
					return
				}
				pdu.Header.PayloadDirection = liMediaDirection.PayloadDirectionForCapture(task.XID, task.Targets[0], pkt, liCaptureCallKey(pkt, nil))
			}
			data, err := pdu.MarshalBinary()
			if err != nil {
				liX3Errors.Add(1)
				logger.Warn("X3 PDU marshal error", "xid", task.XID, "error", err)
				return
			}
			if liDeliveryClient != nil && len(task.DestinationIDs) > 0 {
				p.queueOrderedX3(task, pkt, data, sequence, metadata, admission, taskAdmission, ownsAdmission, func() {
					p.publishLICorrelation(decision)
					if claim != nil {
						claim.Commit()
					}
				})
			} else {
				if _, err := sequence.Allocate(); err != nil {
					liX3Errors.Add(1)
					return
				}
				liX3Encoded.Add(1)
			}
		}

	}
	p.liManager.SetPacketProcessor(func(task *li.InterceptTask, pkt *types.PacketDisplay) { processPacket(task, pkt, nil) })
	if p.liStorage.correlation != nil {
		p.liManager.SetPacketBatchProcessor(func(tasks []*li.InterceptTask, pkt *types.PacketDisplay) {
			if pkt.LISignalingOnly {
				tasks = slices.DeleteFunc(tasks, func(task *li.InterceptTask) bool {
					return task.DeliveryType == li.DeliveryX3Only
				})
				if len(tasks) == 0 {
					return
				}
			}
			identities := make([]li.CallCorrelationTask, 0, len(tasks))
			for _, task := range tasks {
				identities = append(identities, li.CallCorrelationTask{StateIncarnation: p.liStorage.correlationContext, XID: task.XID, Generation: task.ActivationGeneration})
			}
			snapshot, ok := p.snapshotLICorrelationPacket(pkt, tasks)
			if !ok {
				return
			}

			releaseCapture, err := p.admitLICaptureCallback(snapshot.packet)
			if err != nil {
				if snapshot.replayAdmission != nil {
					snapshot.replayAdmission.Release()
				}
				p.recordReplayPassFailure(err)
				return
			}
			var callbackMu sync.Mutex
			var releaseOnce sync.Once
			done := func() {
				releaseOnce.Do(func() {
					if snapshot.replayAdmission != nil {
						snapshot.replayAdmission.Release()
					}
					releaseCapture()
				})
			}
			// Correlator cancellation may discard a queued callback entirely. Join its
			// original admission here too, without racing an already running callback.
			stopCancel := context.AfterFunc(p.ctx, func() {
				callbackMu.Lock()
				defer callbackMu.Unlock()
				done()
			})
			deliver := func(decision li.CallCorrelationDecision) {
				callbackMu.Lock()
				defer callbackMu.Unlock()
				defer done()
				defer stopCancel()
				p.deliverLICorrelationSnapshot(snapshot, decision, processPacket)
			}
			// Signaling-only observations and imported files can use an existing
			// logical decision without refreshing its evidence or expiry.
			if snapshot.packet.LISignalingOnly || snapshot.packet.ReplayPass > 1 || isRemotePreparedOwner(snapshot.packet.CaptureScope) {
				err = p.liStorage.correlation.ResolveReplayObservationAsync(p.ctx, snapshot.packet, snapshot.bytes, deliver)
			} else {
				err = p.liStorage.correlation.ResolveAsync(p.ctx, snapshot.packet, identities, snapshot.bytes, deliver)
			}
			if err != nil {
				stopCancel()
				callbackMu.Lock()
				done()
				callbackMu.Unlock()
				if snapshot.packet.ReplayPass != 0 {
					p.recordReplayPassFailure(err)
				}
				logger.Debug("LI correlation packet handoff rejected")
			}
		})
	}

	logger.Info("LI Manager initialized",
		"x1_listen", p.config.LIX1ListenAddr,
		"admf_endpoint", p.config.LIADMFEndpoint,
		"delivery_enabled", liDeliveryClient != nil,
	)
}

func (p *Processor) liDeliveryConfig() delivery.ClientConfig {
	clientConfig := delivery.DefaultClientConfig()
	if p.liManager != nil {
		clientConfig.StateIncarnation = p.liManager.StateIncarnation()
	}
	clientConfig.QueueSize = p.config.LIDeliveryQueueSize
	clientConfig.X2QueueSize = p.config.LIDeliveryX2QueueSize
	clientConfig.X3QueueSize = p.config.LIDeliveryX3QueueSize
	clientConfig.X2QueueBytes = p.config.LIDeliveryX2QueueBytes
	clientConfig.X3QueueBytes = p.config.LIDeliveryX3QueueBytes
	clientConfig.X3MaxAge = p.config.LIDeliveryX3MaxAge
	clientConfig.MemoryBudgetBytes = p.config.LIDeliveryMemoryBudgetBytes
	clientConfig.X2SpoolDir = p.config.LIDeliveryX2SpoolDir
	clientConfig.X2SpoolMaxBytes = p.config.LIDeliveryX2SpoolMaxBytes
	clientConfig.X2SpoolKeyFile = p.config.LIDeliveryX2SpoolKeyFile
	clientConfig.X2SpoolKeyID = p.config.LIDeliveryX2SpoolKeyID
	clientConfig.X2SpoolLegacyKeyID = p.config.LIDeliveryX2SpoolLegacyKeyID
	clientConfig.X2SpoolReadKeys = p.config.LIDeliveryX2SpoolReadKeys
	clientConfig.X2SpoolReplayPolicy = p.config.LIDeliveryX2SpoolReplayPolicy
	clientConfig.X2SpoolReplayManifest = p.config.LIDeliveryX2SpoolReplayManifest
	clientConfig.X2SpoolExportManifest = p.config.LIDeliveryX2SpoolExportManifest
	clientConfig.X3SpoolDir = p.config.LIDeliveryX3SpoolDir
	clientConfig.X3SpoolMaxBytes = p.config.LIDeliveryX3SpoolMaxBytes
	clientConfig.X3SpoolKeyFile = p.config.LIDeliveryX3SpoolKeyFile
	clientConfig.X3SpoolKeyID = p.config.LIDeliveryX3SpoolKeyID
	clientConfig.X3SpoolReadKeys = p.config.LIDeliveryX3SpoolReadKeys
	clientConfig.X3SpoolReplayPolicy = p.config.LIDeliveryX3SpoolReplayPolicy
	clientConfig.X3SpoolReplayManifest = p.config.LIDeliveryX3SpoolReplayManifest
	clientConfig.X3SpoolExportManifest = p.config.LIDeliveryX3SpoolExportManifest
	clientConfig.SendTimeout = p.config.LIDeliverySendTimeout
	clientConfig.ShutdownTimeout = p.config.LIDeliveryShutdownTimeout
	return clientConfig
}

func (p *Processor) validateLIConfiguration() error {
	if p.liManager == nil {
		return nil
	}
	if _, err := x2x3.ParseTimestampFormat(p.config.LIDeliveryTimestampFormat); err != nil {
		return fmt.Errorf("invalid LI timestamp format: %w", err)
	}
	if _, err := li.ParseMatchedTargetFormat(p.config.LIDeliveryMatchedTargetFormat); err != nil {
		return fmt.Errorf("invalid LI matched target format: %w", err)
	}
	if err := p.liDeliveryConfig().Validate(); err != nil {
		return fmt.Errorf("invalid LI delivery limits: %w", err)
	}
	if p.config.LIDeliveryX2SpoolDir != "" && (p.liStorage == nil || p.liStorage.manager == nil) {
		return fmt.Errorf("LI X2 persistence requires configured delivery TLS credentials")
	}
	if p.config.LIDeliveryX3SpoolDir != "" {
		if p.liStorage == nil || p.liStorage.manager == nil || p.config.LIStateFile == "" || !p.config.LIADMFSyncOnStartup || p.config.LIADMFEndpoint == "" {
			return fmt.Errorf("LI X3 persistence requires delivery TLS, encrypted administrative state and ADMF startup synchronization")
		}
	}
	if p.config.LIDeliveryX2SpoolReplayManifest != "" && (!p.config.LIADMFSyncOnStartup || p.config.LIStateFile == "") {
		return fmt.Errorf("LI X2 replay manifest requires ADMF startup sync and persisted LI state")
	}
	if p.liStorage != nil && p.liStorage.client != nil && p.liStorage.client.Err() != nil {
		return fmt.Errorf("initialize LI delivery: %w", p.liStorage.client.Err())
	}
	return p.liManager.ValidateConfiguration()
}

// prepareLIStorage authenticates and retains all configured owners before
// outputs, target application, listeners, or administrative reconciliation.
func (p *Processor) prepareLIStorage() error {
	if p.liManager == nil {
		return nil
	}
	p.liStorage.once.Do(func() { p.liStorage.err = p.prepareLIStorageOnce() })
	return p.liStorage.err
}

func (p *Processor) prepareLIStorageOnce() error {
	if p.liStorage.iriProfileError != nil {
		return p.liStorage.iriProfileError
	}
	if err := p.prepareLIWireFormats(); err != nil {
		return err
	}
	// Construct the transport without starting connections or delivery workers.
	if p.config.LIDeliveryTLSCertFile != "" && p.config.LIDeliveryTLSKeyFile != "" {
		destConfig := delivery.DefaultConfig()
		destConfig.TLSCertFile = p.config.LIDeliveryTLSCertFile
		destConfig.TLSKeyFile = p.config.LIDeliveryTLSKeyFile
		destConfig.TLSCAFile = p.config.LIDeliveryTLSCAFile
		destConfig.InitialBackoff = p.config.LIDeliveryInitialBackoff
		destConfig.MaxBackoff = p.config.LIDeliveryMaxBackoff
		destConfig.KeepAliveIdle = p.config.LIDeliveryKeepAliveIdle
		destConfig.KeepAliveInterval = p.config.LIDeliveryKeepAliveInterval
		destConfig.KeepAliveCount = p.config.LIDeliveryKeepAliveCount
		destConfig.X2KeepaliveEnabled = p.config.LIDeliveryX2KeepaliveEnabled
		destConfig.X2KeepaliveTimeP1 = p.config.LIDeliveryX2KeepaliveTimeP1
		destConfig.X2KeepaliveTimeP2 = p.config.LIDeliveryX2KeepaliveTimeP2
		destConfig.X3KeepaliveEnabled = p.config.LIDeliveryX3KeepaliveEnabled
		destConfig.X3KeepaliveTimeP1 = p.config.LIDeliveryX3KeepaliveTimeP1
		destConfig.X3KeepaliveTimeP2 = p.config.LIDeliveryX3KeepaliveTimeP2
		destConfig.X2AcknowledgeInboundKeepalive = p.config.LIDeliveryX2AcknowledgeInboundKeepalive
		destConfig.X3AcknowledgeInboundKeepalive = p.config.LIDeliveryX3AcknowledgeInboundKeepalive
		destConfig.DeliveryFault = func(did uuid.UUID, err error) { p.liManager.ReportDeliveryError(did, 1, err.Error()) }
		if len(p.config.LIDeliveryTLSPinnedCert) > 0 {
			destConfig.TLSPinnedCerts = p.config.LIDeliveryTLSPinnedCert
		}

		var err error
		p.liStorage.manager, err = delivery.NewManager(destConfig)
		if err != nil {
			return fmt.Errorf("configure LI delivery transport: %w", err)
		} else {
			logger.Info("LI delivery transport configured",
				"cert", p.config.LIDeliveryTLSCertFile,
				"ca", p.config.LIDeliveryTLSCAFile,
			)
		}
	} else {
		logger.Warn("LI delivery TLS certs not configured, X2/X3 PDUs will be encoded but not delivered")
	}

	if err := p.liManager.PrepareAdministrativeStorage(); err != nil {
		return fmt.Errorf("authenticate LI administrative storage: %w", err)
	}
	if err := p.prepareLICorrelation(); err != nil {
		return err
	}
	if err := p.validateLIConfiguration(); err != nil {
		return fmt.Errorf("invalid LI configuration: %w", err)
	}
	if p.config.LIDeliveryX3SpoolDir != "" {
		epoch, err := uuid.NewRandom()
		if err != nil {
			return fmt.Errorf("allocate persistent LI capture identity: %w", err)
		}
		p.liStorage.captureEpoch = epoch
	}
	stateKeys, err := p.liManager.AdministrativeKeyring()
	if err != nil {
		return fmt.Errorf("read authenticated LI state keys: %w", err)
	}
	validateJournalKeys, err := p.storageKeyValidator(stateKeys)
	if err != nil {
		return fmt.Errorf("validate owned LI storage keys: %w", err)
	}
	if p.liStorage.manager != nil {
		config := p.liDeliveryConfig()
		config.AuthoritativeTaskAuthorization = true
		config.X2SpoolValidateKeys = validateJournalKeys
		config.X3SpoolValidateKeys = validateJournalKeys
		config.StateIncarnation = p.liManager.StateIncarnation()
		config.ProtectedStoragePaths = []string{p.config.FilterFile, p.config.LIStateFile, p.config.LICallCorrelation.StoreFile}
		if p.liStorage.correlationStore != nil {
			config.ProtectedStoragePaths = append(config.ProtectedStoragePaths, p.config.LICallCorrelation.StoreKeys.Active.File)
			for _, ref := range p.config.LICallCorrelation.StoreKeys.Prior {
				config.ProtectedStoragePaths = append(config.ProtectedStoragePaths, ref.File)
			}
		}
		if pin, err := p.liManager.RADIUSCorrelationStateFile(); err == nil && pin != "" {
			config.ProtectedStoragePaths = append(config.ProtectedStoragePaths, pin)
		}
		p.liStorage.client = delivery.NewClient(p.liStorage.manager, config)
		if err := p.liStorage.client.Err(); err != nil {
			return fmt.Errorf("initialize LI delivery: %w", err)
		}
		if p.config.LIDeliveryX3SpoolDir != "" || (p.config.LIDeliveryX2SpoolDir != "" && p.config.LIStateFile != "") {
			if err := p.liManager.SetDurableRevoker(p.liStorage.client.DurableRevoker()); err != nil {
				return err
			}
		}
		p.liManager.SetCommittedTaskCallback(func(task *li.InterceptTask) {
			p.liStorage.client.PublishX3TaskAuthorization(task)
		})
	}

	return nil
}

// startLIManager starts previously authenticated owners and reconciles policy.
func (p *Processor) startLIManager() (err error) {
	if p.liManager == nil {
		return nil
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, p.stopLIManager())
		}
	}()
	if err := p.prepareLIStorage(); err != nil {
		return err
	}
	if liDeliveryClient != nil {
		if err := liDeliveryClient.Err(); err != nil {
			return fmt.Errorf("initialize LI delivery: %w", err)
		}
		if p.config.LIDeliveryX2SpoolExportManifest != "" {
			if err := liDeliveryClient.ExportHeldJournalManifest(p.config.LIDeliveryX2SpoolExportManifest); err != nil {
				return fmt.Errorf("export LI X2 replay identities: %w", err)
			}
		}
		if err := liDeliveryClient.RestoreJournalSequences(liSequencer); err != nil {
			return fmt.Errorf("restore LI product sequences: %w", err)
		}
		if p.config.LIDeliveryX3SpoolExportManifest != "" {
			if err := liDeliveryClient.ExportHeldX3JournalManifest(p.config.LIDeliveryX3SpoolExportManifest); err != nil {
				return err
			}
		}
	}

	// Register destination callback to bridge new destinations to delivery manager
	if liDeliveryMgr != nil {
		p.liManager.SetDestinationCreatedCallback(func(dest *li.Destination) {
			if liDeliveryClient != nil {
				if err := liDeliveryClient.ReserveDestination(dest.DID); err != nil {
					logger.Error("LI destination capacity unavailable", "did", dest.DID, "error", err)
					return
				}
			}

			if err := liDeliveryMgr.AddDestination(dest); err != nil {
				logger.Warn("Failed to add delivery destination",
					"did", dest.DID,
					"address", dest.Address,
					"port", dest.Port,
					"error", err,
				)
			} else {
				logger.Info("Delivery destination added",
					"did", dest.DID,
					"address", dest.Address,
					"port", dest.Port,
				)
			}
		})
		p.liManager.SetDestinationModifiedCallback(func(dest *li.Destination) {
			if err := replaceLIDeliveryDestination(liDeliveryMgr, liDeliveryClient, dest); err != nil {
				logger.Warn("Failed to update delivery destination",
					"did", dest.DID,
					"address", dest.Address,
					"port", dest.Port,
					"error", err,
				)
			}
		})
		p.liManager.SetDestinationRemovedCallback(func(did uuid.UUID) {
			if liDeliveryClient != nil {
				liDeliveryClient.RemoveDestination(did)
			}
			if err := liDeliveryMgr.RemoveDestination(did); err != nil &&
				!errors.Is(err, delivery.ErrDestinationNotFound) {
				logger.Warn("Failed to remove delivery destination",
					"did", did,
					"error", err,
				)
			}
		})
	}

	// Start periodic cleanup of idle reorder buffers (no packets for 60s)
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-p.ctx.Done():
				return
			case <-ticker.C:
				liReorderBuffers.Range(func(key, value any) bool {
					cleanupLIReorderBuffer(key, value.(*delivery.ReorderBuffer), 60*time.Second)
					return true
				})
			}
		}
	}()

	// Start the LI Manager (syncs tasks/destinations from ADMF)
	p.startLICorrelationMaintenance()
	p.liStorage.started.Store(true)
	if err := p.liManager.Start(); err != nil {
		return err
	}

	// Bridge existing destinations from LI Manager registry to delivery manager
	if liDeliveryMgr != nil {
		if err := p.liManager.VisitDestinations(func(dest *li.Destination) error {
			if liDeliveryClient != nil {
				if err := liDeliveryClient.ReserveDestination(dest.DID); err != nil {
					return fmt.Errorf("reserve LI delivery destination %s: %w", dest.DID, err)
				}
			}
			if err := liDeliveryMgr.AddDestination(dest); err != nil && !errors.Is(err, delivery.ErrDestinationExists) {
				logger.Warn("Failed to add delivery destination",
					"did", dest.DID,
					"address", dest.Address,
					"port", dest.Port,
					"error", err,
				)
			} else {
				logger.Info("Delivery destination added",
					"did", dest.DID,
					"address", dest.Address,
					"port", dest.Port,
				)
			}
			return nil
		}); err != nil {
			return err
		}
	}

	if liDeliveryClient != nil && p.config.LIDeliveryX2SpoolReplayManifest != "" {
		if err := liDeliveryClient.ReplayJournalManifest(p.config.LIDeliveryX2SpoolReplayManifest, func(record delivery.JournalRecord) bool {
			if !p.liManager.ReplayTaskAuthorized(record.XID, record.TaskGeneration) {
				return false
			}
			task, err := p.liManager.GetTaskDetails(record.XID)
			if err != nil || !task.IsActive() || task.ActivationGeneration != record.TaskGeneration {
				return false
			}
			found := false
			for _, did := range task.DestinationIDs {
				if did == record.DID {
					found = true
					break
				}
			}
			if !found {
				return false
			}
			dest, err := liDeliveryMgr.GetDestination(record.DID)
			return err == nil && li.DestinationDeliveryGeneration(dest) == record.DestinationGeneration
		}); err != nil {
			return fmt.Errorf("authorize LI X2 replay: %w", err)
		}
	}
	if liDeliveryClient != nil && p.config.LIDeliveryX3SpoolReplayManifest != "" {
		if err := liDeliveryClient.ReplayX3JournalManifest(p.config.LIDeliveryX3SpoolReplayManifest, p.authorizePersistentX3Replay); err != nil {
			return fmt.Errorf("authorize LI X3 replay: %w", err)
		}
	}
	// No transport claims can begin until administrative recovery and replay
	// reconciliation have both completed.
	if liDeliveryMgr != nil {
		liDeliveryMgr.Start()
	}
	if liDeliveryClient != nil {
		liDeliveryClient.Start()
	}
	return nil
}

// cleanupLIReorderBuffer retires only the buffer observed by the idle sweep.
// A lifecycle transition can replace the map entry while Stop flushes callbacks.
func cleanupLIReorderBuffer(key any, buf *delivery.ReorderBuffer, maxIdle time.Duration) {
	lastUsed := buf.LastUsed()
	if lastUsed.IsZero() || time.Since(lastUsed) > maxIdle {
		buf.Stop()
		liReorderBuffers.CompareAndDelete(key, buf)
		logger.Debug("Cleaned up idle reorder buffer", "key", key)
		return
	}
	if buf.CleanupIdleStreams(maxIdle) {
		buf.Stop()
		liReorderBuffers.CompareAndDelete(key, buf)
	}
}

// stopLIManager stops the LI Manager and delivery client.
// Called during processor shutdown.
func (p *Processor) stopLIManager() (result error) {
	p.closeLIRADIUS()
	if p.liStorage != nil {
		p.liStorage.correlationStopOnce.Do(func() {
			if p.liStorage.correlationStop != nil {
				close(p.liStorage.correlationStop)
			}
		})
		if p.liStorage.correlation != nil {
			ctx, cancel := context.WithTimeout(context.Background(), p.config.LICallCorrelation.Normalized().ShutdownTimeout)
			// Close fences publication immediately and waits on the same physical
			// owner as maintenance. A maintenance Save must not delay entering it.
			result = errors.Join(result, p.liStorage.correlation.CloseContext(ctx))
			if p.liStorage.correlationDone != nil {
				select {
				case <-p.liStorage.correlationDone:
				case <-ctx.Done():
					result = errors.Join(result, ctx.Err())
				}
			}
			cancel()
		}
	}
	if p.liManager == nil {
		return result
	}
	if p.config.LIDeliveryX3SpoolDir != "" && p.liStorage != nil && p.liStorage.published {
		// Call admissions/packet producers were joined by Processor.Shutdown.
		// Keep current policy and the journal alive through all accepted callbacks.
		liReorderBuffers.Range(func(key, value any) bool {
			buffer := value.(*delivery.ReorderBuffer)
			buffer.Stop()
			buffer.Wait()
			liReorderBuffers.CompareAndDelete(key, buffer)
			return true
		})
		if liReorderWorkers != nil {
			liReorderWorkers.Wait()
		}
		if liDeliveryClient != nil {
			result = errors.Join(result, liDeliveryClient.CloseAllCaptures(context.Background()))
			result = errors.Join(result, liDeliveryClient.FlushPersistence(context.Background()))
		}
	}
	if p.liStorage != nil && !p.liStorage.started.Load() {
		result = errors.Join(result, p.liManager.ReleasePreparedAdministrativeStorage())
	} else {
		p.liManager.Stop()
	}
	if p.liStorage != nil {
		if p.liStorage.client != nil {
			p.liStorage.client.Stop()
		}
		if p.liStorage.manager != nil {
			p.liStorage.manager.Stop()
		}
		if !p.liStorage.published {
			return result
		}
	}
	var reorderBuffers []*delivery.ReorderBuffer
	liReorderBuffers.Range(func(key, value any) bool {
		buffer := value.(*delivery.ReorderBuffer)
		reorderBuffers = append(reorderBuffers, buffer)
		buffer.Stop()
		liReorderBuffers.Delete(key)
		return true
	})

	for _, buffer := range reorderBuffers {
		buffer.Wait()
	}
	if liReorderWorkers != nil {
		liReorderWorkers.Wait()
	}

	if liDeliveryClient != nil {
		liDeliveryClient.Stop()
	}
	if liDeliveryMgr != nil {
		liDeliveryMgr.Stop()
	}
	liMediaDirection.Close()
	return result
}

// processLIPacket processes a packet through the LI system.
// Called from processBatch() for each packet that may have LI relevance.
//
// Note: Currently this is a placeholder. Full filter ID plumbing requires:
// 1. Hunters to include matched filter IDs in packet batches
// 2. LocalSource to use MatchPacketWithIDs and include filter IDs
// This will be implemented in a subsequent step.
func (p *Processor) processLIPacket(pkt *types.PacketDisplay, matchedFilterIDs []string) {
	p.processLIPacketWithProvenance(pkt, matchedFilterIDs, nil)
}

func (p *Processor) processLIPacketWithProvenance(pkt *types.PacketDisplay, directFilterIDs, inheritedFilterIDs []string) {
	p.processLIPacketWithAdmission(pkt, directFilterIDs, inheritedFilterIDs, nil)
}

func (p *Processor) processLIPacketWithAdmission(pkt *types.PacketDisplay, directFilterIDs, inheritedFilterIDs []string, admission *CallAdmission, capturePolicy ...[]byte) {
	p.processLIPacketWithAdmissionAndDedup(pkt, directFilterIDs, inheritedFilterIDs, admission, nil, capturePolicy...)
}

func (p *Processor) processLIPacketWithAdmissionAndDedup(pkt *types.PacketDisplay, directFilterIDs, inheritedFilterIDs []string, admission *CallAdmission, observation *packetdedup.Observation, capturePolicy ...[]byte) {
	p.processLIPacketWithCaptureOrigin(pkt, directFilterIDs, inheritedFilterIDs, admission, observation, false, nil, capturePolicy...)
}

// localObservation may only be set by the private trusted local-capture adapter.
func (p *Processor) processLIPacketWithCaptureOrigin(pkt *types.PacketDisplay, directFilterIDs, inheritedFilterIDs []string, admission *CallAdmission, observation *packetdedup.Observation, localObservation bool, signalingEvent *sip.Event, capturePolicy ...[]byte) {
	if p.filterProcessingBlocked() {
		return
	}
	if p.liManager == nil || !p.liManager.IsEnabled() {
		return
	}
	if observation != nil && p.packetDuplicates != nil {
		p.liStorage.packetDedup.Store(pkt, *observation)
		defer p.liStorage.packetDedup.Delete(pkt)
	}
	if p.config.LIDeliveryX3SpoolDir != "" && pkt != nil && pkt.VoIPData != nil && pkt.VoIPData.IsRTP {
		if p.callLifecycle != nil && p.callLifecycle.Err() != nil {
			recordBufferedX3Discard(1)
			return
		}
		if pkt.VoIPData.CallID == "" {
			provenance, err := p.newRTPProvenance(pkt)
			if err != nil {
				recordBufferedX3Discard(1)
				return
			}
			p.liStorage.packetProvenance.Store(pkt, provenance)
			defer p.liStorage.packetProvenance.Delete(pkt)
		}
	}
	// Finalization cleanup may already have removed the call's inherited LI
	// filter, so account and reject terminal media before task lookup. The packet
	// callback performs the admission that covers encoding for live calls.
	if admission == nil && pkt != nil && pkt.VoIPData != nil && pkt.VoIPData.IsRTP && pkt.VoIPData.CallID != "" && p.callLifecycle != nil {
		probeAdmission, err := p.callLifecycle.Admit(liCaptureCallKey(pkt, admission))
		if err != nil {
			recordLateX3Suppression(pkt.VoIPData.CallID, 0, "pipeline_admission")
			return
		}
		probeAdmission.Release()
	}
	provenance, ok := p.liPacketProvenance(pkt, directFilterIDs, inheritedFilterIDs, localObservation, signalingEvent, capturePolicy...)
	if !ok {
		return
	}
	if admission != nil {
		p.liPacketAdmissions.Store(pkt, admission)
		defer p.liPacketAdmissions.Delete(pkt)
	}
	p.liManager.ProcessPacketWithProvenance(pkt, provenance)
}

func (p *Processor) liPacketProvenance(pkt *types.PacketDisplay, directFilterIDs, inheritedFilterIDs []string, localObservation bool, signalingEvent *sip.Event, capturePolicy ...[]byte) (li.PacketFilterProvenance, bool) {
	var localAuthority *li.HandoverAuthority
	if localObservation {
		selected, authority, ok := p.localSIPSelection(pkt)
		if !ok {
			return li.PacketFilterProvenance{}, false
		}
		directFilterIDs, inheritedFilterIDs = selected, nil
		localAuthority = authority
	}
	provenance := li.PacketFilterProvenance{
		CaptureAuthority:   localAuthority,
		DirectFilterIDs:    directFilterIDs,
		InheritedFilterIDs: inheritedFilterIDs,
	}
	if len(capturePolicy) > 0 && len(capturePolicy[0]) > 0 {
		var selectionProof []byte
		if len(capturePolicy) > 1 {
			selectionProof = capturePolicy[1]
		}
		authority, err := p.liSelectionCaptureAuthority(pkt, directFilterIDs, inheritedFilterIDs, capturePolicy[0], selectionProof)
		if err != nil {
			return li.PacketFilterProvenance{}, false
		}
		provenance.CaptureAuthority = authority
	} else if p.config.LIHandover.Enabled && !localObservation {
		// An explicitly enabled LI owner never falls back to unsigned old IDs.
		return li.PacketFilterProvenance{}, false
	}
	if signalingEvent != nil && !localObservation {
		// Match current task filters against the strictly parsed packet. Keep
		// only direct IDs from the accepted capture, so expired inherited
		// ownership cannot authorize the signaling.
		selected, current, err := p.liManager.SelectLocalSIP(*signalingEvent, pkt.NodeID)
		if err != nil {
			return li.PacketFilterProvenance{}, false
		}
		provenance.DirectFilterIDs = slices.DeleteFunc(selected, func(id string) bool {
			return !slices.Contains(directFilterIDs, id)
		})
		if len(provenance.DirectFilterIDs) == 0 {
			return li.PacketFilterProvenance{}, false
		}
		provenance.InheritedFilterIDs = nil
		if provenance.CaptureAuthority == nil {
			provenance.CaptureAuthority = current
		}
	}
	if pkt != nil && pkt.VoIPData != nil && pkt.VoIPData.IsRTP && len(inheritedFilterIDs) > 0 {
		// The capture pipeline stamps Call-ID only after authoritative endpoint
		// resolution, and inherited IDs come from that same single call cache.
		provenance.AuthoritativeCallID = pkt.VoIPData.CallID
		provenance.InheritedFromCallID = pkt.VoIPData.CallID
	}
	return provenance, true
}

// observeRejectedRetryLISignaling tracks only independently authorized SIP
// transaction evidence. It leaves delivery to the ordered LI pass, which
// checks current task authorization again.
func (p *Processor) observeRejectedRetryLISignaling(batch *source.PacketBatch, index int, pkt *data.CapturedPacket, clockOwner string) bool {
	if p.filterProcessingBlocked() {
		return false
	}
	display, event, localObservation := p.batchLIPacket(batch, index, pkt, true)
	if event == nil || event.ReliableHeaderEvidence.Conflicts.CSeq ||
		event.DuplicateReliableHeaders.CSeq && !event.ReliableHeaderEvidence.CSeqValid {
		return false
	}
	var capturePolicy [][]byte
	if !localObservation {
		proof, err := capturedMediaProof(pkt)
		if err != nil {
			logger.Warn("LI capture evidence rejected", "error", err)
			return false
		}
		capturePolicy = [][]byte{batch.SignedCapturePolicy, proof}
	}
	if _, ok := p.liPacketProvenance(display, liDirectFilterIDs(pkt), pkt.InheritedMatchedFilterIds, localObservation, event, capturePolicy...); !ok {
		return false
	}
	return p.callAggregator.ObserveRejectedRetrySIP(&data.SIPMetadata{
		CallId:       display.CaptureCallKey,
		Method:       event.Method,
		ResponseCode: uint32(event.ResponseCode), // #nosec G115 -- parsed SIP uses zero for requests and 100–699 for responses
		CseqMethod:   event.CSeqMethod,
		CseqNumber:   event.CSeqNumber,
		ViaBranch:    event.ViaBranch,
		FromTag:      event.FromTag,
		ToTag:        event.ToTag,
	}, clockOwner)
}

// isLIEnabled returns whether LI is enabled on this processor.
func (p *Processor) isLIEnabled() bool {
	return p.liManager != nil && p.liManager.IsEnabled()
}

// LIEncodingStats contains X2/X3 encoding statistics.
type LIEncodingStats struct {
	CounterEpoch               string
	CountersSaturated          bool
	PolicyCounterEpoch         string
	PolicyCountersSaturated    bool
	DirectionCounterEpoch      string
	DirectionCountersSaturated bool
	IRIPolicySuppressed        uint64
	IRIPolicyErrors            uint64
	X2Encoded                  uint64
	X2Errors                   uint64
	X2Skipped                  uint64
	X3Encoded                  uint64
	X3Errors                   uint64
	X3Skipped                  uint64
	NoEncoder                  uint64

	// DirectionResolvedMedia counts RTP streams (SSRCs) whose Payload Direction
	// was derived from the call's observed signalling.
	DirectionResolvedMedia uint64
	// DirectionUnknownRTP counts RTP packets delivered without a direction.
	DirectionUnknownRTP   uint64
	X3FinalizedSuppressed uint64
	X3BufferedDiscarded   uint64
}

// getLIEncodingStats returns current LI encoding statistics.
func (p *Processor) getLIEncodingStats() LIEncodingStats {
	stats := snapshotLIEncodingCounters()
	dirStats := liMediaDirection.Stats()
	stats.DirectionCounterEpoch, stats.DirectionCountersSaturated = dirStats.CounterEpoch, dirStats.CountersSaturated
	stats.DirectionResolvedMedia, stats.DirectionUnknownRTP = dirStats.ResolvedFromMedia, dirStats.UnknownRTP
	return stats
}

func (p *Processor) populateLIEncodingStats(dst *management.ProcessorStats) {
	if dst == nil || !p.isLIEnabled() {
		return
	}
	populateLIEncodingStatsSnapshot(dst, p.getLIEncodingStats(), p.liManager.Stats())
	if p.packetSource != nil {
		populateLISourceAttributionStats(dst.LiEncoding, p.packetSource.Stats())
	}
}

// This is an alias of three existing native source counters. A receipt source
// cannot qualify remote hunter attribution, and shared source overflow does not
// identify which of these (or other source diagnostics) reached its maximum.
func populateLISourceAttributionStats(dst *management.LIEncodingStats, stats source.Stats) {
	dst.RtpOwnershipUnresolved = stats.RTPOwnershipUnresolved
	dst.RtpOwnershipAmbiguous = stats.RTPOwnershipAmbiguous
	dst.IdentityInheritanceSuppressed = stats.IdentityInheritanceSuppressed
	dst.SourceCounters = nil
	if stats.CountersSaturatedKnown {
		dst.SourceCounters = deliveryCounterMetadata(stats.CounterEpoch, stats.CountersSaturated)
	}
}

// Each owner supplies an independent diagnostic snapshot. Mapping these values
// does not confer a shared lifetime on source, policy or administrative state.
func populateLIEncodingStatsSnapshot(dst *management.ProcessorStats, stats LIEncodingStats, managerStats li.ManagerStats) {
	dst.LiIriPolicy = &management.LIIRIPolicyStats{
		DiagnosticCounters: deliveryCounterMetadata(stats.PolicyCounterEpoch, stats.PolicyCountersSaturated),
		Objects:            uint64(managerStats.IRIPolicy.Objects),          // #nosec G115 -- bounded nonnegative map counts
		Policies:           uint64(managerStats.IRIPolicy.Policies),         // #nosec G115 -- bounded nonnegative map counts
		Rules:              uint64(managerStats.IRIPolicy.Rules),            // #nosec G115 -- bounded nonnegative map counts
		ConfirmedObjects:   uint64(managerStats.IRIPolicy.ConfirmedObjects), // #nosec G115 -- bounded nonnegative map counts
		Suppressed:         stats.IRIPolicySuppressed,
		EvaluationErrors:   stats.IRIPolicyErrors,
	}
	dst.LiStartupSync = &management.LIStartupSyncStats{
		DiagnosticCounters: deliveryCounterMetadata(managerStats.StartupSync.CounterEpoch, managerStats.StartupSync.CountersSaturated),
		State:              string(managerStats.StartupSync.State),
		Attempts:           managerStats.StartupSync.Attempts,
		LastFailure:        managerStats.StartupSync.LastFailure,
	}
	if !managerStats.StartupSync.LastAttempt.IsZero() {
		dst.LiStartupSync.LastAttempt = managerStats.StartupSync.LastAttempt.UTC().Format(time.RFC3339Nano)
	}
	if !managerStats.StartupSync.RecoveredAt.IsZero() {
		dst.LiStartupSync.RecoveredAt = managerStats.StartupSync.RecoveredAt.UTC().Format(time.RFC3339Nano)
	}
	dst.LiReconciliation = mapLISnapshotSyncStats(managerStats.SnapshotSync)
	dst.LiDefinitions = &management.LIDefinitionStats{
		DiagnosticCounters: deliveryCounterMetadata(managerStats.Definitions.CounterEpoch, managerStats.Definitions.CountersSaturated),
		Incomplete:         managerStats.Definitions.Incomplete,
		PullOnly:           managerStats.Definitions.PullOnly,
		Conflicts:          managerStats.Definitions.Conflicts,
		UnknownWindows:     managerStats.Definitions.UnknownWindows,
		OpenEnded:          managerStats.Definitions.OpenEnded,
		Repairs:            managerStats.Definitions.Repairs,
	}
	dst.LiEncoding = &management.LIEncodingStats{
		InheritedCounters:            deliveryCounterMetadata(managerStats.InheritedCounterEpoch, managerStats.InheritedCountersSaturated),
		DiagnosticCounters:           deliveryCounterMetadata(stats.CounterEpoch, stats.CountersSaturated),
		DirectionCounters:            deliveryCounterMetadata(stats.DirectionCounterEpoch, stats.DirectionCountersSaturated),
		X2Encoded:                    stats.X2Encoded,
		X2Errors:                     stats.X2Errors,
		X2Skipped:                    stats.X2Skipped,
		X3Encoded:                    stats.X3Encoded,
		X3Errors:                     stats.X3Errors,
		X3Skipped:                    stats.X3Skipped,
		NoEncoder:                    stats.NoEncoder,
		DirectionResolvedMedia:       stats.DirectionResolvedMedia,
		DirectionUnknownRtp:          stats.DirectionUnknownRTP,
		X3FinalizedOrStaleSuppressed: stats.X3FinalizedSuppressed,
		X3BufferedDiscarded:          stats.X3BufferedDiscarded,
		InheritedProvenanceRejected:  managerStats.InheritedProvenanceRejected,
	}
}

// replaceLIDeliveryDestination revokes the previous endpoint before reserving and
// activating its replacement. A previously capacity-refused destination may not
// exist in the delivery manager, so replacement must also support first activation.
func replaceLIDeliveryDestination(manager *delivery.Manager, client *delivery.Client, dest *li.Destination) error {
	current, err := manager.GetDestination(dest.DID)
	if err == nil && li.DestinationDeliveryGeneration(current) == li.DestinationDeliveryGeneration(dest) {
		// X1 retries and descriptive edits do not revoke a delivery incarnation.
		// Keep its queued product, replay authorization, and transport owners.
		return nil
	}
	if err != nil && !errors.Is(err, delivery.ErrDestinationNotFound) {
		return err
	}
	if err := manager.RemoveDestination(dest.DID); err != nil && !errors.Is(err, delivery.ErrDestinationNotFound) {
		return err
	}
	if client != nil {
		client.RemoveDestination(dest.DID)
		if err := client.ReserveDestination(dest.DID); err != nil {
			return fmt.Errorf("reserve replacement delivery destination: %w", err)
		}
	}
	if err := manager.AddDestination(dest); err != nil {
		if client != nil {
			client.RemoveDestination(dest.DID)
		}
		return err
	}
	return nil
}

// logLITaskDeactivation records only administrative identity and the actual cause.
func logLITaskDeactivation(task *li.InterceptTask, reason li.DeactivationReason) {
	fields := []any{"xid", task.XID, "reason", strings.ToLower(reason.String())}
	if reason == li.DeactivationReasonExpired {
		fields = append(fields, "end_time", task.EndTime)
	}
	logger.Info("LI task deactivated", fields...)
}

// mapLISnapshotSyncStats copies the bounded diagnostic snapshot; UUID detail is
// status-only and never becomes a metric label.
func mapLISnapshotSyncStats(status li.SnapshotSyncStatus) *management.LIReconciliationStats {
	result := &management.LIReconciliationStats{
		DiagnosticCounters: deliveryCounterMetadata(status.CounterEpoch, status.CountersSaturated),
		Source:             status.Source, State: status.State, Attempts: status.Attempts,
		TaskFailures: status.TaskFailures, DestinationFailures: status.DestinationFailures,
		TotalFailures: status.TotalFailures, FailuresTruncated: status.FailuresTruncated,
		TaskOrphanRemovalSuppressed:        status.TaskOrphanRemovalSuppressed,
		DestinationOrphanRemovalSuppressed: status.DestinationOrphanRemovalSuppressed,
		WarningsSuppressed:                 status.WarningsSuppressed,
	}
	if !status.LastAttempt.IsZero() {
		result.LastAttempt = status.LastAttempt.UTC().Format(time.RFC3339Nano)
	}
	for _, failure := range status.Failures {
		result.Failures = append(result.Failures, &management.LIReconciliationFailure{Kind: failure.Kind, Category: failure.Category, EntryIndex: int32(failure.EntryIndex), Uuid: failure.UUID})
	}
	return result
}

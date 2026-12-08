//go:build processor || tap || all

package processor

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/voip"
)

// CallCompletionMonitorConfig configures the call completion monitor
type CallCompletionMonitorConfig struct {
	GracePeriod     time.Duration    // Time to wait after call ends before closing PCAP (default: 5s)
	CheckInterval   time.Duration    // How often to check for ended calls (default: 1s)
	RTPWaitTimeout  time.Duration    // Max time to wait for RTP after grace period (default: 60s)
	ClosedCallTTL   time.Duration    // Time to retain completed call IDs for suppression (default: 1h)
	RetryWindow     time.Duration    // Time to await a distinct INVITE after a retryable failure (default: 2m)
	DiversionWindow time.Duration    // Time to await a new branch after diversion (unset uses GracePeriod)
	Now             func() time.Time // Decision clock; defaults to time.Now
}

// DefaultCallCompletionMonitorConfig returns default configuration
func DefaultCallCompletionMonitorConfig() *CallCompletionMonitorConfig {
	return &CallCompletionMonitorConfig{
		GracePeriod:    5 * time.Second,
		CheckInterval:  1 * time.Second,
		RTPWaitTimeout: 60 * time.Second,
		ClosedCallTTL:  1 * time.Hour,
		RetryWindow:    2 * time.Minute,
	}
}

// pendingCallInfo tracks timing for a call pending closure
type pendingCallInfo struct {
	outputGeneration    uint64
	nativePortLifetime  *callregistry.Lifetime
	scheduledAt         time.Time // When the call was first scheduled for closure
	rtpExpected         bool      // Whether RTP is expected (call was ACTIVE)
	reason              CallFinalizationReason
	attemptVersion      uint64
	retryFailure        bool
	awaitedContinuation bool
	deadlineBound       bool
}

// VoIPPortCleaner is an interface for cleaning up VoIP port-to-call mappings.
// This is implemented by the voip processor to clean up RTP port associations
// when calls end.
type VoIPPortCleaner interface {
	CleanupCallPorts(callID string)
}

// CallCompletionMonitor monitors call state and closes PCAP files after grace period
type CallCompletionMonitor struct {
	nativeLiveClock atomic.Pointer[observationclock.Clock]
	config          *CallCompletionMonitorConfig
	aggregator      *voip.CallAggregator
	pcapManager     *PcapWriterManager
	lifecycle       *CallLifecycleRegistry
	voipCleaner     VoIPPortCleaner             // Optional voip processor for port cleanup
	pendingClose    map[string]*pendingCallInfo // callID -> pending closure info
	mu              sync.Mutex
	transitionMu    sync.Mutex
	finishingScope  string // protected by transitionMu; one joined capture boundary at a time
	now             func() time.Time
	checkTicker     *time.Ticker
	stopChan        chan struct{}
	wg              sync.WaitGroup
	startOnce       sync.Once
	stopOnce        sync.Once
	cleanerOnce     sync.Once
}

// NewCallCompletionMonitor creates a new call completion monitor
func NewCallCompletionMonitor(
	config *CallCompletionMonitorConfig,
	aggregator *voip.CallAggregator,
	pcapManager *PcapWriterManager,
) *CallCompletionMonitor {
	return NewCallCompletionMonitorWithLifecycle(config, aggregator, pcapManager, nil)
}

// NewCallCompletionMonitorWithLifecycle creates a monitor whose terminal call
// decisions are owned by lifecycle, independently of whether PCAP output exists.
func NewCallCompletionMonitorWithLifecycle(
	config *CallCompletionMonitorConfig,
	aggregator *voip.CallAggregator,
	pcapManager *PcapWriterManager,
	lifecycle *CallLifecycleRegistry,
) *CallCompletionMonitor {
	if config == nil {
		config = DefaultCallCompletionMonitorConfig()
	}

	// Ensure reasonable defaults
	if config.GracePeriod <= 0 {
		config.GracePeriod = 5 * time.Second
	}
	if config.CheckInterval <= 0 {
		config.CheckInterval = 1 * time.Second
	}
	if config.RTPWaitTimeout <= 0 {
		config.RTPWaitTimeout = 60 * time.Second
	}
	if config.ClosedCallTTL <= 0 {
		config.ClosedCallTTL = 1 * time.Hour
	}
	if config.RetryWindow <= 0 {
		config.RetryWindow = 2 * time.Minute
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if aggregator != nil {
		aggregator.SetRetryWindow(config.RetryWindow)
		aggregator.SetDiversionWindow(config.DiversionWindow)
		aggregator.SetCancellationGrace(config.GracePeriod)
		aggregator.SetClock(config.Now)
	}
	if lifecycle == nil && pcapManager != nil {
		lifecycle = pcapManager.Lifecycle()
	}
	if lifecycle == nil {
		lifecycle = NewCallLifecycleRegistry(CallLifecycleConfig{TombstoneTTL: config.ClosedCallTTL})
	}
	// Preserve the monitor's retention knob on the shared terminal authority,
	// including the compatibility path where the PCAP manager supplied it.
	lifecycle.mu.Lock()
	lifecycle.tombstoneTTL = config.ClosedCallTTL
	lifecycle.mu.Unlock()
	if aggregator != nil {
		lifecycle.Subscribe(func(event CallFinalizationEvent) {
			aggregator.MarkFinalized(event.CallID)
		})
	}

	return &CallCompletionMonitor{
		config:       config,
		aggregator:   aggregator,
		pcapManager:  pcapManager,
		lifecycle:    lifecycle,
		pendingClose: make(map[string]*pendingCallInfo),
		now:          config.Now,
		stopChan:     make(chan struct{}),
	}
}

// ProcessPacket serializes call-state transitions with finalization decisions.
func (m *CallCompletionMonitor) ProcessPacket(packet *data.CapturedPacket, sourceID string) bool {
	return m.ProcessPacketScopedAnalysis(packet, sourceID, "")
}

func (m *CallCompletionMonitor) ProcessPacketScopedAnalysis(packet *data.CapturedPacket, sourceID, analysisScope string) bool {
	return m.processPacketAnalysis(packet, sourceID, analysisScope, analysisScope, false)
}

// ProcessPacketAnalysis consumes an explicitly registered capture owner while
// keeping file correlation identity separate from its shared retention clock.
func (m *CallCompletionMonitor) ProcessPacketAnalysis(packet *data.CapturedPacket, sourceID, namespace, clockOwner string) bool {
	return m.processPacketAnalysis(packet, sourceID, namespace, clockOwner, true)
}

func (m *CallCompletionMonitor) processPacketAnalysis(packet *data.CapturedPacket, sourceID, namespace, clockOwner string, strict bool) bool {
	if m == nil || m.aggregator == nil || packet == nil || packet.Metadata == nil {
		return false
	}
	m.transitionMu.Lock()
	defer m.transitionMu.Unlock()
	if strict && !m.aggregator.CanProcessPacketAnalysis(packet, namespace, clockOwner) {
		return false
	}
	if sip := packet.Metadata.Sip; sip != nil && m.lifecycle != nil && (m.lifecycle.HasCompletedCall(sip.CallId) || m.aggregator.WasFinalized(sip.CallId)) {
		if !m.aggregator.CanRestartInvite(sip) {
			return false
		}
		var admission *CallAdmission
		var err error
		if m.lifecycle.HasCompletedCall(sip.CallId) {
			admission, err = m.lifecycle.RestartInvite(sip.CallId)
		} else {
			admission, err = m.lifecycle.StartInviteAfterExpiry(sip.CallId)
		}
		if err != nil {
			return false
		}
		m.aggregator.ResetCall(sip.CallId)
		m.mu.Lock()
		delete(m.pendingClose, sip.CallId)
		m.mu.Unlock()
		admission.Release()
	}
	if !m.aggregator.AcceptSIP(packet.Metadata.Sip) {
		return false
	}
	if !m.aggregator.AcceptRTP(packet) {
		return false
	}
	if strict {
		if !m.aggregator.ProcessPacketAnalysis(packet, sourceID, namespace, clockOwner) {
			return false
		}
	} else {
		m.aggregator.ProcessPacketScopedAnalysis(packet, sourceID, namespace)
	}
	if packet.Metadata == nil || packet.Metadata.Sip == nil {
		return true
	}
	callID := packet.Metadata.Sip.CallId
	call, exists := m.aggregator.GetCall(callID)
	if !exists {
		return true
	}
	m.mu.Lock()
	if pending := m.pendingClose[callID]; pending != nil && pending.attemptVersion != call.AttemptVersion {
		delete(m.pendingClose, callID)
	}
	if call.HasCompletionDeadline() && m.pendingClose[callID] == nil {
		m.scheduleObservedCloseLocked(*call, m.callDecisionTime(callID))
	}
	m.mu.Unlock()
	return true
}

func (m *CallCompletionMonitor) callDecisionTime(callID string) time.Time {
	// Native completion can arrive before the first central packet or after
	// aggregate eviction. Its checked physical key still selects the same clock.
	if clock := m.nativeLiveClock.Load(); clock != nil {
		if scope, _, ok := splitScopedCallKey(callID); ok && strings.HasPrefix(scope, liveCallScopePrefix) {
			return clock.Now()
		}
	}
	if m.aggregator != nil {
		return m.aggregator.DecisionTime(callID)
	}
	return m.now()
}

// Start begins monitoring call completions
func (m *CallCompletionMonitor) Start() {
	if m == nil || m.aggregator == nil || m.lifecycle == nil {
		return
	}

	m.startOnce.Do(func() {
		m.checkTicker = time.NewTicker(m.config.CheckInterval)
		m.wg.Add(1)
		go m.monitorLoop()
		logger.Info("Call completion monitor started",
			"grace_period", m.config.GracePeriod,
			"check_interval", m.config.CheckInterval,
			"rtp_wait_timeout", m.config.RTPWaitTimeout)
	})
}

// Stop stops the monitor
func (m *CallCompletionMonitor) Stop() {
	if m == nil {
		return
	}

	m.stopOnce.Do(func() {
		close(m.stopChan)
		if m.checkTicker != nil {
			m.checkTicker.Stop()
		}
		m.wg.Wait()
		logger.Info("Call completion monitor stopped")
	})
}

// SetVoIPPortCleaner sets an optional VoIP port cleaner for cleanup when calls end.
// This is used in tap mode where the voip processor maintains its own port mappings.
func (m *CallCompletionMonitor) SetVoIPPortCleaner(cleaner VoIPPortCleaner) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.voipCleaner = cleaner
	m.mu.Unlock()
	if m.lifecycle != nil {
		m.cleanerOnce.Do(func() {
			m.lifecycle.Subscribe(func(event CallFinalizationEvent) {
				m.mu.Lock()
				currentCleaner := m.voipCleaner
				m.mu.Unlock()
				if event.nativePortLifetime != nil {
					if scoped, ok := currentCleaner.(replayCallPortCleaner); ok {
						scoped.cleanupLivePortLifetime(event.CallID, *event.nativePortLifetime)
					}
				} else if currentCleaner != nil {
					currentCleaner.CleanupCallPorts(event.CallID)
				}
			})
		})
	}
}

// monitorLoop periodically checks for ended calls and closes PCAP files
func (m *CallCompletionMonitor) monitorLoop() {
	defer m.wg.Done()

	for {
		select {
		case <-m.checkTicker.C:
			m.checkEndedCalls()
			m.processPendingClose()
			m.sweepIdleWriters()
		case <-m.stopChan:
			// Shutdown is not protocol completion. The owning output manager
			// flushes live writers without firing completion hooks.
			m.discardAllPending()
			return
		}
	}
}

// checkEndedCalls looks for calls that have ended and schedules them for closure
func (m *CallCompletionMonitor) checkEndedCalls() {
	m.transitionMu.Lock()
	defer m.transitionMu.Unlock()
	// First, process timewait expiry to transition ENDING calls to ENDED
	// This is necessary because BYE puts calls in ENDING state with a timewait
	// period before transitioning to ENDED state.
	m.aggregator.ProcessTimewaitExpiry()

	calls := m.aggregator.GetCalls()

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, call := range calls {
		now := m.callDecisionTime(call.CallID)
		if m.aggregator.WasFinalized(call.CallID) {
			continue
		}
		// Skip if already closed
		if m.lifecycle.IsFinalized(call.CallID) {
			continue
		}

		// Skip if already pending close
		if _, pending := m.pendingClose[call.CallID]; pending {
			continue
		}

		// Check if call has ended (any terminal state)
		if call.State == voip.CallStateEnded || call.State == voip.CallStateFailed ||
			call.State == voip.CallStateCancelled || call.State == voip.CallStateBusy {
			m.scheduleObservedCloseLocked(call, now)
		}
	}
}

// Bind native and output lifetimes while the branch can still continue. A
// lookup at expiry may already see the old native lifetime as unavailable.
func (m *CallCompletionMonitor) scheduleObservedCloseLocked(call voip.AggregatedCall, at time.Time) {
	awaitedContinuation := call.HasContinuationDeadline()
	deadlineBound := call.HasCompletionDeadline()
	if deadlineBound {
		at = call.RetryDeadline
	}
	pending := &pendingCallInfo{
		scheduledAt:         at,
		rtpExpected:         call.State == voip.CallStateEnded || call.AwaitingForkAnswer(),
		reason:              CallFinalizationProtocolComplete,
		attemptVersion:      call.AttemptVersion,
		retryFailure:        call.State == voip.CallStateFailed && call.LastResponseCode == 503 && awaitedContinuation,
		awaitedContinuation: awaitedContinuation,
		deadlineBound:       deadlineBound,
	}
	if m.bindNativeFinalizationLocked(call.CallID, pending, m.livePortLifetimeLocked(call.CallID)) {
		m.pendingClose[call.CallID] = pending
	}
}

// ScheduleClose records an explicit lifecycle completion. This is the observer
// path used by instance-owned registries; polling remains temporarily for the
// processor aggregator until its Phase 5 orchestration migration.
func (m *CallCompletionMonitor) ScheduleClose(callID string, rtpExpected bool) {
	m.ScheduleCloseReason(callID, rtpExpected, CallFinalizationProtocolComplete)
}

// ScheduleCloseReason records completion while preserving its lifecycle cause.
func (m *CallCompletionMonitor) ScheduleCloseReason(callID string, rtpExpected bool, reason CallFinalizationReason) {
	m.scheduleCloseReason(callID, rtpExpected, reason, nil)
}

func (m *CallCompletionMonitor) livePortLifetimeLocked(key string) *callregistry.Lifetime {
	if cleaner, ok := m.voipCleaner.(replayCallPortCleaner); ok {
		return cleaner.livePortLifetime(key)
	}
	return nil
}

// A native terminal notification can precede the first output packet. Claim
// its exact output generation now, so a delayed decision cannot close a newer
// writer. The admission is released immediately and never blocks finalization.
func (m *CallCompletionMonitor) bindNativeFinalizationLocked(callID string, pending *pendingCallInfo, lifetime *callregistry.Lifetime) bool {
	if lifetime == nil || pending.nativePortLifetime != nil {
		return true
	}
	admission, err := m.lifecycle.Admit(callID)
	if err != nil {
		if !IsCallFinalized(err) {
			logger.Error("Cannot bind native call output generation", "error", err)
		}
		return false
	}
	pending.outputGeneration = admission.Generation()
	pending.nativePortLifetime = lifetime
	admission.Release()
	return true
}

func (m *CallCompletionMonitor) scheduleCloseReason(callID string, rtpExpected bool, reason CallFinalizationReason, nativePortLifetime *callregistry.Lifetime) {
	if m == nil || callID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lifecycle != nil && m.lifecycle.IsFinalized(callID) {
		return
	}
	if pending := m.pendingClose[callID]; pending != nil {
		if !m.bindNativeFinalizationLocked(callID, pending, nativePortLifetime) {
			delete(m.pendingClose, callID)
		}
		return
	}
	if nativePortLifetime == nil {
		nativePortLifetime = m.livePortLifetimeLocked(callID)
	}
	pending := &pendingCallInfo{scheduledAt: m.callDecisionTime(callID), rtpExpected: rtpExpected, reason: reason}
	if m.bindNativeFinalizationLocked(callID, pending, nativePortLifetime) {
		m.pendingClose[callID] = pending
	}
}

// processPendingClose closes PCAP files for calls whose grace period has expired
func (m *CallCompletionMonitor) processPendingClose() {
	m.transitionMu.Lock()
	defer m.transitionMu.Unlock()
	m.mu.Lock()
	type pendingFinalization struct {
		outputGeneration   uint64
		nativePortLifetime *callregistry.Lifetime
		callID             string
		reason             CallFinalizationReason
		attemptVersion     uint64
		retryFailure       bool
	}
	toClose := make([]pendingFinalization, 0)
	for callID, info := range m.pendingClose {
		now := m.callDecisionTime(callID)
		if info.attemptVersion != 0 && m.aggregator != nil {
			if call, exists := m.aggregator.GetCall(callID); !exists || call.AttemptVersion != info.attemptVersion || info.deadlineBound && !call.HasCompletionDeadline() {
				delete(m.pendingClose, callID)
				continue
			}
		}
		grace := m.config.GracePeriod
		if info.deadlineBound {
			grace = 0
		}
		gracePeriodExpired := !now.Before(info.scheduledAt.Add(grace))
		if !gracePeriodExpired {
			continue
		}

		// Check if we should close this call
		shouldClose := false
		reason := ""

		if !info.rtpExpected {
			// No RTP expected (failed call), close immediately after grace period
			shouldClose = true
			reason = "no RTP expected"
		} else if m.hasRTPPackets(callID) {
			// RTP expected and received, safe to close
			shouldClose = true
			reason = "RTP received"
		} else {
			// RTP expected but not yet received, check timeout
			timeoutExpired := !now.Before(info.scheduledAt.Add(m.config.RTPWaitTimeout))
			if timeoutExpired {
				shouldClose = true
				reason = "RTP wait timeout"
				logger.Warn("Closing call without RTP (timeout expired)",
					"call_id", callID,
					"waited", now.Sub(info.scheduledAt))
			}
			// Otherwise keep waiting
		}

		if shouldClose {
			toClose = append(toClose, pendingFinalization{outputGeneration: info.outputGeneration, nativePortLifetime: info.nativePortLifetime, callID: callID, reason: info.reason, attemptVersion: info.attemptVersion, retryFailure: info.retryFailure})
			logger.Debug("Call ready to close",
				"call_id", callID,
				"reason", reason,
				"rtp_expected", info.rtpExpected)
		}
	}

	// Remove from pending before releasing lock
	for _, pending := range toClose {
		delete(m.pendingClose, pending.callID)
	}
	m.mu.Unlock()

	// Close PCAP files outside the lock
	for _, pending := range toClose {
		if pending.attemptVersion != 0 && m.aggregator != nil {
			if call, exists := m.aggregator.GetCall(pending.callID); !exists || call.AttemptVersion != pending.attemptVersion {
				continue
			}
		}
		if m.finalizePendingCall(pending.callID, pending.outputGeneration, pending.reason, pending.nativePortLifetime) && pending.retryFailure && m.aggregator != nil {
			m.aggregator.RecordRetryExpiry()
		}
	}
}

// closeCallPcap closes the PCAP files for a call and fires the voipcommand callback
func (m *CallCompletionMonitor) finalizeCall(callID string, reason CallFinalizationReason) bool {
	return m.finalizePendingCall(callID, 0, reason, nil)
}

func (m *CallCompletionMonitor) finalizePendingCall(callID string, outputGeneration uint64, reason CallFinalizationReason, nativePortLifetime *callregistry.Lifetime) bool {
	if m.lifecycle == nil {
		return false
	}
	result := m.lifecycle.finalize(callID, outputGeneration, reason, nativePortLifetime)
	if result.Err != nil {
		logger.Error("Call lifecycle finalization failed", "error", result.Err)
		return false
	}
	if result.Finalized {
		logger.Info("Finalized completed call", "call_id", callID, "reason", reason)
	}
	return result.Finalized
}

func (m *CallCompletionMonitor) hasRTPPackets(callID string) bool {
	if m.aggregator != nil {
		for _, call := range m.aggregator.GetCalls() {
			if call.CallID == callID {
				return call.RTPStats != nil && call.RTPStats.TotalPackets > 0
			}
		}
	}
	return m.pcapManager != nil && m.pcapManager.HasRTPPackets(callID)
}

func (m *CallCompletionMonitor) sweepIdleWriters() {
	if m == nil || m.pcapManager == nil || m.pcapManager.config == nil {
		return
	}

	maxIdle := m.pcapManager.config.MaxIdle
	if maxIdle <= 0 {
		return
	}

	m.transitionMu.Lock()
	defer m.transitionMu.Unlock()
	closed := m.pcapManager.sweepIdleExcept(maxIdle, func(callID string) bool {
		if scope, _, ok := splitScopedCallKey(callID); ok && callScopeBelongsTo(scope, m.finishingScope) {
			return true
		}
		call, exists := m.aggregator.GetCall(callID)
		return exists && call.HasCompletionDeadline() && m.callDecisionTime(callID).Before(call.RetryDeadline)
	})
	if closed > 0 {
		logger.Warn("Closed idle per-call PCAP writers",
			"count", closed,
			"max_idle", maxIdle)
	}
}

// discardAllPending abandons completion scheduling during shutdown. Live
// writers are flushed by PcapWriterManager.Close with the shutdown reason.
func (m *CallCompletionMonitor) discardAllPending() {
	m.mu.Lock()
	toClose := make([]string, 0, len(m.pendingClose))
	for callID := range m.pendingClose {
		toClose = append(toClose, callID)
	}
	m.pendingClose = make(map[string]*pendingCallInfo)
	m.mu.Unlock()

	logger.Info("Discarded pending call PCAP completions on shutdown", "count", len(toClose))
}

// GetPendingCount counts pending closures, excluding calls that can still
// accept a distinct continuation.
func (m *CallCompletionMonitor) GetPendingCount() int {
	if m == nil {
		return 0
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	count := 0
	for callID, pending := range m.pendingClose {
		if !pending.awaitedContinuation || !m.callDecisionTime(callID).Before(pending.scheduledAt) {
			count++
		}
	}
	return count
}

// CancelPendingClose cancels a scheduled closure (used if call receives more packets)
func (m *CallCompletionMonitor) CancelPendingClose(callID string) {
	if m == nil {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.pendingClose[callID]; exists {
		delete(m.pendingClose, callID)
		logger.Debug("Cancelled pending PCAP closure", "call_id", callID)
	}
}

// FinishCaptureScope joins terminal output for one drained physical capture.
// It serializes with timer decisions while leaving live sibling calls and the
// shared monitor running. EOF does not claim protocol completion.
func (m *CallCompletionMonitor) FinishCaptureScope(scope string) error {
	if m == nil {
		return nil
	}
	m.transitionMu.Lock()
	if m.finishingScope != "" {
		m.transitionMu.Unlock()
		return errors.New("capture call scope finalization is already in progress")
	}
	m.finishingScope = scope
	ids := make(map[string]struct{})
	if m.aggregator != nil {
		for _, call := range m.aggregator.GetCalls() {
			if got, _, ok := splitScopedCallKey(call.CallID); ok && callScopeBelongsTo(got, scope) {
				ids[call.CallID] = struct{}{}
				// Timer scanning must not reschedule retired pass state after the lock
				// is released for externally supplied resource-close callbacks.
				m.aggregator.MarkFinalized(call.CallID)
			}
		}
	}
	m.mu.Lock()
	for id := range m.pendingClose {
		if got, _, ok := splitScopedCallKey(id); ok && callScopeBelongsTo(got, scope) {
			ids[id] = struct{}{}
			delete(m.pendingClose, id)
		}
	}
	m.mu.Unlock()
	m.transitionMu.Unlock()
	defer func() { m.transitionMu.Lock(); m.finishingScope = ""; m.transitionMu.Unlock() }()
	var result error
	if m.lifecycle != nil {
		for id := range ids {
			result = errors.Join(result, m.lifecycle.Finalize(id, CallFinalizationCaptureEnd).Err)
		}
		result = errors.Join(result, m.lifecycle.RequireCaptureScopeFinalizersJoined(scope))
	}
	result = errors.Join(result, m.pcapManager.FinalizationError())
	if m.aggregator != nil {
		m.aggregator.FinishCaptureAnalysis(scope)
	}
	return result
}

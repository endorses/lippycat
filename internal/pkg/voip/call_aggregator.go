package voip

import (
	"container/list"
	"crypto/rand"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sip/dialog"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// Merge diagnostic counters
var (
	mergeAttempts       atomic.Int64 // Times mergeRTPOnlyCall was called
	mergeSyntheticFound atomic.Int64 // Synthetic call was found
	mergeRealFound      atomic.Int64 // Real call was found
	mergeSuccess        atomic.Int64 // Merge completed successfully
)

// From/To diagnostic counters
var (
	callsCreatedTotal     atomic.Int64 // Total calls created from INVITE
	callsCreatedEmptyFrom atomic.Int64 // Calls created with empty From
	callsCreatedEmptyTo   atomic.Int64 // Calls created with empty To
	callsUpdatedFrom      atomic.Int64 // Calls where From was updated from empty
	callsUpdatedTo        atomic.Int64 // Calls where To was updated from empty
)

// GetFromToStats returns From/To diagnostic statistics
func GetFromToStats() (total, emptyFrom, emptyTo, updatedFrom, updatedTo int64) {
	return callsCreatedTotal.Load(),
		callsCreatedEmptyFrom.Load(),
		callsCreatedEmptyTo.Load(),
		callsUpdatedFrom.Load(),
		callsUpdatedTo.Load()
}

// GetMergeAggregatorStats returns merge statistics from CallAggregator
func GetMergeAggregatorStats() (attempts, syntheticFound, realFound, success int64) {
	return mergeAttempts.Load(),
		mergeSyntheticFound.Load(),
		mergeRealFound.Load(),
		mergeSuccess.Load()
}

// CallState represents the state of a VoIP call
type CallState int

const (
	CallStateNew      CallState = iota
	CallStateTrying             // INVITE sent, waiting for response
	CallStateRinging            // 180 Ringing - phone is actually ringing
	CallStateProgress           // 183 Session Progress - early media established
	CallStateActive
	CallStateEnding // BYE received, in timewait period (still accepting RTP)
	CallStateEnded
	CallStateFailed    // Actual failure (4xx/5xx errors except 486)
	CallStateCancelled // INVITE cancelled before answer (CANCEL method)
	CallStateBusy      // Callee busy (486 Busy Here)
	CallStateRTPOnly   // RTP stream detected without SIP signaling
	CallStateMessage   // Standalone SIP MESSAGE transaction (SMS/pager mode) — no dialog, no duration
)

// DefaultBYETimewait is the default timewait period after BYE (30 seconds)
// During this period, the call continues accepting RTP packets for trailing media.
const DefaultBYETimewait = 30 * time.Second

func (cs CallState) String() string {
	switch cs {
	case CallStateNew:
		return "NEW"
	case CallStateTrying:
		return "TRYING"
	case CallStateRinging:
		return "RINGING"
	case CallStateProgress:
		return "PROGRESS"
	case CallStateActive:
		return "ACTIVE"
	case CallStateEnding:
		return "ENDING"
	case CallStateEnded:
		return "ENDED"
	case CallStateFailed:
		return "FAILED"
	case CallStateCancelled:
		return "CANCELLED"
	case CallStateBusy:
		return "BUSY"
	case CallStateRTPOnly:
		return "RTP-ONLY"
	case CallStateMessage:
		return "SMS"
	default:
		return "UNKNOWN"
	}
}

// AggregatedCall represents a call tracked by the processor
type AggregatedCall struct {
	analysisClock      *observationclock.Clock
	unclockedRetention bool
	retryDeadlineKnown bool
	continuationWindow time.Duration
	timewaitSince      time.Time
	timewaitKnown      bool
	SMS                []types.SMSRecord
	CallID             string
	From               string
	To                 string
	State              CallState
	StartTime          time.Time
	EndTime            time.Time
	LastPacketTime     time.Time // Timestamp of last packet seen for this call
	TimewaitStart      time.Time // Original BYE timestamp; retention uses a separate decision mark
	LastResponseCode   uint32    // Last SIP response code (especially for failed/busy calls)
	RTPStats           *RTPQualityStats
	Hunters            []string // Which hunters saw this call
	PacketCount        int
	SIPMethod          string    // Last SIP method seen
	RetryDeadline      time.Time // Decision-clock deadline for verified continuation
	awaitingForkAnswer bool
	awaitingFailureACK bool
	AttemptVersion     uint64 // Identifies the current call transition
	currentAttempt     inviteAttempt
	confirmedAttempt   inviteAttempt
	attempts           map[inviteAttempt]struct{}
	failedAttempts     map[inviteAttempt]struct{}
	dialogState        dialog.State
	seenSSRC           map[uint32]struct{}
	mediaPorts         map[uint32]struct{}
	observedRTPPairs   map[rtpPortPair]struct{}
	rtpPairOverflow    bool
	fromTag            string
	toTag              string
	established        bool
	retrying           bool
	finalized          bool
}

type inviteAttempt struct {
	cseq   uint64
	branch string
}

type rtpPortPair struct {
	source      uint32
	destination uint32
}

func rtpPortPairFromPacket(packet *data.CapturedPacket) (rtpPortPair, bool) {
	if packet == nil || packet.Metadata == nil {
		return rtpPortPair{}, false
	}
	source, destination := packet.Metadata.SrcPort, packet.Metadata.DstPort
	if (source == 0 && destination == 0) || source > 65535 || destination > 65535 {
		return rtpPortPair{}, false
	}
	return rtpPortPair{source: source, destination: destination}, true
}

func inviteAttemptFromSIP(sip *data.SIPMetadata) (inviteAttempt, bool) {
	if sip == nil || sip.CseqNumber == 0 || sip.ViaBranch == "" {
		return inviteAttempt{}, false
	}
	return inviteAttempt{cseq: sip.CseqNumber, branch: sip.ViaBranch}, true
}

// RTPQualityStats contains RTP quality metrics
type RTPQualityStats struct {
	PacketLoss      float64
	Jitter          float64
	MOS             float64 // Mean Opinion Score
	Codec           string
	TotalPackets    int
	LostPackets     int
	LastSeqNum      uint16
	LastTimestamp   uint32
	LastArrivalTime time.Time // For RFC 3550 jitter calculation
}

// CallAggregator aggregates call state from packet streams
type CallAggregator struct {
	nativeLiveClock    *observationclock.Clock
	analysisClocks     map[string]*observationclock.Clock
	smsAssembler       types.SMSDisplayAssembler
	calls              map[string]*AggregatedCall            // callID -> call state
	retired            map[string]map[inviteAttempt]struct{} // old generations' transaction keys
	retiredSSRC        map[string]map[uint32]struct{}
	retiredPorts       map[string]map[uint32]struct{}
	retiredRTPPairs    map[string]map[rtpPortPair]struct{}
	retiredFromTags    map[string]map[string]struct{}
	retiredTagBlock    map[string]bool
	retiredPortBlock   map[string]bool
	lruList            *list.List               // LRU list (front = most recently used)
	lruIndex           map[string]*list.Element // callID -> list element for O(1) lookup
	maxCalls           int                      // Maximum calls to keep
	byeTimewait        time.Duration            // How long to wait after BYE before transitioning to ENDED
	retryWindow        time.Duration
	diversionWindow    time.Duration
	cancelGrace        time.Duration
	nextAttemptVersion uint64
	now                func() time.Time
	// Retry diagnostics have a separate barrier: recording commonly occurs
	// while mu owns call state; passive snapshots must never acquire mu.
	retryCounterMu         sync.Mutex
	retryCounterEpoch      string
	retryCountersSaturated atomic.Bool
	retriesSeen            atomic.Uint64
	recoveredCalls         atomic.Uint64
	retryExpiries          atomic.Uint64
	rejectedAttempts       atomic.Uint64
	rejectedMedia          atomic.Uint64
	mu                     sync.RWMutex
	cachedCalls            []AggregatedCall // Cached sorted copy of calls
	callsDirty             bool             // True if cache needs rebuild
}

// SIPRetryTelemetry contains bounded, aggregator-lifetime retry diagnostics.
// A nonempty CounterEpoch qualifies measured zero; literal owners remain unknown.
type SIPRetryTelemetry struct {
	CounterEpoch      string
	CountersSaturated bool
	RetriesSeen       uint64
	RecoveredCalls    uint64
	WindowExpiries    uint64
	RejectedAttempts  uint64
	RejectedMedia     uint64
}

func (ca *CallAggregator) RetryTelemetry() SIPRetryTelemetry {
	if ca == nil {
		return SIPRetryTelemetry{}
	}
	ca.retryCounterMu.Lock()
	defer ca.retryCounterMu.Unlock()
	return SIPRetryTelemetry{
		CounterEpoch: ca.retryCounterEpoch, CountersSaturated: ca.retryCountersSaturated.Load(),
		RetriesSeen: ca.retriesSeen.Load(), RecoveredCalls: ca.recoveredCalls.Load(),
		WindowExpiries: ca.retryExpiries.Load(), RejectedAttempts: ca.rejectedAttempts.Load(),
		RejectedMedia: ca.rejectedMedia.Load(),
	}
}

func (ca *CallAggregator) addRetryCounter(counter *atomic.Uint64, count uint64) {
	ca.retryCounterMu.Lock()
	defer ca.retryCounterMu.Unlock()
	counterutil.Add(counter, count, &ca.retryCountersSaturated)
}

// RecordRetryExpiry counts an actual failure finalization after its retry window.
func (ca *CallAggregator) RecordRetryExpiry() {
	if ca != nil {
		ca.addRetryCounter(&ca.retryExpiries, 1)
	}
}

// NewCallAggregator creates a new call aggregator with default capacity (1000 calls)
func NewCallAggregator() *CallAggregator {
	return NewCallAggregatorWithCapacity(1000)
}

// NewCallAggregatorWithCapacity creates a new call aggregator with specified capacity.
// This is primarily useful for testing eviction behavior with smaller buffers.
func NewCallAggregatorWithCapacity(maxCalls int) *CallAggregator {
	if maxCalls <= 0 {
		maxCalls = 1000
	}
	return &CallAggregator{
		retryCounterEpoch: rand.Text(),
		calls:             make(map[string]*AggregatedCall),
		retired:           make(map[string]map[inviteAttempt]struct{}),
		retiredSSRC:       make(map[string]map[uint32]struct{}),
		retiredPorts:      make(map[string]map[uint32]struct{}),
		retiredRTPPairs:   make(map[string]map[rtpPortPair]struct{}),
		retiredFromTags:   make(map[string]map[string]struct{}),
		retiredTagBlock:   make(map[string]bool),
		retiredPortBlock:  make(map[string]bool),
		lruList:           list.New(),
		lruIndex:          make(map[string]*list.Element),
		maxCalls:          maxCalls,
		byeTimewait:       DefaultBYETimewait,
		retryWindow:       2 * time.Minute,
		cancelGrace:       5 * time.Second,
		now:               observationclock.NewLive(nil).Now,
		analysisClocks:    make(map[string]*observationclock.Clock),
		callsDirty:        true, // Start dirty so first GetCalls builds cache
	}
}

// SetClock configures the decision clock before packet processing starts.
// The supplied function must be safe for concurrent callers.
func (ca *CallAggregator) SetClock(now func() time.Time) {
	if now == nil {
		now = time.Now
	}
	ca.mu.Lock()
	ca.now = observationclock.NewLive(now).Now
	ca.mu.Unlock()
}

// NativeLiveCallClockOwner is assigned locally after verifying native live
// provenance. It never names a file session or a remote capture.
const NativeLiveCallClockOwner = "native-live-call"

func (ca *CallAggregator) BindNativeLiveClock(clock *observationclock.Clock) bool {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if clock == nil || clock.Replay() || ca.nativeLiveClock != nil && ca.nativeLiveClock != clock {
		return false
	}
	ca.nativeLiveClock = clock
	return true
}

func (ca *CallAggregator) analysisClockLocked(owner string) *observationclock.Clock {
	if owner == NativeLiveCallClockOwner {
		return ca.nativeLiveClock
	}
	return ca.analysisClocks[owner]
}

// BeginCaptureAnalysis registers one pass-owned clock without manufacturing
// observation progress. Owner descriptors share the existing call capacity.
func (ca *CallAggregator) BeginCaptureAnalysis(owner string) bool {
	if owner == "" {
		return false
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.analysisClocks[owner] != nil {
		return true
	}
	if len(ca.analysisClocks) >= ca.maxCalls {
		return false
	}
	ca.analysisClocks[owner] = observationclock.NewReplay()
	return true
}

// AdvanceCaptureAnalysis advances one replay owner's high-water before the next
// record is admitted. The caller must serialize this with that owner's packet
// processing; a reader must not publish future progress ahead of queued work.
func (ca *CallAggregator) AdvanceCaptureAnalysis(scope string, at time.Time) {
	if scope == "" {
		return
	}
	ca.mu.Lock()
	clock := ca.analysisClocks[scope]
	if clock == nil {
		if len(ca.analysisClocks) >= ca.maxCalls {
			ca.mu.Unlock()
			return
		}
		clock = observationclock.NewReplay()
		ca.analysisClocks[scope] = clock
	}
	ca.advanceCaptureAnalysisLocked(scope, clock, at)
	ca.mu.Unlock()
}

func (ca *CallAggregator) advanceCaptureAnalysisLocked(scope string, clock *observationclock.Clock, at time.Time) {
	if !clock.Known() {
		ca.smsAssembler.ForgetDomain(scope)
		for _, call := range ca.calls {
			if call.analysisClock == clock && call.unclockedRetention {
				if call.timewaitKnown {
					call.timewaitSince = at
				}
				if callRetryDeadlineKnown(call) {
					call.RetryDeadline = at.Add(call.continuationWindow)
				}
				for _, record := range call.SMS {
					if record.Message != nil && record.Message.Assembly.Status == sms.AssemblyPending {
						record.Message.Assembly.Status = sms.AssemblyExpired
					}
				}
				call.unclockedRetention = false
				ca.callsDirty = true
			}
		}
	}
	high := clock.Advance(at)
	for _, message := range ca.smsAssembler.ExpireDomain(scope, high) {
		for _, call := range ca.calls {
			call.SMS = types.UpdateSMSAssembly(call.SMS, message)
		}
		ca.callsDirty = true
	}
}

// DecisionTime selects the call's private replay high-water or the configured
// live decision clock. It never changes the original display timestamps.
func (ca *CallAggregator) DecisionTime(callID string) time.Time {
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	return ca.decisionTimeLocked(ca.calls[callID])
}

func (ca *CallAggregator) decisionTimeLocked(call *AggregatedCall) time.Time {
	if call != nil && call.analysisClock != nil {
		return call.analysisClock.Now()
	}
	return ca.now()
}

func callTimewaitStart(call *AggregatedCall) time.Time {
	if call.timewaitKnown {
		return call.timewaitSince
	}
	return call.TimewaitStart
}

// SetRetryWindow sets the maximum time a failed INVITE can await a new attempt.
func (ca *CallAggregator) SetRetryWindow(window time.Duration) {
	if window <= 0 {
		window = 2 * time.Minute
	}
	ca.mu.Lock()
	ca.retryWindow = window
	ca.mu.Unlock()
}

// SetDiversionWindow overrides the inherited grace for a new route or destination.
func (ca *CallAggregator) SetDiversionWindow(window time.Duration) {
	ca.mu.Lock()
	ca.diversionWindow = window
	ca.mu.Unlock()
}

// SetCancellationGrace sets the grace used for terminal ACKs, pending forks,
// and route or destination changes when no separate diversion window is set.
func (ca *CallAggregator) SetCancellationGrace(grace time.Duration) {
	ca.mu.Lock()
	ca.cancelGrace = grace
	ca.mu.Unlock()
}

// CanRestartInvite requires a previously observed, distinct transaction before
// a completed Call-ID may be reused. Missing identity remains ambiguous.
func (ca *CallAggregator) CanRestartInvite(sip *data.SIPMetadata) bool {
	if sip == nil || sip.Method != "INVITE" || sip.ToTag != "" {
		return false
	}
	attempt, identified := inviteAttemptFromSIP(sip)
	if !identified {
		return false
	}
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	call := ca.calls[sip.CallId]
	if call == nil || call.currentAttempt == (inviteAttempt{}) || attempt == call.currentAttempt {
		return false
	}
	if len(ca.retired[sip.CallId]) >= 8 {
		return false // Retained generation fingerprints are full; do not reuse identity.
	}
	if ca.retiredTagBlock[sip.CallId] {
		return false
	}
	if sip.FromTag != "" {
		if sip.FromTag == call.fromTag {
			return false
		}
		if _, reused := ca.retiredFromTags[sip.CallId][sip.FromTag]; reused {
			return false
		}
	}
	_, seen := call.attempts[attempt]
	if seen {
		return false
	}
	_, retired := ca.retired[sip.CallId][attempt]
	return !retired
}

func callRetryDeadlineKnown(call *AggregatedCall) bool {
	return call.retryDeadlineKnown || !call.RetryDeadline.IsZero()
}

// HasContinuationDeadline identifies a terminal branch awaiting a retry or
// whose continuation window has already elapsed.
func (call AggregatedCall) HasContinuationDeadline() bool {
	return !call.awaitingFailureACK && (call.awaitingForkAnswer || call.State == CallStateFailed || call.State == CallStateCancelled || call.State == CallStateBusy) && callRetryDeadlineKnown(&call)
}

func (call AggregatedCall) HasCompletionDeadline() bool {
	return call.awaitingFailureACK || call.HasContinuationDeadline()
}

func (call AggregatedCall) AwaitingFailureACK() bool { return call.awaitingFailureACK }

// ObserveRejectedRetrySIP records signaling-only evidence after the caller
// independently authorizes the packet. It never advances the call lifecycle.
func (ca *CallAggregator) ObserveRejectedRetrySIP(sip *data.SIPMetadata, clockOwner string) bool {
	if sip == nil {
		return false
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	call := ca.calls[sip.CallId]
	clock := ca.analysisClockLocked(clockOwner)
	if call == nil || call.finalized || call.analysisClock != clock || clockOwner != "" && clock == nil ||
		!call.HasContinuationDeadline() || !ca.decisionTimeLocked(call).Before(call.RetryDeadline) {
		return false
	}
	return call.dialogState.ObserveRejectedRetry(dialogMessage(sip), maxTrackedInviteAttempts)
}

func (call AggregatedCall) AwaitingForkAnswer() bool { return call.awaitingForkAnswer }

// AcceptSIP rejects transactions retired by a generation restart and delayed
// responses that do not belong to the current INVITE attempt.
func (ca *CallAggregator) AcceptSIP(sip *data.SIPMetadata) bool {
	if sip == nil || sip.CallId == "" {
		return true
	}
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	call := ca.calls[sip.CallId]
	if call == nil {
		return true
	}
	attempt, identified := inviteAttemptFromSIP(sip)
	if call.State == CallStateFailed || call.State == CallStateCancelled {
		if sip.ResponseCode >= 200 && !call.dialogState.Known() {
			ca.addRetryCounter(&ca.rejectedAttempts, 1)
			return false
		}
		if sip.Method == "INVITE" {
			if !identified || !callRetryDeadlineKnown(call) || !ca.decisionTimeLocked(call).Before(call.RetryDeadline) {
				ca.addRetryCounter(&ca.rejectedAttempts, 1)
				return false
			}
			if _, seen := call.attempts[attempt]; seen {
				ca.addRetryCounter(&ca.rejectedAttempts, 1)
				return false
			}
		}
	}
	if !call.dialogState.Known() && sip.Method == "INVITE" && identified && len(call.attempts) >= 8 {
		if _, seen := call.attempts[attempt]; !seen {
			ca.addRetryCounter(&ca.rejectedAttempts, 1)
			return false
		}
	}
	if identified {
		if _, old := ca.retired[sip.CallId][attempt]; old {
			ca.addRetryCounter(&ca.rejectedAttempts, 1)
			return false
		}
	}
	if call.dialogState.Known() {
		if !ca.acceptDialogObservation(call, sip) {
			ca.addRetryCounter(&ca.rejectedAttempts, 1)
			return false
		}
		return true
	}
	if call.currentAttempt == (inviteAttempt{}) {
		return true
	}
	if sip.ResponseCode > 0 && sip.CseqMethod == "INVITE" {
		_, known := call.attempts[attempt]
		_, failed := call.failedAttempts[attempt]
		accepted := identified && known && !failed
		if !accepted {
			ca.addRetryCounter(&ca.rejectedAttempts, 1)
		}
		return accepted
	}
	if sip.Method == "ACK" {
		accepted := sip.CseqNumber != 0 && sip.CseqNumber == call.currentAttempt.cseq
		if _, restarted := ca.retired[sip.CallId]; restarted {
			accepted = accepted && call.fromTag != "" && call.toTag != "" && sip.FromTag == call.fromTag && sip.ToTag == call.toTag
		}
		if !accepted {
			ca.addRetryCounter(&ca.rejectedAttempts, 1)
		}
		return accepted
	}
	terminalMethod := sip.Method
	if sip.ResponseCode > 0 {
		terminalMethod = sip.CseqMethod
	}
	if _, restarted := ca.retired[sip.CallId]; restarted && (terminalMethod == "BYE" || terminalMethod == "CANCEL") {
		accepted := call.fromTag != "" && sip.FromTag == call.fromTag
		if terminalMethod == "BYE" {
			accepted = accepted && call.toTag != "" && sip.ToTag == call.toTag
		} else {
			accepted = accepted && sip.CseqNumber == call.currentAttempt.cseq && sip.ViaBranch == call.currentAttempt.branch
		}
		if !accepted {
			ca.addRetryCounter(&ca.rejectedAttempts, 1)
		}
		return accepted
	}
	return true
}

const (
	maxTrackedInviteAttempts = 8
	maxConfirmedDialogs      = 32
)

func dialogMessage(sip *data.SIPMetadata) dialog.Message {
	return dialog.Message{
		Method: sip.Method, CSeqMethod: sip.CseqMethod, CSeq: sip.CseqNumber,
		Branch: sip.ViaBranch, FromTag: sip.FromTag, ToTag: sip.ToTag, Status: sip.ResponseCode,
	}
}

func (ca *CallAggregator) acceptDialogObservation(call *AggregatedCall, sip *data.SIPMetadata) bool {
	m := dialogMessage(sip)
	if call.awaitingFailureACK {
		return ca.decisionTimeLocked(call).Before(call.RetryDeadline) && call.dialogState.MatchesTerminalFailure(m)
	}
	change := call.dialogState.Preview(m, maxTrackedInviteAttempts, maxConfirmedDialogs)
	if change == dialog.Rejected {
		return false
	}
	method := effectiveSIPMethod(sip)
	if call.awaitingForkAnswer {
		if !ca.decisionTimeLocked(call).Before(call.RetryDeadline) {
			return false
		}
		switch method {
		case "INVITE":
			return call.dialogState.ResolvesPendingInvite(m) && (change == dialog.DialogConfirmed || m.Status >= 300) ||
				call.dialogState.RepeatsInviteFailure(m)
		case "BYE":
			return true
		case "CANCEL":
			return call.dialogState.MatchesInvite(m)
		case "ACK":
			return call.dialogState.MatchesFailureACK(m)
		}
		return false
	}
	if call.State == CallStateCancelled || call.State == CallStateFailed || call.State == CallStateBusy {
		hasWindow := call.HasContinuationDeadline()
		if hasWindow && !ca.decisionTimeLocked(call).Before(call.RetryDeadline) {
			return false
		}
		switch method {
		case "INVITE":
			return call.dialogState.RepeatsInviteFailure(m) ||
				hasWindow && change == dialog.AttemptStarted && call.dialogState.CanContinue(m)
		case "CANCEL":
			return call.dialogState.MatchesInvite(m)
		case "ACK":
			return call.dialogState.MatchesFailureACK(m)
		}
		return false
	}
	switch method {
	case "INVITE":
		if (change == dialog.AttemptStarted || change == dialog.DialogConfirmed) && (call.State == CallStateEnding || call.State == CallStateEnded) {
			return false
		}
		if change == dialog.AttemptStarted && m.ToTag == "" && m.FromTag != call.fromTag {
			return false
		}
	case "CANCEL":
		return call.dialogState.MatchesInvite(m)
	case "ACK":
		return call.dialogState.MatchesACK(m)
	}
	return true
}

// AcceptRTP keeps media already observed in an earlier generation out of a
// restarted call. Fresh generations wait for a matching answer before media
// admission; live retries retain their early-media associations.
func (ca *CallAggregator) AcceptRTP(packet *data.CapturedPacket) bool {
	if packet == nil || packet.Metadata == nil || packet.Metadata.Rtp == nil || packet.Metadata.Sip == nil {
		return true
	}
	callID := packet.Metadata.Sip.CallId
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	call := ca.calls[callID]
	if call != nil && call.awaitingFailureACK {
		ca.addRetryCounter(&ca.rejectedMedia, 1)
		return false
	}
	if _, restarted := ca.retired[callID]; !restarted {
		return true
	}
	if ca.retiredPortBlock[callID] {
		ca.addRetryCounter(&ca.rejectedMedia, 1)
		return false
	}
	retired := ca.retiredSSRC[callID]
	if _, reused := ca.retiredPorts[callID][packet.Metadata.SrcPort]; reused {
		ca.addRetryCounter(&ca.rejectedMedia, 1)
		return false
	}
	if _, reused := ca.retiredPorts[callID][packet.Metadata.DstPort]; reused {
		ca.addRetryCounter(&ca.rejectedMedia, 1)
		return false
	}
	if pair, ok := rtpPortPairFromPacket(packet); ok {
		if _, reused := ca.retiredRTPPairs[callID][pair]; reused {
			ca.addRetryCounter(&ca.rejectedMedia, 1)
			return false
		}
	}
	if _, old := retired[packet.Metadata.Rtp.Ssrc]; old {
		ca.addRetryCounter(&ca.rejectedMedia, 1)
		return false
	}
	if call == nil || call.State != CallStateActive || len(call.mediaPorts) == 0 {
		ca.addRetryCounter(&ca.rejectedMedia, 1)
		return false
	}
	_, source := call.mediaPorts[packet.Metadata.SrcPort]
	_, destination := call.mediaPorts[packet.Metadata.DstPort]
	if !source && !destination {
		ca.addRetryCounter(&ca.rejectedMedia, 1)
	}
	return source || destination
}

// ResetCall removes old signaling and RTP statistics before a verified new
// lifecycle generation starts receiving packets.
func (ca *CallAggregator) ResetCall(callID string) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if old := ca.calls[callID]; old != nil {
		ca.forgetCallSMSLocked(old)
		retired := ca.retired[callID]
		if retired == nil {
			retired = make(map[inviteAttempt]struct{})
		}
		for attempt := range old.attempts {
			if len(retired) >= 8 {
				break
			}
			retired[attempt] = struct{}{}
		}
		ca.retired[callID] = retired
		retiredMedia := ca.retiredSSRC[callID]
		if retiredMedia == nil {
			retiredMedia = make(map[uint32]struct{})
		}
		for ssrc := range old.seenSSRC {
			if len(retiredMedia) >= 8 {
				break
			}
			retiredMedia[ssrc] = struct{}{}
		}
		ca.retiredSSRC[callID] = retiredMedia
		if old.fromTag != "" {
			tags := ca.retiredFromTags[callID]
			if tags == nil {
				tags = make(map[string]struct{})
			}
			if len(tags) >= 8 {
				ca.retiredTagBlock[callID] = true
			} else {
				tags[old.fromTag] = struct{}{}
			}
			ca.retiredFromTags[callID] = tags
		}
		retiredPorts := ca.retiredPorts[callID]
		if retiredPorts == nil {
			retiredPorts = make(map[uint32]struct{})
		}
		for port := range old.mediaPorts {
			if _, known := retiredPorts[port]; known {
				continue
			}
			if len(retiredPorts) >= 128 {
				ca.retiredPortBlock[callID] = true
				break
			}
			retiredPorts[port] = struct{}{}
		}
		ca.retiredPorts[callID] = retiredPorts
		if old.rtpPairOverflow {
			ca.retiredPortBlock[callID] = true
		}
		retiredPairs := ca.retiredRTPPairs[callID]
		if retiredPairs == nil {
			retiredPairs = make(map[rtpPortPair]struct{})
		}
		for pair := range old.observedRTPPairs {
			if _, known := retiredPairs[pair]; known {
				continue
			}
			if len(retiredPairs) >= 128 {
				ca.retiredPortBlock[callID] = true
				break
			}
			retiredPairs[pair] = struct{}{}
		}
		ca.retiredRTPPairs[callID] = retiredPairs
	}
	delete(ca.calls, callID)
	if elem := ca.lruIndex[callID]; elem != nil {
		ca.lruList.Remove(elem)
		delete(ca.lruIndex, callID)
	}
	ca.callsDirty = true
}

// MarkFinalized keeps a completed aggregate from being scheduled again after
// its lifecycle tombstone expires. The attempt history remains for restart
// validation until this call is evicted or explicitly reset.
func (ca *CallAggregator) MarkFinalized(callID string) {
	ca.mu.Lock()
	if call := ca.calls[callID]; call != nil {
		call.finalized = true
		if len(call.attempts) > 0 {
			retired := ca.retired[callID]
			if retired == nil {
				retired = make(map[inviteAttempt]struct{})
			}
			for attempt := range call.attempts {
				if len(retired) >= 8 {
					break
				}
				retired[attempt] = struct{}{}
			}
			ca.retired[callID] = retired
			call.attempts = nil
			call.failedAttempts = nil
			call.dialogState = dialog.State{}
		}
	}
	ca.mu.Unlock()
}

func (ca *CallAggregator) WasFinalized(callID string) bool {
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	call := ca.calls[callID]
	return call != nil && call.finalized
}

// ProcessPacket updates call state based on a received packet
func (ca *CallAggregator) ProcessPacket(packet *data.CapturedPacket, hunterID string) {
	ca.ProcessPacketScopedAnalysis(packet, hunterID, "")
}

// ProcessPacketScopedAnalysis keeps private assembly and expiry state separate
// for explicit capture passes without changing visible source attribution.
func (ca *CallAggregator) ProcessPacketScopedAnalysis(packet *data.CapturedPacket, hunterID, analysisScope string) {
	ca.processPacketAnalysis(packet, hunterID, analysisScope, analysisScope, false)
}

// CanProcessPacketAnalysis checks immutable packet facts and the current owner
// without advancing clocks or changing call/assembly state. Processing rechecks
// the captured owner pointer under the actual mutation lock.
func (ca *CallAggregator) CanProcessPacketAnalysis(packet *data.CapturedPacket, namespace, clockOwner string) bool {
	if packet == nil || packet.Metadata == nil {
		return false
	}
	if _, err := packetwire.PacketAnalysisTime(packet); err != nil {
		return false
	}
	if packet.OfflineProvenance != nil {
		if _, _, err := packetwire.PacketObservationTimestamp(packet); err != nil {
			return false
		}
	}
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	clock := ca.analysisClockLocked(clockOwner)
	if (clockOwner != "" || packet.OfflineProvenance != nil) && clock == nil || packet.OfflineProvenance != nil && (clockOwner == "" || !clock.Replay()) {
		return false
	}
	if packet.Metadata.Sip != nil {
		if call := ca.calls[packet.Metadata.Sip.CallId]; call != nil && call.analysisClock != clock {
			return false
		}
	}
	return true
}

// ProcessPacketAnalysis separates the immutable correlation namespace from the
// pass's retention clock. Call IDs are already scoped by the calling owner.
// A nonempty clockOwner must be active; no missing owner falls back to live.
func (ca *CallAggregator) ProcessPacketAnalysis(packet *data.CapturedPacket, hunterID, namespace, clockOwner string) bool {
	return ca.processPacketAnalysis(packet, hunterID, namespace, clockOwner, true)
}
func (ca *CallAggregator) processPacketAnalysis(packet *data.CapturedPacket, hunterID, namespace, clockOwner string, strict bool) bool {
	if strict && !ca.CanProcessPacketAnalysis(packet, namespace, clockOwner) {
		return false
	}
	if packet == nil || packet.Metadata == nil {
		return false
	}
	timestamp, err := packetwire.PacketAnalysisTime(packet)
	if err != nil {
		logger.Warn("Rejected call aggregation timestamp", "error", err)
		return false
	}
	var expected *observationclock.Clock
	ca.mu.Lock()
	clock := ca.analysisClockLocked(clockOwner)
	if (strict && clockOwner != "" || packet.OfflineProvenance != nil) && clock == nil || packet.OfflineProvenance != nil && (clockOwner == "" || !clock.Replay()) {
		ca.mu.Unlock()
		return false
	}
	if clock != nil {
		expected = clock
	}
	if packet.OfflineProvenance != nil {
		observation, known, err := packetwire.PacketObservationTimestamp(packet)
		if err != nil {
			ca.mu.Unlock()
			return false
		}
		if known {
			ca.advanceCaptureAnalysisLocked(clockOwner, clock, observation)
		}
	} else if clock != nil && (!clock.Replay() || clock.Known()) {
		ca.expireSMSDomainLocked(clockOwner, clock.Now())
	}
	ca.mu.Unlock()
	if clock == nil {
		if strict {
			ca.ExpireSMSDomain("", ca.now())
		} else if clockOwner == "" {
			ca.ExpireSMS(timestamp)
		} else {
			ca.ExpireSMSDomain(clockOwner, timestamp)
		}
	}
	accepted := false
	if packet.Metadata.Sip != nil {
		smsSource := hunterID
		if namespace != "" {
			smsSource = fmt.Sprintf("%q/%q", namespace, hunterID)
		}
		liveAt := timestamp
		if strict && clockOwner == "" {
			liveAt = ca.now()
		}
		accepted = ca.processSIPPacketFromDomainAt(packet, hunterID, timestamp, smsSource, clockOwner, liveAt, strict, expected)
	}
	if packet.Metadata.Rtp != nil {
		accepted = ca.processRTPPacketFromDomain(packet, hunterID, timestamp, clockOwner, expected) || accepted
	}
	if packet.Metadata.Sip == nil && packet.Metadata.Rtp == nil {
		return true
	}
	return accepted
}

// ProcessPacketDisplay updates call state from a PacketDisplay (for TUI offline mode)
func (ca *CallAggregator) ProcessPacketDisplay(pkt *types.PacketDisplay, nodeID string) {
	if pkt.VoIPData == nil {
		return
	}

	voip := pkt.VoIPData
	// Use packet timestamp from capture
	timestamp := pkt.Timestamp
	ca.ExpireSMS(timestamp)

	// Handle SIP packets (but not RTP-ONLY synthetic calls)
	if voip.CallID != "" && voip.Method != "RTP-ONLY" && (voip.Method != "" || voip.Status > 0) {
		// Convert types.VoIPMetadata to data.SIPMetadata format
		// Validate Status can fit in uint32 (int is either 32 or 64 bit depending on platform)
		var responseCode uint32
		if voip.Status < 0 || (uint64(voip.Status) > uint64(^uint32(0))) {
			logger.Warn("SIP response code out of uint32 range, clamping",
				"original_status", voip.Status,
				"clamped_to", 0)
			responseCode = 0
		} else {
			responseCode = uint32(voip.Status)
		}

		sipMeta := &data.SIPMetadata{
			CallId:       voip.CallID,
			Method:       voip.Method,
			CseqMethod:   voip.CSeqMethod,
			CseqNumber:   voip.CSeqNumber,
			ViaBranch:    voip.ViaBranch,
			FromTag:      voip.FromTag,
			ToTag:        voip.ToTag,
			ResponseCode: responseCode,
			FromUser:     voip.From,
			ToUser:       voip.To,
			FromUri:      voip.From, // VoIPMetadata doesn't distinguish between user and URI
			ToUri:        voip.To,
			Sms:          grpcadapter.ToProtoSMS(voip.SMS),
		}

		// Create a minimal CapturedPacket for compatibility
		capturedPkt := &data.CapturedPacket{
			ObservationDomain:      pkt.ObservationDomain,
			ObservationDomainKnown: pkt.ObservationDomainKnown,
			InterfaceName:          pkt.Interface,
			Metadata: &data.PacketMetadata{
				SrcIp: pkt.SrcIP,
				Sip:   sipMeta,
			},
		}

		// Process SIP packet first to create/update the call
		smsSourceID := nodeID
		if pkt.ObservationDomainKnown {
			smsSourceID = pkt.NodeID
			if smsSourceID == "" {
				smsSourceID = "local"
			}
		}
		ca.processSIPPacketFromSource(capturedPkt, nodeID, timestamp, smsSourceID)

		// Now merge from RTP-only call if needed (after real call exists)
		if voip.MergeFromCallID != "" {
			ca.mergeRTPOnlyCall(voip.MergeFromCallID, voip.CallID)
		}
	}

	// Handle RTP packets
	if voip.IsRTP && voip.CallID != "" {
		// Convert types.VoIPMetadata to data.RTPMetadata format
		rtpMeta := &data.RTPMetadata{
			Ssrc:        voip.SSRC,
			PayloadType: uint32(voip.PayloadType),
			Sequence:    uint32(voip.SequenceNum),
			Timestamp:   voip.Timestamp,
		}

		// Create a minimal CapturedPacket with both SIP (for CallID) and RTP metadata
		// Include From/To for all calls - this enables CallAggregator to populate
		// From/To when creating calls from RTP with SIP CallIDs
		sipMeta := &data.SIPMetadata{
			CallId:  voip.CallID,
			FromUri: voip.From,
			ToUri:   voip.To,
		}
		// For RTP-only calls (synthetic CallID), mark the method
		if strings.HasPrefix(voip.CallID, "rtp-") {
			sipMeta.Method = "RTP-ONLY"
		}

		capturedPkt := &data.CapturedPacket{
			Metadata: &data.PacketMetadata{
				Sip: sipMeta,
				Rtp: rtpMeta,
			},
		}

		// Pass codec through via the packet's detail map (for offline mode)
		if voip.Codec != "" && voip.Codec != "Unknown" {
			ca.processRTPPacketWithCodec(capturedPkt, nodeID, timestamp, voip.Codec)
		} else {
			ca.processRTPPacket(capturedPkt, nodeID, timestamp)
		}
	}
}

// isDialogMethod identifies signaling that can start a displayed call when
// the originating INVITE was missed or arrived out of order.
func isDialogMethod(method string) bool {
	switch strings.ToUpper(method) {
	case "INVITE", "ACK", "BYE", "INFO", "PRACK", "UPDATE", "REFER", "MESSAGE":
		return true
	default:
		return false
	}
}

// effectiveSIPMethod returns the method a SIP message should be classified
// by. SIP responses carry no method on their status line, so fall back to
// the CSeq method token — a "180 Ringing" with "CSeq: 1 INVITE" is an
// INVITE-transaction message. Returns "" for a response whose CSeq method
// is absent (older hunters that predate CSeq propagation), which callers
// treat as "not a dialog method".
func effectiveSIPMethod(sip *data.SIPMetadata) string {
	if sip.Method != "" && sip.Method != "RESPONSE" {
		return sip.Method
	}
	return sip.CseqMethod
}

func (ca *CallAggregator) processSIPPacket(packet *data.CapturedPacket, hunterID string, timestamp time.Time) {
	ca.processSIPPacketFromSource(packet, hunterID, timestamp, hunterID)
}

func (ca *CallAggregator) processSIPPacketFromSource(packet *data.CapturedPacket, hunterID string, timestamp time.Time, smsSourceID string) {
	ca.processSIPPacketFromDomain(packet, hunterID, timestamp, smsSourceID, "")
}

func (ca *CallAggregator) processSIPPacketFromDomain(packet *data.CapturedPacket, hunterID string, timestamp time.Time, smsSourceID, analysisScope string, expectedClock ...*observationclock.Clock) bool {
	return ca.processSIPPacketFromDomainAt(packet, hunterID, timestamp, smsSourceID, analysisScope, timestamp, false, expectedClock...)
}
func (ca *CallAggregator) processSIPPacketFromDomainAt(packet *data.CapturedPacket, hunterID string, timestamp time.Time, smsSourceID, analysisScope string, liveAt time.Time, selectiveLive bool, expectedClock ...*observationclock.Clock) bool {
	sip := packet.Metadata.Sip
	if sip.CallId == "" {
		return true
	}

	ca.mu.Lock()
	defer ca.mu.Unlock()

	if (packet.OfflineProvenance != nil || len(expectedClock) == 1 && expectedClock[0] != nil) && !ca.analysisClockCurrentLocked(analysisScope, expectedClock) {
		logger.Warn("Rejected file SIP packet after analysis scope retirement")
		return false
	}
	call, exists := ca.calls[sip.CallId]
	if exists && len(expectedClock) == 1 && call.analysisClock != expectedClock[0] {
		return false
	}
	if exists && call.dialogState.Known() && !ca.acceptDialogObservation(call, sip) {
		ca.addRetryCounter(&ca.rejectedAttempts, 1)
		return false
	}
	if !exists {
		// A call is created from any message that belongs to an INVITE
		// dialog: the INVITE itself, or — when the INVITE was missed or
		// arrived out of order (capture started mid-call, or packets
		// reordered across hunters) — any dialog-continuation request
		// (ACK/BYE/INFO/PRACK/UPDATE/REFER) or a response whose
		// CSeq names a dialog method.
		//
		// Non-dialog traffic (REGISTER/OPTIONS/SUBSCRIBE/NOTIFY/PUBLISH)
		// never creates a call. If every SIP message is missed, the call
		// is still created from RTP once SDP is parsed.
		if !isDialogMethod(effectiveSIPMethod(sip)) {
			return true
		}

		ca.callsDirty = true // Invalidate cache on mutation

		// Prefer full URIs if available, fallback to username only
		from := sip.FromUri
		if from == "" {
			from = sip.FromUser
		}
		to := sip.ToUri
		if to == "" {
			to = sip.ToUser
		}

		clock := ca.analysisClockLocked(analysisScope)
		call = &AggregatedCall{
			CallID:             sip.CallId,
			analysisClock:      clock,
			unclockedRetention: clock != nil && !clock.Known(),
			From:               from,
			To:                 to,
			State:              CallStateNew,
			StartTime:          timestamp, // Use packet timestamp instead of time.Now()
			LastPacketTime:     timestamp, // Initialize with first packet timestamp
			Hunters:            make([]string, 0),
			// Note: RTPStats is intentionally not initialized here.
			// It will be created when the first RTP packet arrives,
			// allowing proper codec detection from RTP payload type.
		}

		// Evict LRU (least recently used) if at capacity
		if ca.lruList.Len() >= ca.maxCalls {
			// Remove from back (least recently used)
			oldest := ca.lruList.Back()
			if oldest != nil {
				oldestCallID := oldest.Value.(string)
				ca.lruList.Remove(oldest)
				delete(ca.lruIndex, oldestCallID)
				ca.forgetCallSMSLocked(ca.calls[oldestCallID])
				delete(ca.calls, oldestCallID)
				delete(ca.retired, oldestCallID)
				delete(ca.retiredSSRC, oldestCallID)
				delete(ca.retiredPorts, oldestCallID)
				delete(ca.retiredRTPPairs, oldestCallID)
				delete(ca.retiredFromTags, oldestCallID)
				delete(ca.retiredTagBlock, oldestCallID)
				delete(ca.retiredPortBlock, oldestCallID)
				logger.Debug("Evicted LRU call (buffer full)",
					"call_id", oldestCallID)
			}
		}

		// Add new call to front (most recently used)
		elem := ca.lruList.PushFront(sip.CallId)
		ca.lruIndex[sip.CallId] = elem

		ca.calls[sip.CallId] = call

		// Track From/To population statistics
		callsCreatedTotal.Add(1)
		if from == "" {
			callsCreatedEmptyFrom.Add(1)
		}
		if to == "" {
			callsCreatedEmptyTo.Add(1)
		}

		if from == "" || to == "" {
			logger.Warn("New call created with empty From/To",
				"call_id", SanitizeCallIDForLogging(sip.CallId),
				"from_missing", from == "",
				"to_missing", to == "",
				"method", sip.Method,
				"hunter", hunterID)
		} else {
			logger.Debug("New call detected",
				"call_id", SanitizeCallIDForLogging(sip.CallId),
				"method", sip.Method,
				"hunter", hunterID)
		}
	} else {
		ca.callsDirty = true // Invalidate cache on mutation
		// Move existing call to front (most recently used)
		if elem, ok := ca.lruIndex[sip.CallId]; ok {
			ca.lruList.MoveToFront(elem)
		}
		// Call already exists (may have been created from RTP)
		// Update From/To if they're empty and we have SIP data
		from := sip.FromUri
		if from == "" {
			from = sip.FromUser
		}
		to := sip.ToUri
		if to == "" {
			to = sip.ToUser
		}

		if call.From == "" && from != "" {
			call.From = from
			callsUpdatedFrom.Add(1)
			logger.Info("Updated call From from SIP packet",
				"call_id", SanitizeCallIDForLogging(sip.CallId),
				"method", sip.Method)
		}
		if call.To == "" && to != "" {
			call.To = to
			callsUpdatedTo.Add(1)
			logger.Info("Updated call To from SIP packet",
				"call_id", SanitizeCallIDForLogging(sip.CallId),
				"method", sip.Method)
		}
	}

	// SMS metadata is independently retained from call state and packet storage.
	if message := grpcadapter.FromProtoSMS(sip.Sms); message != nil {
		from, to := sip.FromUri, sip.ToUri
		if from == "" {
			from = sip.FromUser
		}
		if to == "" {
			to = sip.ToUser
		}
		scopeInterface := packet.InterfaceName
		if packet.ObservationDomainKnown {
			scopeInterface = ""
		}
		scope := fmt.Sprintf("%q/%q/%t/%d/%q/%q", smsSourceID, scopeInterface, packet.ObservationDomainKnown, packet.ObservationDomain, sharedsip.URI(from), sharedsip.URI(to))
		if analysisScope == "" {
			if selectiveLive {
				message = ca.smsAssembler.AddDomain("", scope, message, liveAt)
			} else {
				message = ca.smsAssembler.Add(scope, message, liveAt)
			}
		} else {
			retainedAt := timestamp
			if clock := ca.analysisClockLocked(analysisScope); clock != nil {
				retainedAt = clock.Now()
			}
			message = ca.smsAssembler.AddDomain(analysisScope, scope, message, retainedAt)
		}

		record := types.SMSRecord{TransactionID: types.SMSTransactionID(scope, sip.CallId, sip.CseqNumber, sip.ViaBranch, message), Message: message}
		call.SMS = types.MergeSMSRecords(call.SMS, []types.SMSRecord{record})
		for _, related := range ca.calls {
			related.SMS = types.UpdateSuppliedSMSAssembly(related.SMS, message)
		}
		ca.pruneSMSContent()
	}

	// Add hunter if not already tracking
	if !contains(call.Hunters, hunterID) {
		call.Hunters = append(call.Hunters, hunterID)
	}

	// Update last packet time
	call.LastPacketTime = timestamp

	attempt, identified := inviteAttemptFromSIP(sip)
	tracked := call.dialogState.Known() || call.State != CallStateActive &&
		sip.Method == "INVITE" && identified && sip.FromTag != "" && sip.ToTag == ""
	allowMedia := sip.ResponseCode < 300
	if tracked {
		change := ca.observeTrackedDialog(call, sip, attempt, timestamp)
		if change == dialog.Rejected {
			return false
		}
		switch effectiveSIPMethod(sip) {
		case "INVITE":
			allowMedia = change == dialog.AttemptStarted || change == dialog.AttemptProgress || change == dialog.AttemptAccepted || change == dialog.DialogConfirmed
		case "ACK":
			m := dialogMessage(sip)
			allowMedia = allowMedia && call.dialogState.HasActiveDialog(m) && !call.dialogState.MatchesFailureACK(m)
		case "PRACK":
			allowMedia = allowMedia && call.dialogState.HasActiveDialog(dialogMessage(sip))
		case "UPDATE":
			m := dialogMessage(sip)
			allowMedia = allowMedia && (call.dialogState.HasActiveDialog(m) || call.dialogState.HasEarlyDialog(m))
		default:
			allowMedia = false
		}
	}
	if !tracked && !ca.observeLegacyAttempt(call, sip, attempt, identified) {
		return true
	}
	if allowMedia && len(sip.MediaPorts) > 0 {
		if call.mediaPorts == nil {
			call.mediaPorts = make(map[uint32]struct{})
		}
		for _, port := range sip.MediaPorts {
			if port > 0 && port <= 65535 && len(call.mediaPorts) < 16 {
				call.mediaPorts[port] = struct{}{}
			}
		}
	}
	call.SIPMethod = sip.Method
	if !tracked {
		ca.updateCallState(call, sip.Method, sip.CseqMethod, sip.ResponseCode, timestamp)
	}
	if call.retrying && call.State == CallStateActive {
		call.retrying = false
		ca.addRetryCounter(&ca.recoveredCalls, 1)
	}
	call.PacketCount++
	return true
}

func (ca *CallAggregator) observeTrackedDialog(call *AggregatedCall, sip *data.SIPMetadata, attempt inviteAttempt, at time.Time) dialog.Change {
	change := call.dialogState.Observe(dialogMessage(sip), maxTrackedInviteAttempts, maxConfirmedDialogs)
	reopened := call.awaitingForkAnswer && change == dialog.DialogConfirmed
	if call.awaitingForkAnswer {
		if !reopened {
			return dialog.Unchanged
		}
		call.awaitingForkAnswer = false
		call.State = CallStateTrying
		call.EndTime = time.Time{}
		call.TimewaitStart = time.Time{}
		call.timewaitSince, call.timewaitKnown = time.Time{}, false
		call.RetryDeadline, call.retryDeadlineKnown = time.Time{}, false
	}
	switch change {
	case dialog.AttemptStarted:
		if sip.ToTag == "" {
			if call.attempts == nil {
				call.attempts = make(map[inviteAttempt]struct{})
			}
			call.attempts[attempt] = struct{}{}
			call.currentAttempt = attempt
		}
		if call.fromTag == "" {
			call.fromTag = sip.FromTag
		}
		if call.State == CallStateFailed || call.State == CallStateCancelled || call.State == CallStateBusy {
			call.retrying = call.State == CallStateFailed && call.LastResponseCode == 503
			if call.retrying {
				ca.addRetryCounter(&ca.retriesSeen, 1)
			}
			call.State = CallStateTrying
			call.EndTime = time.Time{}
			call.LastResponseCode = 0
			call.RetryDeadline = time.Time{}
			call.retryDeadlineKnown = false
		}
		ca.updateCallState(call, "INVITE", "", 0, at)
	case dialog.AttemptProgress:
		ca.updateCallState(call, "", "INVITE", sip.ResponseCode, at)
	case dialog.DialogConfirmed:
		call.toTag = sip.ToTag
		ca.updateCallState(call, "", "INVITE", sip.ResponseCode, at)
	case dialog.AttemptsExhausted:
		window := call.dialogState.ContinuationWindow(ca.cancelGrace, ca.retryWindow, ca.diversionWindow)
		if window <= 0 && ca.cancelGrace > 0 && call.dialogState.CanRetainFailureACK() {
			call.awaitingFailureACK = true
			window = ca.cancelGrace
		}
		ca.setContinuationDeadline(call, window)
		ca.updateCallState(call, "", "INVITE", sip.ResponseCode, at)
	case dialog.DialogEnded:
		if !call.dialogState.Active() && call.dialogState.Pending() {
			call.State = CallStateTrying
		}
	case dialog.DialogsExhausted, dialog.DialogsDraining:
		if change == dialog.DialogsDraining && ca.cancelGrace > 0 {
			call.awaitingForkAnswer = true
			ca.setContinuationDeadline(call, ca.cancelGrace)
		}
		ca.updateCallState(call, "BYE", "", 0, at)
	}
	if reopened || change == dialog.AttemptStarted || change == dialog.AttemptsExhausted || change == dialog.DialogsExhausted || change == dialog.DialogsDraining {
		ca.nextAttemptVersion++
		call.AttemptVersion = ca.nextAttemptVersion
	}
	return change
}

func (ca *CallAggregator) setContinuationDeadline(call *AggregatedCall, window time.Duration) {
	if window > 0 {
		call.RetryDeadline = ca.decisionTimeLocked(call).Add(window)
		call.continuationWindow = window
		call.retryDeadlineKnown = true
	}
}

// Old peers without dialog tags retain ordinary display behavior. Their
// transaction keys still fence retries and reused Call-IDs.
func (ca *CallAggregator) observeLegacyAttempt(call *AggregatedCall, sip *data.SIPMetadata, attempt inviteAttempt, identified bool) bool {
	if sip.Method == "INVITE" && identified {
		if call.attempts == nil {
			call.attempts = make(map[inviteAttempt]struct{})
			call.failedAttempts = make(map[inviteAttempt]struct{})
		}
		if _, seen := call.attempts[attempt]; !seen {
			if len(call.attempts) >= 8 {
				ca.addRetryCounter(&ca.rejectedAttempts, 1)
				return false
			}
			call.attempts[attempt] = struct{}{}
			if call.State == CallStateFailed && callRetryDeadlineKnown(call) && ca.decisionTimeLocked(call).Before(call.RetryDeadline) {
				call.State = CallStateTrying
				call.retrying = true
				ca.addRetryCounter(&ca.retriesSeen, 1)
				call.EndTime = time.Time{}
				call.LastResponseCode = 0
				call.RetryDeadline = time.Time{}
				call.retryDeadlineKnown = false
			}
			if call.State != CallStateFailed && call.State != CallStateEnded && call.State != CallStateCancelled {
				call.currentAttempt = attempt
				ca.nextAttemptVersion++
				call.AttemptVersion = ca.nextAttemptVersion
			}
		}
	}
	if sip.ResponseCode > 0 && sip.CseqMethod == "INVITE" && call.currentAttempt != (inviteAttempt{}) {
		_, known := call.attempts[attempt]
		_, failed := call.failedAttempts[attempt]
		if !identified || !known || failed {
			return false
		}
		if sip.ResponseCode >= 300 {
			call.failedAttempts[attempt] = struct{}{}
			if call.established {
				call.currentAttempt = call.confirmedAttempt
				return false
			}
			for other := range call.attempts {
				if _, otherFailed := call.failedAttempts[other]; !otherFailed {
					return false
				}
			}
		}
		if sip.ResponseCode >= 200 && sip.ResponseCode < 300 {
			call.established = true
			call.confirmedAttempt = attempt
			call.currentAttempt = attempt
			for other := range call.attempts {
				if other != attempt {
					call.failedAttempts[other] = struct{}{}
				}
			}
		}
	}
	if sip.ResponseCode == 503 && sip.CseqMethod == "INVITE" && identified {
		ca.setContinuationDeadline(call, ca.retryWindow)
	}
	if sip.Method == "INVITE" && sip.FromTag != "" {
		call.fromTag = sip.FromTag
	}
	if sip.CseqMethod == "INVITE" && sip.ResponseCode >= 200 && sip.ResponseCode < 300 && sip.ToTag != "" {
		call.toTag = sip.ToTag
	}

	return true
}

// updateCallState advances a call's state from one SIP message. method is
// the request method (empty/"RESPONSE" for responses); cseqMethod is the
// CSeq method token, which scopes response handling to the right
// transaction and is empty for older hunters that don't propagate it.
//
// NEW is accepted as a starting state throughout, so a call first observed
// mid-dialog — capture started after the INVITE, or packets reordered —
// still lands in a sensible state instead of being stuck in NEW.
func (ca *CallAggregator) updateCallState(call *AggregatedCall, method, cseqMethod string, responseCode uint32, timestamp time.Time) {
	if call.State == CallStateMessage {
		return
	}
	oldState := call.State

	switch method {
	case "INVITE":
		if call.State == CallStateNew {
			call.State = CallStateTrying
		}
	case "ACK":
		// ACK confirms a 2xx — the call is up. Accept it from the early
		// dialog states, and from NEW: a call first observed via its ACK
		// (the INVITE was missed or arrived out of order) is established.
		switch call.State {
		case CallStateNew, CallStateTrying, CallStateRinging, CallStateProgress:
			call.State = CallStateActive
		}
	case "INFO", "PRACK", "UPDATE", "REFER":
		// Mid-dialog requests only occur inside an established INVITE
		// dialog. Seeing one as a call's first packet means the call is
		// already up — pull a freshly-created call out of NEW.
		if call.State == CallStateNew {
			call.State = CallStateActive
		}
	case "BYE":
		// Transition to ENDING state with timewait instead of immediate ENDED.
		// This allows trailing RTP packets to be captured after BYE.
		// The call will transition to ENDED after the timewait period expires
		// (checked by IsTimewaitExpired and CompleteTimewait methods).
		// Don't transition from terminal states (Failed, Cancelled, Busy, Ended, Ending).
		switch call.State {
		case CallStateEnding, CallStateEnded, CallStateFailed, CallStateCancelled, CallStateBusy:
			// Already in a terminal state, ignore BYE
		default:
			call.State = CallStateEnding
			call.TimewaitStart = timestamp
			call.timewaitSince, call.timewaitKnown = ca.decisionTimeLocked(call), true
			call.EndTime = timestamp // EndTime is set when BYE is received
		}
	case "MESSAGE":
		// A SIP MESSAGE is a standalone transaction (SMS / pager-mode), not a
		// dialog — there is no BYE, so it must not be tracked as an ongoing
		// call. Mark it terminal and stamp EndTime so the TUI freezes the
		// duration. Don't transition out of a genuine call/terminal state.
		switch call.State {
		case CallStateEnding, CallStateEnded, CallStateFailed, CallStateCancelled, CallStateBusy, CallStateActive:
			// Already an established/terminal call — ignore a stray MESSAGE.
		default:
			call.State = CallStateMessage
			call.EndTime = timestamp
		}
	}

	// Handle provisional responses (1xx)
	inviteResponse := cseqMethod == "" || cseqMethod == "INVITE"
	if responseCode >= 300 && call.State == CallStateActive {
		return // A legacy response cannot end an already established call.
	}
	if responseCode == 180 && inviteResponse {
		// 180 Ringing - phone is actually ringing
		switch call.State {
		case CallStateNew, CallStateTrying:
			call.State = CallStateRinging
		}
	} else if responseCode == 183 && inviteResponse {
		// 183 Session Progress - early media established
		switch call.State {
		case CallStateNew, CallStateTrying, CallStateRinging:
			call.State = CallStateProgress
		}
	}

	// Handle success responses (2xx). The CSeq method scopes the
	// transition: a 2xx for a BYE ends the call, a 2xx for an INVITE
	// answers it. An empty cseqMethod (older hunters) keeps the historical
	// INVITE-style behavior.
	if responseCode >= 200 && responseCode < 300 {
		switch cseqMethod {
		case "BYE":
			// 2xx confirming a BYE. Leave a call already in ENDING alone so
			// its timewait runs for trailing RTP; for a call first seen
			// here (NEW) enter ENDING so trailing RTP is still captured.
			if call.State == CallStateNew {
				call.State = CallStateEnding
				call.TimewaitStart = timestamp
				call.timewaitSince, call.timewaitKnown = ca.decisionTimeLocked(call), true
				call.EndTime = timestamp
			}
		case "CANCEL":
			// 2xx for a CANCEL — the 487 finalizes the call; leave state.
		case "MESSAGE":
			// 2xx (200/202) acking a standalone SIP MESSAGE. If the request was
			// missed and this response is the first packet seen, classify it as
			// an SMS transaction rather than promoting it to an active call.
			switch call.State {
			case CallStateNew, CallStateTrying:
				call.State = CallStateMessage
				call.EndTime = timestamp
			}
		case "", "INVITE":
			// INVITE (or unknown / older hunter) — the call was answered.
			switch call.State {
			case CallStateNew, CallStateTrying, CallStateRinging, CallStateProgress:
				call.State = CallStateActive
			}
		}
	} else if responseCode == 486 && inviteResponse {
		// 486 Busy Here - callee is busy
		call.State = CallStateBusy
		call.EndTime = timestamp
	} else if responseCode == 487 && inviteResponse {
		// 487 Request Terminated - server's response to CANCEL
		call.State = CallStateCancelled
		call.EndTime = timestamp
	} else if responseCode >= 300 {
		if !inviteResponse {
			return
		}
		// Store the final INVITE status for display.
		call.State = CallStateFailed
		call.LastResponseCode = responseCode
		call.EndTime = timestamp // Use packet timestamp instead of time.Now()
	}

	// Log state transitions
	if oldState != call.State {
		logger.Info("Call state transition",
			"call_id", call.CallID,
			"from_state", oldState.String(),
			"to_state", call.State.String(),
			"method", method,
			"response_code", responseCode)
	}
}

// analysisClockCurrentLocked prevents queued file work from falling back to wall
// time or borrowing a replacement owner that reused the same scope string.
func (ca *CallAggregator) analysisClockCurrentLocked(scope string, expected []*observationclock.Clock) bool {
	return scope != "" && len(expected) == 1 && expected[0] != nil && ca.analysisClockLocked(scope) == expected[0]
}

// processRTPPacketWithCodec processes an RTP packet with pre-extracted codec information
func (ca *CallAggregator) processRTPPacketWithCodec(packet *data.CapturedPacket, hunterID string, timestamp time.Time, codec string) {
	ca.processRTPPacketInternal(packet, hunterID, timestamp, codec, "")
}

func (ca *CallAggregator) processRTPPacket(packet *data.CapturedPacket, hunterID string, timestamp time.Time) {
	ca.processRTPPacketFromDomain(packet, hunterID, timestamp, "")
}

func (ca *CallAggregator) processRTPPacketFromDomain(packet *data.CapturedPacket, hunterID string, timestamp time.Time, analysisScope string, expectedClock ...*observationclock.Clock) bool {
	return ca.processRTPPacketInternal(packet, hunterID, timestamp, "", analysisScope, expectedClock...)
}

func (ca *CallAggregator) processRTPPacketInternal(packet *data.CapturedPacket, hunterID string, timestamp time.Time, preExtractedCodec, analysisScope string, expectedClock ...*observationclock.Clock) bool {
	rtp := packet.Metadata.Rtp
	if rtp == nil {
		return true
	}

	// Get CallID from SIP metadata (hunter includes this for RTP association)
	sip := packet.Metadata.Sip
	if sip == nil || sip.CallId == "" {
		logger.Debug("RTP packet without CallID, skipping quality tracking",
			"ssrc", rtp.Ssrc,
			"hunter", hunterID)
		return true
	}

	callID := sip.CallId

	ca.mu.Lock()
	defer ca.mu.Unlock()
	if (packet.OfflineProvenance != nil || len(expectedClock) == 1 && expectedClock[0] != nil) && !ca.analysisClockCurrentLocked(analysisScope, expectedClock) {
		logger.Warn("Rejected file RTP packet after analysis scope retirement")
		return false
	}

	// Find or create the associated call
	call, exists := ca.calls[callID]
	if exists && len(expectedClock) == 1 && call.analysisClock != expectedClock[0] {
		return false
	}
	ca.callsDirty = true // Invalidate cache on admitted mutation
	if !exists {
		// Determine if this is an RTP-only call (synthetic CallID)
		isRTPOnly := strings.HasPrefix(callID, "rtp-")
		callState := CallStateActive
		if isRTPOnly {
			callState = CallStateRTPOnly
		}

		// Extract From/To from SIP metadata if available
		// For RTP-only calls: contains IP:port pairs set by bridge.go
		// For SIP-correlated calls: contains party info from CallTracker lookup
		var from, to string
		if sip != nil {
			from = sip.FromUri
			to = sip.ToUri
		}

		// Create a minimal call entry from RTP
		clock := ca.analysisClockLocked(analysisScope)
		call = &AggregatedCall{
			CallID:             callID,
			analysisClock:      clock,
			unclockedRetention: clock != nil && !clock.Known(),
			State:              callState,
			From:               from,
			To:                 to,
			StartTime:          timestamp,
			LastPacketTime:     timestamp,
			Hunters:            []string{hunterID},
			// Note: RTPStats is intentionally not initialized here - will be done below
		}

		// Evict LRU (least recently used) if at capacity
		if ca.lruList.Len() >= ca.maxCalls {
			// Remove from back (least recently used)
			oldest := ca.lruList.Back()
			if oldest != nil {
				oldestCallID := oldest.Value.(string)
				ca.lruList.Remove(oldest)
				delete(ca.lruIndex, oldestCallID)
				ca.forgetCallSMSLocked(ca.calls[oldestCallID])
				delete(ca.calls, oldestCallID)
				delete(ca.retired, oldestCallID)
				delete(ca.retiredSSRC, oldestCallID)
				delete(ca.retiredPorts, oldestCallID)
				delete(ca.retiredRTPPairs, oldestCallID)
				delete(ca.retiredFromTags, oldestCallID)
				delete(ca.retiredTagBlock, oldestCallID)
				delete(ca.retiredPortBlock, oldestCallID)
				logger.Debug("Evicted LRU call (buffer full, RTP path)",
					"call_id", oldestCallID)
			}
		}

		// Add new call to front (most recently used)
		elem := ca.lruList.PushFront(callID)
		ca.lruIndex[callID] = elem

		ca.calls[callID] = call
		logger.Debug("Created call entry from RTP packet",
			"call_id", callID,
			"ssrc", rtp.Ssrc,
			"hunter", hunterID)
	} else {
		// Move existing call to front (most recently used)
		if elem, ok := ca.lruIndex[callID]; ok {
			ca.lruList.MoveToFront(elem)
		}
	}

	// Update last packet time
	call.LastPacketTime = timestamp
	if call.seenSSRC == nil {
		call.seenSSRC = make(map[uint32]struct{})
	}
	if len(call.seenSSRC) < 8 {
		call.seenSSRC[rtp.Ssrc] = struct{}{}
	}
	if pair, ok := rtpPortPairFromPacket(packet); ok {
		if call.observedRTPPairs == nil {
			call.observedRTPPairs = make(map[rtpPortPair]struct{})
		}
		if _, known := call.observedRTPPairs[pair]; !known {
			if len(call.observedRTPPairs) >= 128 {
				call.rtpPairOverflow = true
			} else {
				call.observedRTPPairs[pair] = struct{}{}
			}
		}
	}

	// Initialize RTP stats if not already done
	if call.RTPStats == nil {
		// Validate RTP sequence number fits in uint16
		var lastSeq uint16
		if rtp.Sequence > uint32(^uint16(0)) {
			logger.Warn("RTP sequence number out of uint16 range, truncating",
				"original_seq", rtp.Sequence,
				"truncated_to", uint16(rtp.Sequence))
			lastSeq = uint16(rtp.Sequence) // Truncate to lower 16 bits
		} else {
			lastSeq = uint16(rtp.Sequence)
		}

		call.RTPStats = &RTPQualityStats{
			Codec:           "Unknown",
			LastSeqNum:      lastSeq,
			LastTimestamp:   rtp.Timestamp,
			LastArrivalTime: timestamp,
		}
		logger.Debug("Initialized RTP stats for call",
			"call_id", callID,
			"initial_seq", lastSeq)
	}

	stats := call.RTPStats

	// Extract codec - prefer pre-extracted codec (from packet detector in offline mode)
	if stats.Codec == "Unknown" || stats.Codec == "" {
		if preExtractedCodec != "" && preExtractedCodec != "Unknown" {
			stats.Codec = preExtractedCodec
			logger.Debug("Using pre-extracted codec from packet detector",
				"call_id", callID,
				"codec", stats.Codec)
		} else {
			// Validate payload type fits in uint8
			var payloadType uint8
			if rtp.PayloadType > uint32(^uint8(0)) {
				logger.Warn("RTP payload type out of uint8 range, setting to Unknown",
					"original_type", rtp.PayloadType)
				payloadType = 255 // Use max uint8 value for unknown
			} else {
				payloadType = uint8(rtp.PayloadType)
			}
			stats.Codec = payloadTypeToCodec(payloadType)
			logger.Debug("Detected codec from RTP payload type",
				"call_id", callID,
				"payload_type", payloadType,
				"codec", stats.Codec)
		}
	}

	// Detect packet loss from sequence number gaps
	if stats.TotalPackets > 0 {
		// Validate RTP sequence number fits in uint16
		var actualSeq uint16
		if rtp.Sequence > uint32(^uint16(0)) {
			logger.Warn("RTP sequence number out of uint16 range, truncating for gap detection",
				"original_seq", rtp.Sequence,
				"truncated_to", uint16(rtp.Sequence))
			actualSeq = uint16(rtp.Sequence) // Truncate to lower 16 bits
		} else {
			actualSeq = uint16(rtp.Sequence)
		}

		expectedSeq := stats.LastSeqNum + 1

		// Handle sequence number wraparound (uint16 overflow)
		var gap int
		if actualSeq >= expectedSeq {
			gap = int(actualSeq - expectedSeq)
		} else {
			// Wraparound occurred
			gap = int(65535 - uint32(expectedSeq) + uint32(actualSeq) + 1)
		}

		if gap > 0 {
			// Detect out-of-order or lost packets
			if gap < 1000 { // Sanity check: ignore large gaps (likely restart)
				stats.LostPackets += gap
				logger.Debug("Detected packet loss",
					"call_id", callID,
					"expected_seq", expectedSeq,
					"actual_seq", actualSeq,
					"gap", gap,
					"total_lost", stats.LostPackets)
			}
		}

		// Update LastSeqNum for next comparison
		stats.LastSeqNum = actualSeq
	} else {
		// First packet - just initialize LastSeqNum
		if rtp.Sequence > uint32(^uint16(0)) {
			logger.Warn("RTP sequence number out of uint16 range, truncating",
				"original_seq", rtp.Sequence,
				"truncated_to", uint16(rtp.Sequence))
			stats.LastSeqNum = uint16(rtp.Sequence) // Truncate to lower 16 bits
		} else {
			stats.LastSeqNum = uint16(rtp.Sequence)
		}
	}

	stats.TotalPackets++

	// Calculate packet loss percentage
	if stats.TotalPackets > 0 {
		stats.PacketLoss = (float64(stats.LostPackets) / float64(stats.TotalPackets)) * 100.0
	}

	// Calculate jitter using RFC 3550 algorithm
	// D(i,j) = (Rj - Ri) - (Sj - Si)
	// J(i) = J(i-1) + (|D(i-1,i)| - J(i-1))/16
	// where R is packet arrival time, S is RTP timestamp
	if stats.TotalPackets > 1 {
		// Calculate arrival time difference in milliseconds
		arrivalDiffMs := float64(timestamp.Sub(stats.LastArrivalTime).Microseconds()) / 1000.0

		// Calculate RTP timestamp difference in milliseconds
		// Assuming 8kHz clock rate (common for voice codecs like G.711, G.729)
		timestampDiff := int64(rtp.Timestamp) - int64(stats.LastTimestamp)
		timestampDiffMs := float64(timestampDiff) / 8.0

		// D = difference between actual arrival spacing and expected spacing
		d := arrivalDiffMs - timestampDiffMs
		if d < 0 {
			d = -d
		}

		// Update jitter with smoothing factor (1/16 as per RFC 3550)
		stats.Jitter = stats.Jitter + (d-stats.Jitter)/16.0
	}

	stats.LastTimestamp = rtp.Timestamp
	stats.LastArrivalTime = timestamp

	// Calculate MOS (Mean Opinion Score) based on packet loss and jitter
	stats.MOS = calculateMOS(stats.PacketLoss, stats.Jitter)

	call.PacketCount++
	return true
}

// GetCalls returns all tracked calls sorted by StartTime (chronological order).
// LRU is the eviction policy only; display order is always chronological.
// Uses caching to avoid repeated deep-copy and sort operations.
func (ca *CallAggregator) GetCalls() []AggregatedCall {
	ca.mu.Lock()
	defer ca.mu.Unlock()

	// Rebuild cache if dirty
	if ca.callsDirty {
		ca.cachedCalls = make([]AggregatedCall, 0, len(ca.calls))
		for _, call := range ca.calls {
			// Create a deep copy to avoid race conditions
			ca.cachedCalls = append(ca.cachedCalls, ca.deepCopyCall(call))
		}

		// Sort by StartTime for chronological display order, then by CallID as tiebreaker
		sort.Slice(ca.cachedCalls, func(i, j int) bool {
			if ca.cachedCalls[i].StartTime.Equal(ca.cachedCalls[j].StartTime) {
				return ca.cachedCalls[i].CallID < ca.cachedCalls[j].CallID
			}
			return ca.cachedCalls[i].StartTime.Before(ca.cachedCalls[j].StartTime)
		})

		ca.callsDirty = false
	}

	// Return a deep copy of each call to avoid races when callers modify the returned data
	// (AggregatedCall contains pointer/slice fields that would be shared with shallow copy)
	result := make([]AggregatedCall, len(ca.cachedCalls))
	for i := range ca.cachedCalls {
		result[i] = ca.deepCopyCall(&ca.cachedCalls[i])
	}
	return result
}

// GetActiveCalls returns only active calls (not ended, failed, cancelled, or busy).
// Note: Calls in ENDING state (BYE timewait) are included as they are still accepting packets.
func (ca *CallAggregator) GetActiveCalls() []AggregatedCall {
	ca.mu.RLock()
	defer ca.mu.RUnlock()

	calls := make([]AggregatedCall, 0)
	for _, call := range ca.calls {
		if call.State != CallStateEnded && call.State != CallStateFailed &&
			call.State != CallStateCancelled && call.State != CallStateBusy && call.State != CallStateMessage {
			// Create a deep copy to avoid race conditions
			calls = append(calls, ca.deepCopyCall(call))
		}
	}

	return calls
}

// GetCall returns a specific call by ID
func (ca *CallAggregator) GetCall(callID string) (*AggregatedCall, bool) {
	ca.mu.RLock()
	defer ca.mu.RUnlock()

	call, exists := ca.calls[callID]
	if !exists {
		return nil, false
	}

	// Return a deep copy to avoid race conditions
	callCopy := ca.deepCopyCall(call)
	return &callCopy, true
}

// GetCallCount returns the total number of tracked calls
func (ca *CallAggregator) GetCallCount() int {
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	return len(ca.calls)
}

// deepCopyCall creates a deep copy of an AggregatedCall to avoid race conditions.
// Caller must hold at least a read lock (ca.mu.RLock()).
func (ca *CallAggregator) deepCopyCall(call *AggregatedCall) AggregatedCall {
	callCopy := AggregatedCall{
		CallID:             call.CallID,
		SMS:                types.CloneSMSRecords(call.SMS),
		From:               call.From,
		To:                 call.To,
		State:              call.State,
		LastResponseCode:   call.LastResponseCode,
		StartTime:          call.StartTime,
		EndTime:            call.EndTime,
		LastPacketTime:     call.LastPacketTime,
		TimewaitStart:      call.TimewaitStart,
		PacketCount:        call.PacketCount,
		SIPMethod:          call.SIPMethod,
		RetryDeadline:      call.RetryDeadline,
		awaitingForkAnswer: call.awaitingForkAnswer,
		awaitingFailureACK: call.awaitingFailureACK,
		retryDeadlineKnown: call.retryDeadlineKnown,
		AttemptVersion:     call.AttemptVersion,
	}

	// Deep copy pointer fields (RTPStats)
	if call.RTPStats != nil {
		rtpCopy := *call.RTPStats
		callCopy.RTPStats = &rtpCopy
	}

	// Deep copy slice fields (Hunters)
	if len(call.Hunters) > 0 {
		callCopy.Hunters = make([]string, len(call.Hunters))
		copy(callCopy.Hunters, call.Hunters)
	}

	return callCopy
}

// TriggerMerge is a public method to trigger merging of an RTP-only call into a real SIP call.
// This is called by the TUI's TCP reassembly handler when SIP with SDP is detected
// and an existing RTP-only call is found for that endpoint.
func (ca *CallAggregator) TriggerMerge(syntheticCallID, realCallID string) {
	ca.mergeRTPOnlyCall(syntheticCallID, realCallID)
}

// mergeRTPOnlyCall merges data from an RTP-only (synthetic) call into a real SIP call.
// This is called when SIP signaling arrives for an endpoint that was already
// tracked as an RTP-only stream. The RTP stats, packet counts, and timing from
// the synthetic call are transferred to the real call, and the synthetic call is removed.
func (ca *CallAggregator) mergeRTPOnlyCall(syntheticCallID, realCallID string) {
	if syntheticCallID == "" || realCallID == "" || syntheticCallID == realCallID {
		return
	}

	mergeAttempts.Add(1)

	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.callsDirty = true // Invalidate cache on potential mutation

	syntheticCall, exists := ca.calls[syntheticCallID]
	if !exists {
		logger.Debug("Synthetic call not found for merge",
			"synthetic_call_id", syntheticCallID,
			"real_call_id", realCallID)
		return
	}
	mergeSyntheticFound.Add(1)

	// Get or create the real call
	realCall, realExists := ca.calls[realCallID]
	if !realExists {
		// Real call doesn't exist yet - this happens for late-offer calls where
		// 200 OK (response) arrives with SDP but INVITE was missed or had no SDP.
		// Instead of losing the data, rename the synthetic call to the real CallID.
		logger.Debug("Real call not found during merge, renaming synthetic call",
			"synthetic_call_id", syntheticCallID,
			"real_call_id", realCallID)

		// Rename the synthetic call to use the real CallID
		syntheticCall.CallID = realCallID

		// Update state from RTP-only to Active since we now have SIP correlation
		if syntheticCall.State == CallStateRTPOnly {
			syntheticCall.State = CallStateActive
		}

		// Update maps: remove old key, add new key
		delete(ca.calls, syntheticCallID)
		ca.calls[realCallID] = syntheticCall

		// Update LRU index
		if elem, ok := ca.lruIndex[syntheticCallID]; ok {
			elem.Value = realCallID // Update the value in the list element
			delete(ca.lruIndex, syntheticCallID)
			ca.lruIndex[realCallID] = elem
		}

		mergeSuccess.Add(1)
		logger.Info("Renamed RTP-only call to SIP call (late-offer)",
			"synthetic_call_id", syntheticCallID,
			"real_call_id", realCallID,
			"packets", syntheticCall.PacketCount)
		return // Already handled, don't delete below
	} else {
		mergeRealFound.Add(1)
		// Merge data from synthetic to real call
		// Use earlier start time
		if syntheticCall.StartTime.Before(realCall.StartTime) {
			realCall.StartTime = syntheticCall.StartTime
		}

		// Transfer RTP stats if the real call doesn't have any yet
		if realCall.RTPStats == nil && syntheticCall.RTPStats != nil {
			realCall.RTPStats = syntheticCall.RTPStats
		} else if realCall.RTPStats != nil && syntheticCall.RTPStats != nil {
			// Merge stats - add packet counts
			realCall.RTPStats.TotalPackets += syntheticCall.RTPStats.TotalPackets
			realCall.RTPStats.LostPackets += syntheticCall.RTPStats.LostPackets
			// Recalculate packet loss percentage
			if realCall.RTPStats.TotalPackets > 0 {
				realCall.RTPStats.PacketLoss = (float64(realCall.RTPStats.LostPackets) / float64(realCall.RTPStats.TotalPackets)) * 100.0
			}
			// Keep codec if real call doesn't have one
			if realCall.RTPStats.Codec == "" || realCall.RTPStats.Codec == "Unknown" {
				realCall.RTPStats.Codec = syntheticCall.RTPStats.Codec
			}
		}

		// Add packet count
		realCall.PacketCount += syntheticCall.PacketCount

		// Merge hunters list
		for _, hunter := range syntheticCall.Hunters {
			if !contains(realCall.Hunters, hunter) {
				realCall.Hunters = append(realCall.Hunters, hunter)
			}
		}

		mergeSuccess.Add(1)
		logger.Info("Merged RTP-only call into SIP call",
			"synthetic_call_id", syntheticCallID,
			"real_call_id", realCallID,
			"merged_packets", syntheticCall.PacketCount)
	}

	// Remove synthetic call from tracking
	delete(ca.calls, syntheticCallID)
	if elem, ok := ca.lruIndex[syntheticCallID]; ok {
		ca.lruList.Remove(elem)
		delete(ca.lruIndex, syntheticCallID)
	}
}

// CleanupEndedCalls removes ended calls older than the specified duration
// NOTE: Ring buffer now handles call cleanup (FIFO when buffer is full)
// This function is kept for API compatibility but does not expire calls based on time
func (ca *CallAggregator) CleanupEndedCalls(maxAge time.Duration) int {
	return 0
}

// SetBYETimewait sets the timewait duration for calls after BYE is received.
// This allows trailing RTP packets to be captured before the call fully ends.
func (ca *CallAggregator) SetBYETimewait(d time.Duration) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.byeTimewait = d
}

// GetBYETimewait returns the current BYE timewait duration.
func (ca *CallAggregator) GetBYETimewait() time.Duration {
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	return ca.byeTimewait
}

func (ca *CallAggregator) timewaitExpiredLocked(call *AggregatedCall) bool {
	now := ca.decisionTimeLocked(call)
	if call.awaitingForkAnswer {
		return !now.Before(call.RetryDeadline)
	}
	return now.Sub(callTimewaitStart(call)) >= ca.byeTimewait
}

// IsTimewaitExpired checks if a call in ENDING state has completed its timewait period.
// Returns false if the call is not in ENDING state or timewait has not expired.
func (ca *CallAggregator) IsTimewaitExpired(callID string) bool {
	ca.mu.RLock()
	defer ca.mu.RUnlock()

	call, exists := ca.calls[callID]
	if !exists {
		return false
	}

	if call.State != CallStateEnding {
		return false
	}

	// Check if timewait has expired
	return ca.timewaitExpiredLocked(call)
}

// CompleteTimewait transitions a call from ENDING to ENDED state if timewait has expired.
// Returns true if the transition was made, false otherwise.
func (ca *CallAggregator) CompleteTimewait(callID string) bool {
	ca.mu.Lock()
	defer ca.mu.Unlock()

	call, exists := ca.calls[callID]
	if !exists {
		return false
	}

	if call.State != CallStateEnding {
		return false
	}

	// Check if timewait has expired
	if !ca.timewaitExpiredLocked(call) {
		return false
	}

	// Transition to ENDED
	oldState := call.State
	call.State = CallStateEnded
	ca.callsDirty = true

	logger.Info("Call timewait completed",
		"call_id", callID,
		"from_state", oldState.String(),
		"to_state", call.State.String(),
		"timewait_duration", ca.decisionTimeLocked(call).Sub(callTimewaitStart(call)))

	return true
}

// GetEndingCalls returns a list of call IDs that are in ENDING state (BYE timewait).
// This is useful for monitoring and completing timewait periods.
func (ca *CallAggregator) GetEndingCalls() []string {
	ca.mu.RLock()
	defer ca.mu.RUnlock()

	var callIDs []string
	for callID, call := range ca.calls {
		if call.State == CallStateEnding {
			callIDs = append(callIDs, callID)
		}
	}
	return callIDs
}

// ProcessTimewaitExpiry checks all calls in ENDING state and transitions
// those with expired timewait to ENDED state. Returns the number of calls transitioned.
func (ca *CallAggregator) ProcessTimewaitExpiry() int {
	ca.mu.Lock()
	defer ca.mu.Unlock()

	count := 0
	for callID, call := range ca.calls {
		if call.State != CallStateEnding {
			continue
		}

		// Check if timewait has expired
		if ca.decisionTimeLocked(call).Sub(callTimewaitStart(call)) >= ca.byeTimewait {
			oldState := call.State
			call.State = CallStateEnded
			ca.callsDirty = true
			count++

			logger.Info("Call timewait completed (batch)",
				"call_id", callID,
				"from_state", oldState.String(),
				"to_state", call.State.String(),
				"timewait_duration", ca.decisionTimeLocked(call).Sub(callTimewaitStart(call)))
		}
	}

	return count
}

// contains checks if a slice contains a string
func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

// payloadTypeToCodec maps RTP payload type to codec name
// Based on IANA RTP Payload Types: https://www.iana.org/assignments/rtp-parameters/rtp-parameters.xhtml
func payloadTypeToCodec(pt uint8) string {
	codecs := map[uint8]string{
		0:   "G.711 µ-law",
		3:   "GSM",
		4:   "G.723",
		5:   "DVI4 8kHz",
		6:   "DVI4 16kHz",
		7:   "LPC",
		8:   "G.711 A-law",
		9:   "G.722",
		10:  "L16 Stereo",
		11:  "L16 Mono",
		12:  "QCELP",
		13:  "Comfort Noise",
		14:  "MPA",
		15:  "G.728",
		16:  "DVI4 11kHz",
		17:  "DVI4 22kHz",
		18:  "G.729",
		25:  "CelB",
		26:  "JPEG",
		28:  "nv",
		31:  "H.261",
		32:  "MPV",
		33:  "MP2T",
		34:  "H.263",
		101: "telephone-event", // DTMF
	}

	if codec, ok := codecs[pt]; ok {
		return codec
	}

	// Dynamic payload types (96-127) require SDP negotiation to determine codec
	if pt >= 96 && pt <= 127 {
		return "Dynamic"
	}

	return "Unknown"
}

// calculateMOS computes Mean Opinion Score from packet loss and jitter
// Uses the E-model (ITU-T G.107) simplified calculation
// MOS scale: 1.0 (bad) to 5.0 (excellent)
func calculateMOS(packetLoss, jitter float64) float64 {
	// Clamp inputs to reasonable ranges
	packetLoss = max(0, packetLoss)
	if packetLoss > 100 {
		packetLoss = 100
	}
	jitter = max(0, jitter)

	// Calculate R-factor (transmission rating factor)
	// R = R0 - Is - Id - Ie + A
	// Where:
	// R0 = 93.2 (base quality)
	// Is = simultaneous impairment (0 for VoIP)
	// Id = delay impairment (from jitter)
	// Ie = equipment impairment (from packet loss and codec)
	// A = advantage factor (0 for VoIP)

	// Delay impairment from jitter
	// Simplified: Id increases with jitter (threshold at 150ms)
	delayImpairment := 0.0
	if jitter > 150 {
		delayImpairment = (jitter - 150) / 10.0
	} else {
		delayImpairment = jitter / 40.0
	}

	// Equipment impairment from packet loss
	// Simplified: Ie = packet_loss_pct * factor
	equipmentImpairment := packetLoss * 2.5

	// Calculate R-factor
	rFactor := 93.2 - delayImpairment - equipmentImpairment

	// Clamp R-factor to valid range (0-100)
	rFactor = max(0, rFactor)
	if rFactor > 100 {
		rFactor = 100
	}

	// Convert R-factor to MOS
	// MOS = 1 + 0.035*R + 7*10^-6*R*(R-60)*(100-R)
	var mos float64
	if rFactor < 0 {
		mos = 1.0
	} else if rFactor > 100 {
		mos = 4.5
	} else {
		mos = 1.0 + 0.035*rFactor + 7e-6*rFactor*(rFactor-60)*(100-rFactor)
	}

	// Clamp MOS to valid range (1.0-5.0)
	if mos < 1.0 {
		mos = 1.0
	}
	if mos > 5.0 {
		mos = 5.0
	}

	return mos
}

// pruneSMSContent bounds display text across calls without changing call state.
// ca.mu is held by the caller.
func (ca *CallAggregator) pruneSMSContent() {
	retained := 0
	for _, call := range ca.calls {
		retained += types.SMSRecordsBytes(call.SMS)
	}
	for retained > types.SMSContentByteLimit {
		var oldest *AggregatedCall
		for _, call := range ca.calls {
			if len(call.SMS) > 0 && (oldest == nil || call.StartTime.Before(oldest.StartTime) || (call.StartTime.Equal(oldest.StartTime) && call.CallID < oldest.CallID)) {
				oldest = call
			}
		}
		if oldest == nil {
			return
		}
		retained -= types.SMSRecordsBytes(oldest.SMS)
		ca.forgetCallSMSLocked(oldest)
	}
}

// ExpireSMS advances the capture clock without changing terminal SMS call state.
func (ca *CallAggregator) ExpireSMS(now time.Time) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	for _, message := range ca.smsAssembler.Expire(now) {
		for _, call := range ca.calls {
			call.SMS = types.UpdateSMSAssembly(call.SMS, message)
		}
		ca.callsDirty = true
	}
}

func (ca *CallAggregator) forgetCallSMSLocked(call *AggregatedCall) {
	if call == nil {
		return
	}
	for _, record := range call.SMS {
		if lost := ca.smsAssembler.Forget(record.Message); lost != nil {
			for _, related := range ca.calls {
				related.SMS = types.UpdateSMSAssembly(related.SMS, lost)
			}
		}
	}
	call.SMS = nil
}

// ClearSMS releases all retained SMS content when a capture session stops.
func (ca *CallAggregator) ClearSMS() {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.smsAssembler.Close()
	for _, call := range ca.calls {
		call.SMS = nil
	}
	ca.cachedCalls = nil
	ca.callsDirty = true
}

// ExpireSMSDomain advances only one scoped analysis clock.
func (ca *CallAggregator) ExpireSMSDomain(domain string, now time.Time) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.expireSMSDomainLocked(domain, now)
}
func (ca *CallAggregator) expireSMSDomainLocked(domain string, now time.Time) {
	for _, message := range ca.smsAssembler.ExpireDomain(domain, now) {
		for _, call := range ca.calls {
			call.SMS = types.UpdateSMSAssembly(call.SMS, message)
		}
		ca.callsDirty = true
	}
}

// FinishCaptureAnalysis releases retained multipart assembly at a drained pass
// boundary. Historical display snapshots and shared capacity are preserved.
func (ca *CallAggregator) FinishCaptureAnalysis(domain string) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.smsAssembler.ForgetDomain(domain)
	delete(ca.analysisClocks, domain)
}

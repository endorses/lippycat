//go:build processor || tap || all

package processor

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/endorses/lippycat/internal/pkg/voip"
)

// CallState represents the state of a correlated call
type CallState int

const (
	CallStateTrying CallState = iota
	CallStateRinging
	CallStateEstablished
	CallStateEnded
)

func (cs CallState) String() string {
	switch cs {
	case CallStateTrying:
		return "TRYING"
	case CallStateRinging:
		return "RINGING"
	case CallStateEstablished:
		return "ESTABLISHED"
	case CallStateEnded:
		return "ENDED"
	default:
		return "UNKNOWN"
	}
}

// CallLeg represents one leg of a multi-hop call
type CallLeg struct {
	state        CallState
	continuation *correlatedContinuation
	CallID       string
	HunterID     string
	SrcIP        string
	DstIP        string
	Method       string
	ResponseCode uint32
	PacketCount  int
	StartTime    time.Time
	LastSeen     time.Time
}

type correlatedContinuation struct {
	fromTag string
	start   time.Time
	version uint64
}

// CorrelatedCall represents a call tracked across multiple hops
type CorrelatedCall struct {
	analysisClock   *observationclock.Clock
	decisionStart   time.Time
	decisionSeen    time.Time
	decisionKnown   bool
	retiredAt       time.Time
	analysisRetired bool
	analysisOwner   string
	analysisScope   string
	CorrelationID   string              // Hash of normalized tag pair
	TagPair         [2]string           // Normalized [tag1, tag2] (sorted)
	PhonePairKey    string              // Phone suffix pair key for B2BUA correlation
	FromUser        string              // From user (participant A)
	ToUser          string              // To user (participant B)
	CallLegs        map[string]*CallLeg // Key: CallID, Value: leg details
	StartTime       time.Time
	LastSeen        time.Time
	State           CallState // TRYING, RINGING, ESTABLISHED, ENDED
}

// PhoneCorrelationConfig configures phone number suffix matching
type PhoneCorrelationConfig struct {
	Enabled         bool          // Enable phone suffix correlation (default: true)
	MinSuffixDigits int           // Minimum digits for suffix matching (default: 7)
	TimeWindow      time.Duration // Max time between call legs (default: 30s)
}

// DefaultPhoneCorrelationConfig returns default phone correlation settings
func DefaultPhoneCorrelationConfig() PhoneCorrelationConfig {
	return PhoneCorrelationConfig{
		Enabled:         true,
		MinSuffixDigits: 7,
		TimeWindow:      30 * time.Second,
	}
}

// CallCorrelator correlates call legs based on SIP dialog tags and phone number suffixes
type CallCorrelator struct {
	nativeLiveClock  *observationclock.Clock
	analysisClocks   map[string]*observationclock.Clock
	now              func() time.Time
	calls            map[string]*CorrelatedCall // Key: CorrelationID
	callsByTag       map[string]string          // Key: individual tag -> CorrelationID (for quick lookup)
	callsByPhonePair map[string]string          // Key: phone suffix pair -> CorrelationID
	phoneConfig      PhoneCorrelationConfig
	mu               sync.RWMutex
	cleanupTicker    *time.Ticker
	stopCleanup      chan struct{}
}

// NewCallCorrelator creates a new call correlator with default phone correlation config
func NewCallCorrelator() *CallCorrelator {
	return NewCallCorrelatorWithConfig(DefaultPhoneCorrelationConfig())
}

// NewCallCorrelatorWithConfig creates a new call correlator with custom phone correlation config
func NewCallCorrelatorWithConfig(phoneConfig PhoneCorrelationConfig) *CallCorrelator {
	cc := &CallCorrelator{
		analysisClocks:   make(map[string]*observationclock.Clock),
		now:              observationclock.NewLive(nil).Now,
		calls:            make(map[string]*CorrelatedCall),
		callsByTag:       make(map[string]string),
		callsByPhonePair: make(map[string]string),
		phoneConfig:      phoneConfig,
		stopCleanup:      make(chan struct{}),
	}

	// Start cleanup goroutine
	cc.cleanupTicker = time.NewTicker(1 * time.Minute)
	go cc.cleanupLoop()

	return cc
}

// Stop stops the correlator cleanup goroutine
func (cc *CallCorrelator) Stop() {
	cc.cleanupTicker.Stop()
	close(cc.stopCleanup)
}

// ProcessPacket processes a packet and updates correlation state
func (cc *CallCorrelator) ProcessPacket(packet *data.CapturedPacket, hunterID string) {
	cc.processPacketScoped(packet, hunterID, "")
}

func (cc *CallCorrelator) processPacketScoped(packet *data.CapturedPacket, hunterID, scope string) {
	cc.mu.RLock()
	owner := ""
	if cc.analysisClocks[scope] != nil {
		owner = scope
	}
	cc.mu.RUnlock()
	cc.processPacketAnalysis(packet, hunterID, scope, owner)
}

// processPacketAnalysis separates correlation identity from the pass clock shared
// by merged file namespaces. A nonempty clock owner must already be active.
func (cc *CallCorrelator) processPacketAnalysis(packet *data.CapturedPacket, hunterID, namespace, clockOwner string) bool {
	return cc.processPacketWithCallState(packet, hunterID, namespace, clockOwner, nil)
}

func (cc *CallCorrelator) processAcceptedPacketAnalysis(packet *data.CapturedPacket, hunterID, namespace, clockOwner string, aggregator *voip.CallAggregator) bool {
	sip := packet.GetMetadata().GetSip()
	var acceptedCall *voip.AggregatedCall
	if aggregator != nil && sip != nil {
		acceptedCall, _ = aggregator.GetCall(sip.CallId)
	}
	if sip != nil && sip.ToTag == "" {
		if !canProjectCallCorrelation(sip) {
			return false
		}
		// The initial attempt, its final response, and the continuation all
		// precede this projection. An ordinary first INVITE needs no lookup.
		if acceptedCall == nil || acceptedCall.State != voip.CallStateTrying || acceptedCall.AttemptVersion == 0 || acceptedCall.PacketCount < 3 {
			return true
		}
	}
	return cc.processPacketWithCallState(packet, hunterID, namespace, clockOwner, acceptedCall)
}

func canProjectCallCorrelation(sip *data.SIPMetadata) bool {
	return sip != nil && sip.CallId != "" && sip.FromTag != "" &&
		(sip.ToTag != "" || sip.Method == "INVITE" && sip.ResponseCode == 0 && sip.CseqNumber != 0 && sip.ViaBranch != "")
}

func (cc *CallCorrelator) processPacketWithCallState(packet *data.CapturedPacket, hunterID, namespace, clockOwner string, acceptedCall *voip.AggregatedCall) bool {
	if packet == nil || packet.Metadata == nil || packet.Metadata.Sip == nil {
		return false
	}

	sip := packet.Metadata.Sip
	timestamp, err := packetwire.PacketAnalysisTime(packet)
	if err != nil {
		logger.Warn("Rejected call correlation timestamp", "error", err)
		return false
	}
	var observation time.Time
	var observationKnown bool
	if packet.OfflineProvenance != nil {
		observation, observationKnown, err = packetwire.PacketObservationTimestamp(packet)
		if err != nil {
			logger.Warn("Rejected call correlation observation time", "error", err)
			return false
		}
	}

	// Extract tags
	fromTag := sip.FromTag
	toTag := sip.ToTag

	// Only the authoritative aggregate can project an early continuation into
	// an existing group. Direct callers still need the complete tag pair.
	if toTag == "" && acceptedCall == nil {
		logger.Debug("SIP packet without ToTag (early dialog), skipping correlation",
			"call_id", sip.CallId,
			"method", sip.Method,
			"from_tag", fromTag)
		return false
	}

	var tagCorrelationID string
	if toTag != "" {
		tagCorrelationID = generateCorrelationID(fromTag, toTag)
		if tagCorrelationID == "" {
			return false
		}
		if namespace != "" {
			tagCorrelationID = generateCorrelationID(namespace, tagCorrelationID)
		}
	}

	// Prefer full URIs if available, fallback to username only
	fromUser := sip.FromUri
	if fromUser == "" {
		fromUser = sip.FromUser
	}
	toUser := sip.ToUri
	if toUser == "" {
		toUser = sip.ToUser
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()
	var retainedAt time.Time
	windowAt := timestamp
	clock := cc.analysisClocks[clockOwner]
	if clockOwner == voip.NativeLiveCallClockOwner {
		clock = cc.nativeLiveClock
	}
	if (clockOwner != "" && clock == nil) || (packet.OfflineProvenance != nil && (clock == nil || !clock.Replay())) {
		logger.Warn("Rejected file call correlation without an owned analysis scope")
		return false
	}
	if clock != nil {
		if !clock.Replay() {
			cc.expireLocked(clockOwner, true, 20*time.Minute)
		} else if observationKnown {
			cc.advanceCaptureAnalysisLocked(clockOwner, clock, observation)
		}
		retainedAt = clock.Now()
		windowAt = retainedAt
	} else {
		retainedAt = cc.now()
	}
	if toTag == "" {
		cc.projectEarlyContinuationLocked(sip, namespace, clockOwner, acceptedCall, timestamp, retainedAt, clock == nil || clock.Known())
		return true
	}

	// Try to find an existing call by tag correlation ID first
	call, exists := cc.calls[tagCorrelationID]
	if exists && (call.analysisRetired || call.analysisOwner != clockOwner) {
		return false
	}

	// If not found by tag, try phone suffix correlation (for B2BUA scenarios)
	var phonePairKey string
	if !exists && cc.phoneConfig.Enabled {
		phonePairKey = phoneSuffixPairKey(fromUser, toUser, cc.phoneConfig.MinSuffixDigits)
		if phonePairKey != "" && namespace != "" {
			phonePairKey = scopedCallKey(namespace, phonePairKey)
		}
		if phonePairKey != "" {
			if existingCorrelationID, found := cc.callsByPhonePair[phonePairKey]; found {
				if existingCall, callFound := cc.calls[existingCorrelationID]; callFound && !existingCall.analysisRetired && existingCall.analysisOwner == clockOwner && (clock == nil || existingCall.decisionKnown && clock.Known()) {
					// Check time window - only correlate if within configured window
					start := existingCall.StartTime
					if existingCall.analysisClock != nil {
						start = existingCall.decisionStart
					}
					age := windowAt.Sub(start)
					if age >= 0 && age <= cc.phoneConfig.TimeWindow {
						call = existingCall
						exists = true
						logger.Info("Correlated call leg via phone suffix",
							"correlation_id", existingCorrelationID,
							"phone_pair_key", phonePairKey,
							"call_id", sip.CallId,
							"from_user", fromUser,
							"to_user", toUser)
					}
				}
			}
		}
	}

	// Ensure phonePairKey is computed if not already (needed for new calls)
	if phonePairKey == "" && cc.phoneConfig.Enabled {
		phonePairKey = phoneSuffixPairKey(fromUser, toUser, cc.phoneConfig.MinSuffixDigits)
		if phonePairKey != "" && namespace != "" {
			phonePairKey = scopedCallKey(namespace, phonePairKey)
		}
	}

	if !exists {
		// Create normalized tag pair (sorted alphabetically)
		tags := []string{fromTag, toTag}
		sort.Strings(tags)

		call = &CorrelatedCall{
			analysisScope: namespace, analysisOwner: clockOwner,
			analysisClock: clock, decisionStart: windowAt, decisionSeen: retainedAt, decisionKnown: clock == nil || clock.Known(),
			CorrelationID: tagCorrelationID,
			TagPair:       [2]string{tags[0], tags[1]},
			PhonePairKey:  phonePairKey,
			FromUser:      fromUser,
			ToUser:        toUser,
			CallLegs:      make(map[string]*CallLeg),
			StartTime:     timestamp,
			LastSeen:      timestamp,
			State:         CallStateTrying,
		}
		cc.calls[tagCorrelationID] = call

		// Index by both tags for quick lookup
		cc.callsByTag[correlationTagKey(namespace, tags[0])] = tagCorrelationID
		cc.callsByTag[correlationTagKey(namespace, tags[1])] = tagCorrelationID

		// Index by phone pair for B2BUA correlation
		if cc.phoneConfig.Enabled && phonePairKey != "" {
			cc.callsByPhonePair[phonePairKey] = tagCorrelationID
		}

		logger.Info("New correlated call detected",
			"correlation_id", tagCorrelationID,
			"tag_pair", tags,
			"phone_pair_key", phonePairKey,
			"from_user", fromUser,
			"to_user", toUser)
	}

	// Find or create call leg
	leg, legExists := call.CallLegs[sip.CallId]
	if !legExists {
		leg = &CallLeg{
			CallID:    sip.CallId,
			HunterID:  hunterID,
			SrcIP:     packet.Metadata.SrcIp,
			DstIP:     packet.Metadata.DstIp,
			StartTime: timestamp,
			LastSeen:  timestamp,
		}
		call.CallLegs[sip.CallId] = leg

		logger.Info("New call leg detected for correlated call",
			"correlation_id", call.CorrelationID,
			"call_id", sip.CallId,
			"hunter_id", hunterID,
			"leg_count", len(call.CallLegs))
	}

	// Update leg state
	leg.Method = sip.Method
	leg.ResponseCode = sip.ResponseCode
	leg.PacketCount++
	leg.LastSeen = timestamp

	// Update call state
	call.LastSeen = timestamp
	call.decisionSeen, call.decisionKnown = retainedAt, clock == nil || clock.Known()
	if acceptedCall != nil {
		leg.state = correlatedLegState(acceptedCall.State)
		if acceptedCall.HasContinuationDeadline() && acceptedCall.AttemptVersion != 0 &&
			!acceptedCall.AwaitingForkAnswer() && sip.CseqMethod == "INVITE" && sip.ResponseCode >= 300 {
			leg.continuation = &correlatedContinuation{fromTag: fromTag, start: acceptedCall.StartTime, version: acceptedCall.AttemptVersion}
		} else if !acceptedCall.HasContinuationDeadline() {
			leg.continuation = nil
		}
	} else {
		updateLegacyLegState(leg, sip.Method, sip.CseqMethod, sip.ResponseCode)
	}
	cc.updateCallState(call, leg)
	return true
}

func (cc *CallCorrelator) projectEarlyContinuationLocked(sip *data.SIPMetadata, namespace, clockOwner string, acceptedCall *voip.AggregatedCall, timestamp, retainedAt time.Time, decisionKnown bool) {
	for _, call := range cc.calls {
		if call.analysisRetired || call.analysisOwner != clockOwner || call.analysisScope != namespace {
			continue
		}
		leg := call.CallLegs[sip.CallId]
		if leg == nil || leg.continuation == nil {
			continue
		}
		before := leg.continuation
		if before.fromTag != sip.FromTag || !before.start.Equal(acceptedCall.StartTime) || before.version >= acceptedCall.AttemptVersion {
			continue
		}
		leg.state = CallStateTrying
		leg.continuation = nil
		leg.Method, leg.ResponseCode = sip.Method, 0
		leg.PacketCount++
		leg.LastSeen, call.LastSeen = timestamp, timestamp
		call.decisionSeen, call.decisionKnown = retainedAt, decisionKnown
		cc.updateCallState(call, leg)
	}
}

// ProcessPacketDisplay processes a PacketDisplay (for TUI offline mode)
func (cc *CallCorrelator) ProcessPacketDisplay(pkt *types.PacketDisplay, nodeID string) {
	if pkt.VoIPData == nil {
		return
	}

	voip := pkt.VoIPData

	// Extract tags
	fromTag := voip.FromTag
	toTag := voip.ToTag

	// Handle early dialog: defer correlation until ToTag is available
	if toTag == "" {
		return
	}

	// Generate correlation ID from tags
	tagCorrelationID := generateCorrelationID(fromTag, toTag)
	if tagCorrelationID == "" {
		return
	}

	fromUser := voip.From
	toUser := voip.To

	cc.mu.Lock()
	defer cc.mu.Unlock()

	// Try to find an existing call by tag correlation ID first
	call, exists := cc.calls[tagCorrelationID]
	if exists && call.analysisRetired {
		return
	}

	// If not found by tag, try phone suffix correlation (for B2BUA scenarios)
	var phonePairKey string
	if !exists && cc.phoneConfig.Enabled {
		phonePairKey = phoneSuffixPairKey(fromUser, toUser, cc.phoneConfig.MinSuffixDigits)
		if phonePairKey != "" {
			if existingCorrelationID, found := cc.callsByPhonePair[phonePairKey]; found {
				if existingCall, callFound := cc.calls[existingCorrelationID]; callFound {
					// Check time window - only correlate if within configured window
					age := pkt.Timestamp.Sub(existingCall.StartTime)
					if age >= 0 && age <= cc.phoneConfig.TimeWindow {
						call = existingCall
						exists = true
						logger.Info("Correlated call leg via phone suffix (display)",
							"correlation_id", existingCorrelationID,
							"phone_pair_key", phonePairKey,
							"call_id", voip.CallID,
							"from_user", fromUser,
							"to_user", toUser)
					}
				}
			}
		}
	}

	// Ensure phonePairKey is computed if not already (needed for new calls)
	if phonePairKey == "" && cc.phoneConfig.Enabled {
		phonePairKey = phoneSuffixPairKey(fromUser, toUser, cc.phoneConfig.MinSuffixDigits)
	}

	if !exists {
		// Create normalized tag pair (sorted alphabetically)
		tags := []string{fromTag, toTag}
		sort.Strings(tags)

		call = &CorrelatedCall{
			CorrelationID: tagCorrelationID,
			TagPair:       [2]string{tags[0], tags[1]},
			PhonePairKey:  phonePairKey,
			FromUser:      fromUser,
			ToUser:        toUser,
			CallLegs:      make(map[string]*CallLeg),
			StartTime:     pkt.Timestamp,
			LastSeen:      pkt.Timestamp,
			State:         CallStateTrying,
		}
		cc.calls[tagCorrelationID] = call

		// Index by both tags
		cc.callsByTag[tags[0]] = tagCorrelationID
		cc.callsByTag[tags[1]] = tagCorrelationID

		// Index by phone pair for B2BUA correlation
		if cc.phoneConfig.Enabled && phonePairKey != "" {
			cc.callsByPhonePair[phonePairKey] = tagCorrelationID
		}
	}

	// Find or create call leg
	leg, legExists := call.CallLegs[voip.CallID]
	if !legExists {
		leg = &CallLeg{
			CallID:    voip.CallID,
			HunterID:  nodeID,
			SrcIP:     pkt.SrcIP,
			DstIP:     pkt.DstIP,
			StartTime: pkt.Timestamp,
			LastSeen:  pkt.Timestamp,
		}
		call.CallLegs[voip.CallID] = leg
	}

	// Update leg state
	leg.Method = voip.Method
	if voip.Status >= 0 && voip.Status <= int(^uint32(0)) {
		leg.ResponseCode = uint32(voip.Status)
	}
	leg.PacketCount++
	leg.LastSeen = pkt.Timestamp

	// Update call state
	call.LastSeen = pkt.Timestamp
	call.decisionSeen, call.decisionKnown = cc.now(), true
	updateLegacyLegState(leg, voip.Method, voip.CSeqMethod, leg.ResponseCode)
	cc.updateCallState(call, leg)
}

func correlatedLegState(state voip.CallState) CallState {
	switch state {
	case voip.CallStateRinging, voip.CallStateProgress:
		return CallStateRinging
	case voip.CallStateActive:
		return CallStateEstablished
	case voip.CallStateEnding, voip.CallStateEnded, voip.CallStateFailed, voip.CallStateCancelled, voip.CallStateBusy:
		return CallStateEnded
	default:
		return CallStateTrying
	}
}

func updateLegacyLegState(leg *CallLeg, method, cseqMethod string, responseCode uint32) {
	if leg.state == CallStateEnded {
		return
	}
	switch method {
	case "INVITE":
		if leg.state == CallStateTrying {
			leg.state = CallStateRinging
		}
	case "ACK":
		if leg.state == CallStateRinging {
			leg.state = CallStateEstablished
		}
	case "BYE":
		leg.state = CallStateEnded
		return
	}

	if cseqMethod != "" && cseqMethod != "INVITE" {
		return
	}
	switch {
	case responseCode >= 180 && responseCode < 200:
		if leg.state == CallStateTrying {
			leg.state = CallStateRinging
		}
	case responseCode >= 200 && responseCode < 300:
		leg.state = CallStateEstablished
	case responseCode >= 300 && leg.state != CallStateEstablished:
		leg.state = CallStateEnded
	}
}

// updateCallState projects the most advanced remaining leg. A terminated leg
// cannot end a group while a sibling is active or still awaiting an answer.
func (cc *CallCorrelator) updateCallState(call *CorrelatedCall, updated *CallLeg) {
	oldState := call.State
	active, ringing, trying := false, false, false
	for _, leg := range call.CallLegs {
		switch leg.state {
		case CallStateEstablished:
			active = true
		case CallStateRinging:
			ringing = true
		case CallStateTrying:
			trying = true
		}
	}
	switch {
	case active:
		call.State = CallStateEstablished
	case ringing:
		call.State = CallStateRinging
	case trying:
		call.State = CallStateTrying
	default:
		call.State = CallStateEnded
	}

	// Log state transitions
	if oldState != call.State {
		logger.Info("Correlated call state transition",
			"correlation_id", call.CorrelationID,
			"from_state", oldState.String(),
			"to_state", call.State.String(),
			"method", updated.Method,
			"response_code", updated.ResponseCode,
			"leg_count", len(call.CallLegs))
	}
}

// GetCorrelatedCalls returns all correlated calls
func (cc *CallCorrelator) GetCorrelatedCalls() []*CorrelatedCall {
	return cc.getCorrelatedCalls(false)
}

func (cc *CallCorrelator) getCorrelatedCalls(legacyProjection bool) []*CorrelatedCall {
	cc.mu.RLock()
	defer cc.mu.RUnlock()

	calls := make([]*CorrelatedCall, 0, len(cc.calls))
	for _, call := range cc.calls {
		if legacyProjection && strings.HasPrefix(call.analysisOwner, bestEffortPreparedOwnerPrefix) {
			continue
		}
		// Create a deep copy to avoid race conditions
		callCopy := cc.copyCall(call)
		calls = append(calls, callCopy)
	}

	return calls
}

// GetCorrelatedCall returns a specific correlated call by ID
func (cc *CallCorrelator) GetCorrelatedCall(correlationID string) (*CorrelatedCall, bool) {
	cc.mu.RLock()
	defer cc.mu.RUnlock()

	call, exists := cc.calls[correlationID]
	if !exists {
		return nil, false
	}

	return cc.copyCall(call), true
}

// GetCallCount returns the number of correlated calls
func (cc *CallCorrelator) GetCallCount() int {
	cc.mu.RLock()
	defer cc.mu.RUnlock()
	return len(cc.calls)
}

// copyCall creates a deep copy of a correlated call
func (cc *CallCorrelator) copyCall(call *CorrelatedCall) *CorrelatedCall {
	callCopy := &CorrelatedCall{
		CorrelationID: call.CorrelationID,
		TagPair:       call.TagPair,
		PhonePairKey:  call.PhonePairKey,
		FromUser:      call.FromUser,
		ToUser:        call.ToUser,
		StartTime:     call.StartTime,
		LastSeen:      call.LastSeen,
		State:         call.State,
		CallLegs:      make(map[string]*CallLeg, len(call.CallLegs)),
	}

	// Deep copy call legs
	for callID, leg := range call.CallLegs {
		legCopy := *leg
		legCopy.continuation = nil
		if call.analysisScope != "" {
			if _, original, ok := splitScopedCallKey(callID); ok {
				callID = original
				legCopy.CallID = original
			}
		}
		callCopy.CallLegs[callID] = &legCopy
	}

	return callCopy
}

// cleanupLoop periodically removes stale correlated calls
func (cc *CallCorrelator) cleanupLoop() {
	for {
		select {
		case <-cc.cleanupTicker.C:
			cc.cleanupStaleCalls(20 * time.Minute)
		case <-cc.stopCleanup:
			return
		}
	}
}

// cleanupStaleCalls removes calls older than maxAge
func (cc *CallCorrelator) cleanupStaleCalls(maxAge time.Duration) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	cc.expireLocked("", false, maxAge)
}

func (cc *CallCorrelator) bindNativeLiveClock(clock *observationclock.Clock) bool {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if clock == nil || clock.Replay() || cc.nativeLiveClock != nil && cc.nativeLiveClock != clock {
		return false
	}
	cc.nativeLiveClock = clock
	return true
}

// BeginCaptureAnalysis reserves an unclocked pass owner without inventing
// progress. Namespaces within the pass share this existing clock entry.
func (cc *CallCorrelator) BeginCaptureAnalysis(owner string) {
	if owner == "" {
		return
	}
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if cc.analysisClocks[owner] == nil {
		cc.analysisClocks[owner] = observationclock.NewReplay()
	}
}

func (cc *CallCorrelator) advanceCaptureAnalysisLocked(owner string, clock *observationclock.Clock, at time.Time) {
	first := !clock.Known()
	clock.Advance(at)
	if first {
		// Unknown progress is not the available Go-zero instant. Anchor previously
		// unclocked decisions only when their owner actually supplies its first time.
		for _, call := range cc.calls {
			if call.analysisOwner == owner && !call.analysisRetired && !call.decisionKnown {
				call.decisionStart, call.decisionSeen, call.decisionKnown = at, at, true
			}
		}
	}
	cc.expireLocked(owner, true, 20*time.Minute)
}

// AdvanceCaptureAnalysis expires one active replay scope before its next
// observation is processed. Physical packet timestamps remain display data.
func (cc *CallCorrelator) AdvanceCaptureAnalysis(scope string, at time.Time) {
	if scope == "" {
		return
	}
	cc.mu.Lock()
	defer cc.mu.Unlock()
	clock := cc.analysisClocks[scope]
	if clock == nil {
		clock = observationclock.NewReplay()
		cc.analysisClocks[scope] = clock
	}
	cc.advanceCaptureAnalysisLocked(scope, clock, at)
}

// FinishCaptureAnalysis detaches a settled pass's lookup indexes. Its displayed
// snapshots keep the existing twenty-minute retention on the run clock, without
// retaining a mutable analysis clock entry or borrowing another pass's time.
func (cc *CallCorrelator) FinishCaptureAnalysis(scope string) {
	if scope == "" {
		return
	}
	cc.mu.Lock()
	defer cc.mu.Unlock()
	for id, call := range cc.calls {
		if call.analysisOwner == scope && !call.analysisRetired {
			cc.removeIndexesLocked(id, call)
			call.analysisRetired, call.retiredAt = true, cc.now()
		}
	}
	delete(cc.analysisClocks, scope)
}

func (cc *CallCorrelator) removeIndexesLocked(id string, call *CorrelatedCall) {
	for _, tag := range call.TagPair {
		key := correlationTagKey(call.analysisScope, tag)
		if cc.callsByTag[key] == id {
			delete(cc.callsByTag, key)
		}
	}
	if call.PhonePairKey != "" && cc.callsByPhonePair[call.PhonePairKey] == id {
		delete(cc.callsByPhonePair, call.PhonePairKey)
	}
}

func (cc *CallCorrelator) expireLocked(scope string, selective bool, maxAge time.Duration) {
	for id, call := range cc.calls {
		if selective && call.analysisOwner != scope {
			continue
		}
		if !call.analysisRetired && call.analysisClock != nil && (!call.analysisClock.Known() || !call.decisionKnown) {
			continue
		}
		var now time.Time
		last := call.LastSeen
		if call.analysisRetired || call.analysisClock == nil {
			now = cc.now()
		} else {
			now = call.analysisClock.Now()
		}
		if call.decisionKnown {
			last = call.decisionSeen
		}
		if call.analysisRetired {
			last = call.retiredAt
		} else if call.analysisClock != nil {
			now = call.analysisClock.Now()
		}
		if !now.Before(last.Add(maxAge)) {
			cc.removeIndexesLocked(id, call)
			delete(cc.calls, id)
		}
	}
}

// generateCorrelationID generates a correlation ID from two tags
func generateCorrelationID(tag1, tag2 string) string {
	if tag1 == "" || tag2 == "" {
		return ""
	}

	// Normalize: sort tags alphabetically
	tags := []string{tag1, tag2}
	sort.Strings(tags)

	// Hash normalized pair
	data := fmt.Sprintf("%s:%s", tags[0], tags[1])
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

// extractSIPUserPart extracts the user part from a SIP URI.
// For "sip:+4915888364154@185.202.20.192", returns "+4915888364154".
// For plain values like "+4915888364154", returns the input unchanged.
// This prevents IP addresses and ports from polluting phone number extraction.
func extractSIPUserPart(sipURI string) string {
	// Remove sip: or sips: prefix if present
	s := sipURI
	if len(s) > 4 && (s[:4] == "sip:" || s[:4] == "tel:") {
		s = s[4:]
	} else if len(s) > 5 && s[:5] == "sips:" {
		s = s[5:]
	}

	// Find @ and extract user part (everything before @)
	for i := 0; i < len(s); i++ {
		if s[i] == '@' {
			return s[:i]
		}
	}

	// No @ found, return as-is (might be just a phone number)
	return s
}

// extractPhoneSuffix extracts the last N digits from a phone number/SIP user.
// It strips prefixes, country codes, and non-digit characters.
// Returns empty string if insufficient digits found.
func extractPhoneSuffix(phoneNumber string, minDigits int) string {
	// First extract just the user part if this is a SIP URI
	// This prevents IP addresses from polluting the suffix
	userPart := extractSIPUserPart(phoneNumber)

	// Extract only digits from the user part
	var digits []byte
	for i := 0; i < len(userPart); i++ {
		c := userPart[i]
		if c >= '0' && c <= '9' {
			digits = append(digits, c)
		}
	}

	// Return the last minDigits (suffix)
	if len(digits) < minDigits {
		return ""
	}
	return string(digits[len(digits)-minDigits:])
}

// generatePhoneCorrelationID generates a correlation ID from phone number suffixes.
// This matches calls with the same participants regardless of prefixes added by B2BUAs.
func generatePhoneCorrelationID(from, to string, minSuffixLen int) string {
	fromSuffix := extractPhoneSuffix(from, minSuffixLen)
	toSuffix := extractPhoneSuffix(to, minSuffixLen)

	if fromSuffix == "" || toSuffix == "" {
		return ""
	}

	// Normalize: sort suffixes alphabetically so A→B and B→A match
	suffixes := []string{fromSuffix, toSuffix}
	sort.Strings(suffixes)

	// Use "phone:" prefix to distinguish from tag-based correlation
	data := fmt.Sprintf("phone:%s:%s", suffixes[0], suffixes[1])
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

// phoneSuffixPairKey generates a key for phone pair lookup
func phoneSuffixPairKey(from, to string, minSuffixLen int) string {
	fromSuffix := extractPhoneSuffix(from, minSuffixLen)
	toSuffix := extractPhoneSuffix(to, minSuffixLen)

	if fromSuffix == "" || toSuffix == "" {
		return ""
	}

	// Normalize: sort suffixes
	suffixes := []string{fromSuffix, toSuffix}
	sort.Strings(suffixes)

	return suffixes[0] + ":" + suffixes[1]
}

func correlationTagKey(scope, tag string) string {
	if scope == "" {
		return tag
	}
	return scopedCallKey(scope, tag)
}

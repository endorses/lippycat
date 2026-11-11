package voip

import (
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func retainedCallTracker(t *testing.T, owner *sipretention.Owner) *CallTracker {
	t.Helper()
	config := DefaultConfig()
	config.SIPRetention = owner
	config.CallExpirationTime = time.Minute
	tracker := NewCallTrackerWithConfig(config)
	t.Cleanup(tracker.Shutdown)
	return tracker
}

func TestCallTrackerKeyRefusalPrecedesRegistryAdmission(t *testing.T) {
	owner := sipretention.New(0, 1)
	tracker := retainedCallTracker(t, owner)
	call, err := tracker.GetOrCreateCallChecked("not-admitted", layers.LinkTypeEthernet)
	require.Nil(t, call)
	require.ErrorIs(t, err, sipretention.ErrMetadataFull)
	require.Empty(t, tracker.callMap)
	require.Empty(t, tracker.registry.ActiveCalls())
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestCallTrackerKeyAndStateHaveIndependentLifetimes(t *testing.T) {
	owner := sipretention.New(0, 0)
	tracker := retainedCallTracker(t, owner)
	input := strings.Repeat("x", 80)
	call, err := tracker.GetOrCreateCallChecked(input, layers.LinkTypeEthernet)
	require.NoError(t, err)
	require.NotSame(t, unsafe.StringData(input), unsafe.StringData(call.CallID), "persistent key must detach parser string backing")
	keyBytes := owner.Snapshot().MetadataBytes
	method := strings.Clone("INVITE")
	call.SetCallInfoState(method)
	require.NotSame(t, unsafe.StringData(method), unsafe.StringData(call.State))
	firstState := owner.Snapshot().MetadataBytes
	require.Greater(t, firstState, keyBytes)
	call.SetCallInfoState("ACK")
	require.EqualValues(t, firstState-uint64(len("INVITE"))+uint64(len("ACK")), owner.Snapshot().MetadataBytes)
	_, err = tracker.removeCall(call.CallID)
	require.NoError(t, err)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
	call.SetCallInfoState("STALE")
	require.Empty(t, tracker.registry.ActiveCalls(), "a retired CallInfo cannot recreate its registry generation")
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestCallTrackerRetainedStateSurvivesResultReleaseAndEndsAtShutdown(t *testing.T) {
	owner := sipretention.New(0, 0)
	tracker := retainedCallTracker(t, owner)
	result := pipeline.SIPResult{CallID: "shared-result", Method: "INVITE"}
	cost, err := tracker.SIPRetentionPlan(result)
	require.NoError(t, err)
	state, err := owner.TryReserve(cost.Payload, cost.Metadata)
	require.NoError(t, err)
	require.NoError(t, tracker.ObserveRetainedSIP(result, state))
	state.Release()
	require.Positive(t, owner.Snapshot().MetadataBytes)
	tracker.Shutdown()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestCallTrackerRetainedHandleFailureHasNoRegistryEffects(t *testing.T) {
	owner := sipretention.New(0, 0)
	tracker := retainedCallTracker(t, owner)
	result := pipeline.SIPResult{CallID: "refused-state", Method: "INVITE"}
	cost, err := tracker.SIPRetentionPlan(result)
	require.NoError(t, err)
	state, err := owner.TryReserve(cost.Payload, cost.Metadata)
	require.NoError(t, err)
	owner.CloseAdmission()
	require.ErrorIs(t, tracker.ObserveRetainedSIP(result, state), sipretention.ErrClosed)
	require.Empty(t, tracker.callMap)
	require.Empty(t, tracker.registry.ActiveCalls())
	state.Release()
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestCallTrackerRetentionReleasesOnExpiryAndCapacityEviction(t *testing.T) {
	for _, mode := range []string{"expiry", "eviction"} {
		t.Run(mode, func(t *testing.T) {
			owner := sipretention.New(0, 0)
			config := DefaultConfig()
			config.SIPRetention = owner
			config.MaxCalls = 1
			config.CallExpirationTime = time.Minute
			config.ObservationClock = observationclock.NewReplay()
			config.ObservationClock.Advance(time.Unix(1000, 0))
			tracker := NewCallTrackerWithConfig(config)
			defer tracker.Shutdown()
			call := tracker.GetOrCreateCall("first", layers.LinkTypeEthernet)
			require.NotNil(t, call)
			call.SetCallInfoState("INVITE")
			if mode == "expiry" {
				tracker.AdvanceObservation(time.Unix(1000, 0).Add(time.Minute))
				tracker.cleanupOldCalls()
			} else {
				require.NotNil(t, tracker.GetOrCreateCall("second", layers.LinkTypeEthernet))
				require.Nil(t, call.keyRetention)
				require.Nil(t, call.stateRetention)
				_, err := tracker.removeCall("second")
				require.NoError(t, err)
			}
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

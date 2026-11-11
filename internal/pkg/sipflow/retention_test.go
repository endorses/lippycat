package sipflow

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/stretchr/testify/require"
)

type retainedTestRegistry struct {
	observed int
	fail     error
	held     *sipretention.Lease
}

func (*retainedTestRegistry) RetentionPlan(pipeline.SIPResult) (RegistryRetention, error) {
	return RegistryRetention{Attachment: RetentionCost{Metadata: 128}, State: RetentionCost{Payload: 32, Metadata: 128}}, nil
}
func (r *retainedTestRegistry) Observe(pipeline.SIPResult) (RegistryObservation, error) {
	panic("bounded registry used unplanned Observe")
}
func (r *retainedTestRegistry) ObserveRetained(_ pipeline.SIPResult, leases RegistryLeases) (RegistryObservation, error) {
	r.observed++
	if r.fail != nil {
		return RegistryObservation{}, r.fail
	}
	var err error
	r.held, err = leases.State.Retain()
	return RegistryObservation{Attachment: "planned"}, err
}
func (*retainedTestRegistry) Complete(string, time.Time) ([]pipeline.CallLifecycleObservation, error) {
	return nil, nil
}

func TestRetainedAnalysisPreflightsBeforeRegistryMutationAndReleasesFailure(t *testing.T) {
	owner := sipretention.New(1, 1<<20)
	registry := &retainedTestRegistry{}
	flow := newStarted(t, Config{SIPRetention: owner, SelectionStore: newMemorySelections(), Registry: registry})
	result := flow.Analyze(Message{Payload: sipMessage("INVITE sip:b SIP/2.0", "limited", "")})
	require.ErrorIs(t, result.Stage.Err, sipretention.ErrPayloadFull)
	require.Zero(t, registry.observed)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
func TestRetainedUnknownRegistryFailsBeforeObserve(t *testing.T) {
	owner := sipretention.New(0, 0)
	registry := &recordingRegistry{}
	flow := newStarted(t, Config{SIPRetention: owner, SelectionStore: newMemorySelections(), Registry: registry})
	result := flow.Analyze(Message{Payload: sipMessage("INVITE sip:b SIP/2.0", "unknown", "")})
	require.ErrorIs(t, result.Stage.Err, ErrRetentionContract)
	require.Empty(t, registry.observed)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
func TestRetainedResultNeverDispatchCloseAndIndependentState(t *testing.T) {
	owner := sipretention.New(0, 0)
	registry := &retainedTestRegistry{}
	flow := newStarted(t, Config{SIPRetention: owner, SelectionStore: newMemorySelections(), Registry: registry})
	result := flow.Analyze(Message{Payload: sipMessage("INVITE sip:b SIP/2.0", "held", "")})
	require.Equal(t, pipeline.OutcomeAccepted, result.Stage.Outcome)
	escaped, err := result.Retain()
	require.NoError(t, err)
	flow.Close() // Reclaims never-dispatched producer handle, not external owners.
	require.Positive(t, owner.Snapshot().PayloadBytes)
	escaped.Release()
	escaped.Release()
	require.EqualValues(t, 32, owner.Snapshot().PayloadBytes)
	registry.held.Release()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
	result.Discard()
}
func TestRetainedSinkFanoutSharesPayloadAndReleasesPerDelivery(t *testing.T) {
	owner := sipretention.New(0, 0)
	flow, err := New(Config{SIPRetention: owner, SelectionStore: newMemorySelections()})
	require.NoError(t, err)
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	sink := sinkFunc(func(_ context.Context, input SinkInput) pipeline.Result {
		require.NotNil(t, input.Retention)
		entered <- struct{}{}
		<-release
		return pipeline.Result{Outcome: pipeline.OutcomeAccepted}
	})
	require.NoError(t, flow.RegisterSink("one", sink, 1))
	require.NoError(t, flow.RegisterSink("two", sink, 1))
	require.NoError(t, flow.Start(context.Background()))
	analysis := flow.Analyze(Message{Payload: sipMessage("INVITE sip:b SIP/2.0", "fanout", "")})
	before := owner.Snapshot()
	require.Positive(t, before.PayloadBytes)
	dispatched := flow.Dispatch(analysis)
	require.Equal(t, pipeline.OutcomeAccepted, dispatched.Sinks["one"].Outcome)
	require.Equal(t, pipeline.OutcomeAccepted, dispatched.Sinks["two"].Outcome)
	<-entered
	<-entered
	during := owner.Snapshot()
	require.Equal(t, before.PayloadBytes, during.PayloadBytes, "fanout references share the original payload claim")
	require.Greater(t, during.MetadataBytes, before.MetadataBytes, "each delivery owns separately charged metadata")
	close(release)
	flow.Close()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
func TestRetainedRefusalCallbackRunsAfterOrchestrationLocks(t *testing.T) {
	owner := sipretention.New(1, 1<<20)
	flow := newStarted(t, Config{SIPRetention: owner, SelectionStore: newMemorySelections()})
	callback := make(chan error, 1)
	require.NoError(t, flow.SetSIPRetentionErrorHandler(func(err error) { require.NoError(t, flow.SetMetadataObserver(nil)); callback <- err }))
	done := make(chan ProcessResult, 1)
	go func() { done <- flow.Analyze(Message{Payload: sipMessage("INVITE sip:b SIP/2.0", "callback", "")}) }()
	select {
	case result := <-done:
		require.ErrorIs(t, result.Stage.Err, sipretention.ErrPayloadFull)
	case <-time.After(time.Second):
		t.Fatal("retention callback ran while an orchestration lock was held")
	}
	require.True(t, errors.Is(<-callback, sipretention.ErrPayloadFull))
}

// The test selection fake does not model production persistent ownership.
func (*memorySelections) SelectionRetentionCost(string) (RetentionCost, error) {
	return RetentionCost{}, nil
}
func (s *memorySelections) MarkSelectedRetained(id string, _ *sipretention.Lease) error {
	s.MarkSelected(id)
	return nil
}

func TestFilteredAnalysisRetainsFieldsUntilExplicitDiscard(t *testing.T) {
	owner := sipretention.New(0, 0)
	flow := newStarted(t, Config{SIPRetention: owner, SelectionStore: newMemorySelections()})
	result := flow.Analyze(Message{Payload: sipMessage("INVITE sip:b SIP/2.0", "filtered-owned", ""), FilterConfigured: true})
	require.Equal(t, pipeline.OutcomeFiltered, result.Stage.Outcome)
	require.Equal(t, "filtered-owned", result.SIP.CallID)
	require.Positive(t, owner.Snapshot().PayloadBytes)
	result.Discard()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestTakeRetentionSurvivesCloseWithoutAdditionalAdmission(t *testing.T) {
	owner := sipretention.New(0, 0)
	flow := newStarted(t, Config{SIPRetention: owner, SelectionStore: newMemorySelections()})
	result := flow.Analyze(Message{Payload: sipMessage("INVITE sip:b SIP/2.0", "taken", "body")})
	before := owner.Snapshot()
	owner.CloseAdmission()
	held := result.TakeRetention()
	require.NotNil(t, held)
	require.Equal(t, before.PayloadBytes, owner.Snapshot().PayloadBytes)
	require.Equal(t, before.MetadataBytes, owner.Snapshot().MetadataBytes)
	result.Discard()
	flow.Close()
	require.Positive(t, owner.Snapshot().PayloadBytes)
	require.Equal(t, "taken", result.SIP.CallID)
	held.Release()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestTakeRetentionConcurrentCloseHasSingleOwner(t *testing.T) {
	for i := 0; i < 100; i++ {
		owner := sipretention.New(0, 0)
		flow := newStarted(t, Config{SIPRetention: owner, SelectionStore: newMemorySelections()})
		result := flow.Analyze(Message{Payload: sipMessage("INVITE sip:b SIP/2.0", "racing-take", "")})
		done := make(chan struct{})
		go func() { flow.Close(); close(done) }()
		held := result.TakeRetention()
		<-done
		if held != nil {
			held.Release()
		}
		require.Zero(t, owner.Snapshot().PayloadBytes)
		require.Zero(t, owner.Snapshot().MetadataBytes)
	}
}

func TestBufferedResultWithRetentionHasIndependentDispatchOwnership(t *testing.T) {
	owner := sipretention.New(0, 0)
	flow, err := New(Config{SIPRetention: owner, SelectionStore: newMemorySelections()})
	require.NoError(t, err)
	called := make(chan struct{}, 1)
	require.NoError(t, flow.RegisterSink("buffered", sinkFunc(func(_ context.Context, input SinkInput) pipeline.Result {
		require.Equal(t, "buffered-owned", input.Result.CallID)
		require.Positive(t, owner.Snapshot().PayloadBytes)
		called <- struct{}{}
		return pipeline.Result{Outcome: pipeline.OutcomeAccepted}
	}), 1))
	require.NoError(t, flow.Start(context.Background()))
	result := flow.Analyze(Message{Payload: sipMessage("INVITE sip:b SIP/2.0", "buffered-owned", "")})
	borrowed := result.TakeRetention()
	replay, err := (ProcessResult{SIP: result.SIP, Stage: pipeline.Result{Outcome: pipeline.OutcomeAccepted}}).WithRetention(borrowed)
	require.NoError(t, err)
	borrowed.Release()
	dispatched := flow.Dispatch(replay)
	require.Equal(t, pipeline.OutcomeAccepted, dispatched.Sinks["buffered"].Outcome)
	<-called
	flow.Close()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func captureStateManager(t *testing.T, state *CapturePolicyState, policy string, external bool) *Manager {
	t.Helper()
	m, err := NewChecked(Config{CapturePolicyState: state, InitialCapturePolicy: []byte(policy), ExternalProducer: external,
		RequireCaptureProvenance: true, CaptureAllowed: func(time.Time) bool { return true },
		ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true },
		BatchSink:                func(*pipeline.PacketBatch) error { return nil }}, stats.New(), nil, t.Context(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	return m
}

func TestCapturePolicyStateSurvivesTransportReplacement(t *testing.T) {
	state := &CapturePolicyState{}
	first := captureStateManager(t, state, "policy", false)
	generation := first.captureGeneration
	require.NotZero(t, generation)
	// A reliable transport consumes existing custody and must not take the
	// native producer token, even if constructed with a different policy copy.
	_ = captureStateManager(t, state, "sender-only", true)
	require.True(t, first.WithObservedCaptureBoundary(generation, func() bool { return true }))
	require.NoError(t, first.Close())
	second := captureStateManager(t, state, "policy", false)
	require.Equal(t, generation, second.captureGeneration)
	require.True(t, second.WithObservedCaptureBoundary(generation, func() bool { return true }))
	// An ordinary matcher update retains the framing namespace. Explicit
	// capture publication, even of equivalent bytes, invalidates old evidence.
	require.NoError(t, second.ApplySelectionPolicy(func() error { return nil }))
	require.Equal(t, generation, second.captureGeneration)
	require.NoError(t, second.ApplyCapturePolicy([]byte("policy"), func() error { return nil }))
	require.NotEqual(t, generation, second.captureGeneration)
	require.False(t, second.WithObservedCaptureBoundary(generation, func() bool { t.Fatal("old generation mutated native state"); return true }))
	nextGeneration := second.captureGeneration
	require.NoError(t, second.Close())
	third := captureStateManager(t, state, "policy", false)
	require.Equal(t, nextGeneration, third.captureGeneration)
	changed := captureStateManager(t, state, "changed while no producer", false)
	require.NotEqual(t, third.captureGeneration, changed.captureGeneration)
	standaloneA := captureStateManager(t, nil, "policy", false)
	standaloneB := captureStateManager(t, nil, "policy", false)
	require.NotEqual(t, standaloneA.captureGeneration, standaloneB.captureGeneration)
}

func TestObservedFiniteReplayCallbacksStayWithTheirPhysicalPass(t *testing.T) {
	batches := make(chan *pipeline.PacketBatch, 1)
	queue := NewFiniteReplayQueue(batches)
	var allowed atomic.Bool
	allowed.Store(true)
	newProducer := func() *Manager {
		m, err := NewChecked(Config{BatchSize: 1, InitialCapturePolicy: []byte("policy"),
			CapturePolicyState: &CapturePolicyState{}, FiniteReplayQueue: queue,
			CaptureAllowed: func(time.Time) bool { return allowed.Load() }}, stats.New(), nil, t.Context(), batches)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, m.Close()) })
		return m
	}
	old, current := newProducer(), newProducer()
	require.NoError(t, old.Close())
	require.NotEqual(t, old.captureGeneration, current.captureGeneration)
	require.False(t, current.WithObservedCaptureBoundary(old.captureGeneration, func() bool {
		t.Fatal("previous pass mutated parser state")
		return true
	}))
	require.True(t, current.WithObservedCaptureBoundary(current.captureGeneration, func() bool { return true }))
	var prepared int
	add := func(generation uint64) (bool, error) {
		return current.AddObservedPacketWithPreparation(&pipeline.PacketEnvelope{
			Source: pipeline.SourceProvenance{CapturePolicyGeneration: generation},
		}, func() error { prepared++; return nil })
	}
	_, err := add(old.captureGeneration)
	require.ErrorIs(t, err, ErrCaptureProvenance)
	full, err := add(current.captureGeneration)
	require.NoError(t, err)
	require.True(t, full)
	allowed.Store(false)
	_, err = add(current.captureGeneration)
	require.ErrorIs(t, err, ErrCaptureProvenance)
	require.Equal(t, 1, prepared)
	require.False(t, queue.Incomplete())
}

func TestCapturePolicyStateSupersededProducerCannotMutateOrSeal(t *testing.T) {
	state := &CapturePolicyState{}
	first := captureStateManager(t, state, "policy", false)
	var releases, handoffs int
	first.config.BatchSink = func(*pipeline.PacketBatch) error { handoffs++; return nil }
	queued := &pipeline.PacketEnvelope{Source: pipeline.SourceProvenance{CapturePolicyGeneration: first.captureGeneration}, ReleaseCaptureSelection: func() { releases++ }}
	_, err := first.AddObservedPacket(queued)
	require.NoError(t, err)
	second := captureStateManager(t, state, "policy", false)
	require.Equal(t, first.captureGeneration, second.captureGeneration, "owner replacement alone is not capture revocation")
	mutations := 0
	apply := func() error { mutations++; return nil }
	require.ErrorIs(t, first.ApplyCapturePolicy([]byte("stale"), apply), ErrCaptureProvenance)
	require.ErrorIs(t, first.ApplySelectionPolicy(apply), ErrCaptureProvenance)
	require.ErrorIs(t, first.WithCaptureBoundary(apply), ErrCaptureProvenance)
	require.False(t, first.WithObservedCaptureBoundary(first.captureGeneration, func() bool { mutations++; return true }))
	first.SendBatch()
	require.Zero(t, handoffs)
	require.Zero(t, mutations)
	_, err = first.AddObservedPacket(&pipeline.PacketEnvelope{ReleaseCaptureSelection: func() { releases++ }})
	require.ErrorIs(t, err, ErrCaptureProvenance)
	require.False(t, first.AddPacketToBatch(&pipeline.PacketEnvelope{ReleaseCaptureSelection: func() { releases++ }}))
	require.Equal(t, 2, releases)
	require.NoError(t, first.Close())
	require.Equal(t, 3, releases, "queued custody releases once at the actual retired owner")
	require.NoError(t, first.Close())
	require.Equal(t, 3, releases)
	snapshot := first.statsCollector.(*stats.Collector).ToProto(0)
	require.EqualValues(t, 3, snapshot.GetManagerRetirementDiscardedPacketProducts())
	require.EqualValues(t, 1, snapshot.GetObservedCaptureBoundaryRefusedAttempts())
	require.Zero(t, snapshot.GetShutdownDiscardedPacketProducts())
	require.True(t, second.WithObservedCaptureBoundary(second.captureGeneration, func() bool { mutations++; return true }))
	require.Equal(t, 1, mutations)
}

func TestCapturePolicyStateReplacementJoinsAdmittedMutationAndHonorsSetupCancellation(t *testing.T) {
	state := &CapturePolicyState{}
	first := captureStateManager(t, state, "policy", false)
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	done := make(chan error, 1)
	go func() {
		done <- first.ApplyCapturePolicy([]byte("new"), func() error { close(entered); <-release; return nil })
	}()
	<-entered
	setup, cancel := context.WithCancel(t.Context())
	constructor := make(chan error, 1)
	go func() {
		_, err := NewChecked(Config{CapturePolicyState: state, InitialCapturePolicy: []byte("new"), BatchSink: func(*pipeline.PacketBatch) error { return nil }}, stats.New(), nil, setup, nil)
		constructor <- err
	}()
	cancel()
	require.ErrorIs(t, <-constructor, context.Canceled, "setup must not wait for a held accepted callback after cancellation")
	unblock()
	require.NoError(t, <-done)
	second := captureStateManager(t, state, "new", false)
	require.Equal(t, first.captureGeneration, second.captureGeneration, "completed policy publication is inherited, not replaced by stale constructor input")
	require.False(t, first.WithObservedCaptureBoundary(first.captureGeneration, func() bool { t.Fatal("canceled construction revived old owner"); return true }))
}

func TestCapturePolicyStateFailedPublicationKeepsInvalidationAcrossReconnect(t *testing.T) {
	for _, published := range []bool{false, true} {
		t.Run(map[bool]string{false: "unclassified", true: "published"}[published], func(t *testing.T) {
			state := &CapturePolicyState{}
			first := captureStateManager(t, state, "old", false)
			before := first.captureGeneration
			cause := errors.New("publication failed")
			require.ErrorIs(t, first.ApplyCapturePolicy([]byte("new"), func() error {
				if published {
					return &sharedfilter.PolicyPublicationError{Err: cause}
				}
				return cause
			}), cause)
			require.NotEqual(t, before, first.captureGeneration)
			policy := "old"
			if published {
				policy = "new"
				_, err := first.AddObservedPacket(packet())
				require.ErrorIs(t, err, ErrCaptureProvenance)
				snapshot := first.statsCollector.(*stats.Collector).ToProto(0)
				require.EqualValues(t, 1, snapshot.BatchChannelDrops)
				require.Zero(t, snapshot.GetManagerRetirementDiscardedPacketProducts())
				require.Zero(t, snapshot.GetShutdownDiscardedPacketProducts())
			}
			second := captureStateManager(t, state, policy, false)
			require.Equal(t, first.captureGeneration, second.captureGeneration)
			require.False(t, second.WithObservedCaptureBoundary(before, func() bool { t.Fatal("failed publication restored earlier authority"); return true }))
		})
	}
}

type captureStateRecorder struct {
	calls       atomic.Int32
	generations chan uint64
}

func (p *captureStateRecorder) ProcessPacket(info capture.PacketInfo) bool {
	p.calls.Add(1)
	p.generations <- capture.CapturePolicyGeneration(info.Packet)
	return false
}

func TestCapturePolicyStatePacketConsumerUsesRunGeneration(t *testing.T) {
	state := &CapturePolicyState{}
	var generation uint64
	for pass := 0; pass < 2; pass++ {
		ctx, cancel := context.WithCancel(t.Context())
		buffer := capture.NewPacketBuffer(ctx, 2)
		m, err := NewChecked(Config{CapturePolicyState: state, InitialCapturePolicy: []byte("same"), BatchSink: func(*pipeline.PacketBatch) error { return nil }}, stats.New(), testPacketBufferProvider{buffer: buffer}, ctx, nil)
		require.NoError(t, err)
		recorder := &captureStateRecorder{generations: make(chan uint64, 1)}
		m.SetPacketProcessor(recorder)
		var wg sync.WaitGroup
		wg.Add(1)
		go m.ForwardPackets(&wg)
		require.True(t, buffer.Send(sipPacketInfo(t)))
		select {
		case actual := <-recorder.generations:
			if pass == 0 {
				generation = actual
			}
			require.Equal(t, generation, actual)
		case <-time.After(time.Second):
			t.Fatal("capture consumer did not reach native processor")
		}
		cancel()
		wg.Wait()
		m.Wait()
		require.NoError(t, m.Close())
		buffer.Close()
		require.EqualValues(t, 1, recorder.calls.Load())
	}
}

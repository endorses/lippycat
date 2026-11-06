//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestInitialPolicyBoundaryUsesExistingRawConsumer(t *testing.T) {
	for _, signed := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "signed_packet_fallback"}[signed], func(t *testing.T) {
			h, _ := eventCaptureAdmissionHunter(t)
			if signed {
				h.config.ForwardMode = "events"
			} // actual producer wins over configured mode
			processor := &drainBoundaryProcessor{entered: make(chan struct{}, 2), release: make(chan struct{})}
			producer := forwarding.New(forwarding.Config{BatchSize: 1, BatchTimeout: time.Hour, BatchSink: func(*pipeline.PacketBatch) error { return nil }}, h.statsCollector, h.captureManager, h.ctx, nil)
			producer.SetPacketProcessor(processor)
			h.packetProducer = producer
			var workers sync.WaitGroup
			workers.Add(1)
			go producer.ForwardPackets(&workers)
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(processor.release) }) }
			t.Cleanup(func() { release(); h.cancel(); workers.Wait(); require.NoError(t, producer.Close()) })
			for i := range 2 {
				require.True(t, h.captureManager.GetPacketBuffer().Send(eventEpochInfo(t, h, h.captureManager.ActiveCaptureEpoch(), h.config.HunterID, "GET / HTTP/1.1\r\n\r\n", uint32(100+i))))
			}
			select {
			case <-processor.entered:
			case <-time.After(time.Second):
				t.Fatal("old observation did not enter raw consumer")
			}
			done := make(chan error, 1)
			go func() {
				noConsumer := func() error { return errors.New("selected no-consumer callback with active raw producer") }
				drained := func() error {
					if processor.calls.Load() != 2 {
						return errors.New("initial publication overtook old observations")
					}
					if h.captureManager.CaptureActive() {
						return errors.New("initial publication overtook source retirement")
					}
					return nil
				}
				if signed {
					done <- h.ApplyInitialCaptureSnapshot([]byte("signed-initial"), noConsumer, drained)
				} else {
					done <- h.ApplyInitialPolicyChange(noConsumer, drained)
				}
			}()
			release()
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(3 * time.Second):
				t.Fatal("initial drain waited behind producer publication lock")
			}
		})
	}
}

func TestInitialPolicyWithoutConsumerPreservesEventRuntimeAndAbsentPolicy(t *testing.T) {
	h, _ := eventCaptureAdmissionHunter(t)
	h.config.ForwardMode = "events"
	runtime, epoch := h.eventRuntime, h.captureManager.ActiveCaptureEpoch()
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	defer af.Close()
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	h.applicationFilter = af
	// An initialized connection owner with no packet producer still serializes
	// the source's sole-owner cleanup against future factory snapshots.
	h.connectionManager = connection.New(connection.Config{}, nil, nil, nil, nil, nil)
	calls := 0
	require.NoError(t, h.ApplyInitialPolicyChange(func() error {
		calls++
		require.Nil(t, h.connectionManager.GetForwardingManager())
		require.False(t, af.IsPolicyInitialized())
		return nil
	}, func() error { return errors.New("unexpected raw consumer") }))
	require.Equal(t, 1, calls)
	require.Same(t, runtime, h.eventRuntime)
	require.Equal(t, epoch, h.captureManager.ActiveCaptureEpoch())
	require.False(t, af.IsPolicyInitialized(), "the hook cannot promote absent authority into accepted empty allow")
	info := eventEpochInfo(t, h, epoch, h.config.HunterID, "GET / HTTP/1.1\r\n\r\n", 100)
	require.False(t, af.MatchPacket(info.Packet))
}

func TestInitialPolicyFiniteActivationAndPublishedFailure(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(map[bool]string{false: "preactivation", true: "active_file"}[active], func(t *testing.T) {
			h := finitePolicyHunter(t, active)
			called := false
			err := h.ApplyInitialCaptureSnapshot([]byte("initial"), func() error { called = true; return nil }, func() error { return errors.New("unexpected consumer") })
			if active {
				require.ErrorContains(t, err, "cannot replace active policy")
				require.False(t, called)
			} else {
				require.NoError(t, err)
				require.True(t, called)
				require.Nil(t, h.captureManager.Completion(), "first file cursor remains unopened")
				require.NoError(t, h.ctx.Err())
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h := &Hunter{ctx: ctx, cancel: cancel}
	cause := errors.New("initial source failed after publication")
	err := h.ApplyInitialPolicyChange(func() error { return &sharedfilter.PolicyPublicationError{Err: cause} }, func() error { return nil })
	require.ErrorIs(t, err, cause)
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.ErrorIs(t, h.terminalError(), cause)
}

func TestInitializedCachedEventStartupPreservesSessionUntilConsumerStarts(t *testing.T) {
	h, err := New(Config{HunterID: "cached-event-startup", ProcessorAddr: "processor:55555", ForwardMode: "events", EventSpoolDir: t.TempDir(), EventDeliveryProfile: "memory_only", BufferSize: 8})
	require.NoError(t, err)
	h.ctx, h.cancel = context.WithCancel(t.Context())
	require.NoError(t, h.initializeEventForwarding())
	require.NoError(t, h.captureManager.PrepareBuffer())
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	h.applicationFilter = af
	h.filterManager.SetApplicationFilterUpdater(af)
	t.Cleanup(func() {
		h.cancel()
		h.eventRuntime.Close()
		require.NoError(t, h.eventDispatcher.Close(context.Background()))
		require.NoError(t, h.Close())
		af.Close()
	})
	// Install the initialized matcher state used by cached startup. Cryptographic
	// snapshot acceptance is covered by the signed filter-manager fixtures; this
	// test exercises the real Hunter's initialized-policy/consumer distinction.
	old := &management.Filter{Id: "cached", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}
	next := &management.Filter{Id: "remote", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.2", Enabled: true}
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{old}))
	require.True(t, af.IsPolicyInitialized())
	require.True(t, h.RequiresInitialPolicyBoundary())
	runtime, session := h.eventRuntime, h.eventForwarder.ProducerSessionID()
	require.True(t, h.captureManager.GetPacketBuffer().Send(capture.PacketInfo{Interface: "before-policy"}))
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{next}))
	require.NoError(t, h.filterManager.ApplyPendingInitialE(), "initialized startup must not await an event consumer behind mode readiness")
	require.Equal(t, "remote", h.filterManager.GetFilters()[0].Id)
	require.Same(t, runtime, h.eventRuntime)
	require.Equal(t, session, h.eventForwarder.ProducerSessionID())
	require.True(t, af.IsPolicyInitialized())

	consumerDone := make(chan struct{})
	go func() { defer close(consumerDone); h.analyzeEvents() }()
	t.Cleanup(func() { h.cancel(); <-consumerDone })
	drainCtx, cancel := context.WithTimeout(h.ctx, time.Second)
	defer cancel()
	require.NoError(t, h.captureManager.GetPacketBuffer().Drain(drainCtx))
	require.False(t, h.RequiresInitialPolicyBoundary())
	last := &management.Filter{Id: "normal-reconnect", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.3", Enabled: true}
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{last}))
	require.NoError(t, h.filterManager.ApplyPendingInitialE())
	require.NotSame(t, runtime, h.eventRuntime, "a later observed-session change retains the normal event replacement boundary")
	require.NotEqual(t, session, h.eventForwarder.ProducerSessionID())
}

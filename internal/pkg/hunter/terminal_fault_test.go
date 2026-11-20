//go:build hunter || all

package hunter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/failover"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func terminalFaultBatch() *pipeline.PacketBatch {
	return &pipeline.PacketBatch{CreatedAt: time.Unix(100, 0), Source: pipeline.SourceProvenance{NodeID: "edge"}, Packets: []*pipeline.PacketEnvelope{{Data: []byte{1, 2, 3}, CaptureTime: time.Unix(100, 0), LinkType: layers.LinkTypeEthernet, CaptureLength: 3, OriginalLength: 3}}}
}

func TestHunterTerminalRetentionFaultReturnsAfterCaptureCleanup(t *testing.T) {
	for _, scenario := range []string{"uncommitted failure", "committed policy drop", "normal cancellation"} {
		t.Run(scenario, func(t *testing.T) {
			config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private}
			if scenario == "committed policy drop" {
				config.MaxBytes = 1
				config.Policy = packetspool.DropNew
			}
			require.NoError(t, packetspool.Initialize(config))
			spool, err := packetspool.Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			h, err := New(eventFixtureConfig(t, Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:1", BufferSize: 8, NoFilterPolicy: "allow"}))
			require.NoError(t, err)
			h.packetSpool = spool
			file, err := os.Create(filepath.Join(t.TempDir(), "empty.pcap"))
			require.NoError(t, err)
			require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
			require.NoError(t, file.Close())
			var sinkError error
			later := errors.New("later cleanup failure must not replace storage fault")
			attachment := &lifecycleAttachment{entered: make(chan struct{}), release: make(chan struct{})}
			attachment.cancel = func() {
				if scenario == "uncommitted failure" {
					require.NoError(t, spool.Close())
				}
				if scenario != "normal cancellation" {
					sinkError = h.retainAdmittedPacketBatch(terminalFaultBatch())
				}
				if scenario == "uncommitted failure" {
					h.failTerminal(later)
				} else {
					h.cancel()
				}
			}
			release := sync.OnceFunc(func() { close(attachment.release) })
			t.Cleanup(release)
			h.captureManager = huntercapture.New(huntercapture.Config{BufferSize: 8, FilterInstaller: lifecycleFilterInstaller{attachment}, CaptureInterfaces: func() []pcaptypes.PcapInterface {
				return []pcaptypes.PcapInterface{lifecycleOfflineCapture(file.Name(), attachment)}
			}}, context.Background())
			h.filterManager = filtering.New("edge", h.captureManager, h)
			done := make(chan error, 1)
			go func() { done <- h.Start(context.Background()) }()
			select {
			case <-attachment.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("capture owner did not reach cleanup barrier")
			}
			require.ErrorIs(t, h.Close(), ErrHunterRunning, "terminal cancellation does not release active capture ownership")
			select {
			case err := <-done:
				t.Fatalf("Start returned before capture cleanup joined: %v", err)
			default:
			}
			firstCause := h.terminalError()
			if scenario == "uncommitted failure" {
				require.ErrorIs(t, sinkError, packetspool.ErrClosed)
				require.True(t, h.hasTerminalFault())
				require.ErrorIs(t, h.terminalError(), packetspool.ErrClosed)
				require.NotErrorIs(t, h.terminalError(), later)
			} else {
				require.NoError(t, sinkError)
				require.False(t, h.hasTerminalFault(), "committed retention policy and ordinary cancellation are nonfatal")
				if scenario == "committed policy drop" {
					require.EqualValues(t, 1, h.statsCollector.ToProto(0).PacketsDropped)
				}
			}
			release()
			select {
			case err := <-done:
				if scenario == "uncommitted failure" {
					require.ErrorIs(t, err, packetspool.ErrClosed)
					require.Same(t, firstCause, err, "Start returns first terminal cause, not a cancellation replacement")
				} else {
					require.NoError(t, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("hunter did not join released capture owner")
			}
			require.NoError(t, h.Close())
		})
	}
}

func TestHunterTerminalEventRecoveryCannotDiscardUnrepresentableLoss(t *testing.T) {
	const session = "30313233343536373839616263646566"
	directory := t.TempDir()
	h, err := New(eventFixtureConfig(t, Config{HunterID: "event-terminal", ProcessorAddr: "processor:55555", ForwardMode: "events", EventSpoolDir: directory, EventDeliveryProfile: "reliable"}))
	require.NoError(t, err)
	t.Cleanup(func() {
		if h.cancel != nil {
			h.cancel()
		}
		if h.eventRuntime != nil {
			h.eventRuntime.Close()
		}
		if h.eventDispatcher != nil {
			require.NoError(t, h.eventDispatcher.Close(context.Background()))
		}
		if h.eventSpool != nil {
			require.NoError(t, h.eventSpool.Close())
		}
		require.NoError(t, h.Close())
	})
	spool, err := eventspool.Open(eventFixtureSpoolConfig(t, eventspool.Config{Directory: directory}))
	require.NoError(t, err)
	policy := h.eventSessionPolicy(session)
	require.NoError(t, spool.BindSessionPolicy(policy))
	seed := &eventsv1.ProtocolEventBatch{SourceNodeId: policy.SourceNodeID, ProducerSessionId: session, BatchSequence: ^uint64(0), SemanticProfileRevision: 1}
	result, err := spool.Enqueue(seed)
	require.NoError(t, err)
	require.True(t, result.Stored)
	require.NoError(t, spool.Ack(policy.SourceNodeID, session, seed.BatchSequence))
	retention, err := spool.RetainLosses([]*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: policy.SourceNodeID, ProducerSessionId: session, EventSequenceRanges: []*eventsv1.SequenceRange{{First: ^uint64(0), Last: ^uint64(0)}}}})
	require.NoError(t, err)
	require.True(t, retention.Committed)
	require.NoError(t, spool.Close())
	h.ctx, h.cancel = context.WithCancel(context.Background())
	defer h.cancel()
	require.NoError(t, h.initializeEventForwarding())
	require.Nil(t, h.eventRuntime, "exhausted durable identity stays drain-only")
	h.resumeEventsAfterExhaustedDrain(^uint64(0))
	require.True(t, h.hasTerminalFault())
	first := h.terminalError()
	require.ErrorIs(t, first, errEventLossSequenceExhausted)
	require.NotErrorIs(t, first, context.Canceled)
	require.ErrorIs(t, h.ctx.Err(), context.Canceled)
	require.True(t, h.eventSpool.HasPendingLosses(), "terminal refusal must preserve exact durable loss coverage")
	h.failTerminal(errors.New("later failure"))
	require.Same(t, first, h.terminalError())
}

func TestHunterTerminalEventSessionRotationPreservesStorageCause(t *testing.T) {
	h, err := New(eventFixtureConfig(t, Config{HunterID: "rotation-terminal", ProcessorAddr: "processor:55555", ForwardMode: "events", EventSpoolDir: t.TempDir(), EventDeliveryProfile: "reliable"}))
	require.NoError(t, err)
	t.Cleanup(func() {
		if h.cancel != nil {
			h.cancel()
		}
		if h.eventRuntime != nil {
			h.eventRuntime.Close()
		}
		if h.eventDispatcher != nil {
			require.NoError(t, h.eventDispatcher.Close(context.Background()))
		}
		if h.eventSpool != nil {
			require.NoError(t, h.eventSpool.Close())
		}
		require.NoError(t, h.Close())
	})
	h.ctx, h.cancel = context.WithCancel(context.Background())
	defer h.cancel()
	require.NoError(t, h.initializeEventForwarding())
	require.NoError(t, h.eventSpool.Close())
	h.resumeEventsAfterExhaustedDrain(0)
	require.True(t, h.hasTerminalFault())
	require.ErrorIs(t, h.terminalError(), eventspool.ErrClosed)
	require.ErrorIs(t, h.ctx.Err(), context.Canceled)
}

func TestHunterTerminalPolicyBoundaryDistinguishesCallerStopFromStorageFailure(t *testing.T) {
	for _, test := range []struct {
		name              string
		cause             error
		stopped, terminal bool
	}{
		{"normal canceled", context.Canceled, true, false},
		{"wrapped caller deadline", fmt.Errorf("drain: %w", context.DeadlineExceeded), true, false},
		{"joined caller stops", errors.Join(context.Canceled, context.DeadlineExceeded), true, false},
		{"internal deadline", context.DeadlineExceeded, false, true},
		{"storage joined with stop", errors.Join(context.Canceled, packetspool.ErrClosed), true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if test.stopped {
				cancel()
			}
			h := &Hunter{ctx: ctx, cancel: cancel}
			h.failPolicyBoundary(test.cause)
			require.Equal(t, test.terminal, h.hasTerminalFault())
			if test.terminal {
				require.Equal(t, test.cause, h.terminalError())
			} else {
				require.NoError(t, h.terminalError())
			}
		})
	}
}

func TestHunterTerminalFirstCauseSurvivesConcurrentFaultsAndPolling(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := &Hunter{ctx: ctx, cancel: cancel}
	first := fmt.Errorf("original durable failure: %w", packetspool.ErrUncertain)
	h.failTerminal(first)
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				h.failTerminal(errors.New("subsequent teardown fault"))
				if !h.hasTerminalFault() || h.terminalError() != first {
					t.Error("first terminal cause changed during concurrent polling")
				}
			}
		}()
	}
	wg.Wait()
	require.Same(t, first, h.terminalError())
	require.ErrorIs(t, h.terminalError(), packetspool.ErrUncertain)
}

func terminalFaultDNSEvent(query string) events.DNSEvent {
	event := events.NewDNSEvent(events.Envelope{Timestamp: time.Unix(100, 0), UID: "canonical-dns-flow", CaptureScope: events.CaptureScopeFull, Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 41000, DestinationPort: 53}})
	event.Query = query
	event.QType, event.QClass = 1, 1
	return event
}

func TestHunterTerminalActualEventSinkCallbackPreservesClosedSpoolCause(t *testing.T) {
	h, err := New(eventFixtureConfig(t, Config{HunterID: "sink-terminal", ProcessorAddr: "processor:55555", ForwardMode: "events", EventSpoolDir: t.TempDir(), EventDeliveryProfile: "reliable"}))
	require.NoError(t, err)
	h.ctx, h.cancel = context.WithCancel(context.Background())
	t.Cleanup(func() {
		h.cancel()
		if h.eventRuntime != nil {
			h.eventRuntime.Close()
		}
		if h.eventDispatcher != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			require.ErrorIs(t, h.eventDispatcher.Close(ctx), eventspool.ErrClosed, "failed durable custody must remain visible during sink close")
		}
		if h.eventSpool != nil {
			require.NoError(t, h.eventSpool.Close())
		}
		require.NoError(t, h.Close())
	})
	// Exercise the real sink's asynchronous terminal callback independently of
	// Hunter's earlier production gate, which rejects a closed store before IDs.
	producer, err := events.NewLiveProducer(h.config.HunterID)
	require.NoError(t, err)
	h.eventSpool, err = eventspool.Open(eventFixtureSpoolConfig(t, eventspool.Config{Directory: h.config.EventSpoolDir}))
	require.NoError(t, err)
	require.NoError(t, h.eventSpool.BindSessionPolicy(h.eventSessionPolicy(producer.SessionID())))
	h.eventForwarder, err = h.newEventForwarder(h.eventSpool, producer.SessionID())
	require.NoError(t, err)
	sink, err := eventforwarding.NewSink(h.eventForwarder, 1, 1)
	require.NoError(t, err)
	h.eventDispatcher, err = events.NewDispatcher(events.Config{QueueSize: 8, SinkQueueSize: 8, Producer: producer, OnTerminalError: h.failTerminal})
	require.NoError(t, err)
	require.NoError(t, h.eventDispatcher.Register(sink))
	require.NoError(t, h.eventDispatcher.Start(h.ctx))
	require.NoError(t, h.eventSpool.Close())
	require.True(t, h.eventDispatcher.Enqueue(terminalFaultDNSEvent("callback.test")))
	select {
	case <-h.ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("actual terminal event sink did not cancel hunter")
	}
	require.True(t, h.hasTerminalFault())
	require.ErrorIs(t, h.terminalError(), eventspool.ErrClosed)
	require.NotErrorIs(t, h.terminalError(), context.Canceled)
	require.False(t, h.eventDispatcher.Enqueue(terminalFaultDNSEvent("after-fault.test")))
}

func TestHunterTerminalEventProductionCallbackRejectsClosedSpoolBeforeIdentity(t *testing.T) {
	h, err := New(eventFixtureConfig(t, Config{HunterID: "production-terminal", ProcessorAddr: "processor:55555", ForwardMode: "events", EventSpoolDir: t.TempDir(), EventDeliveryProfile: "reliable"}))
	require.NoError(t, err)
	h.ctx, h.cancel = context.WithCancel(context.Background())
	t.Cleanup(func() {
		h.cancel()
		if h.eventRuntime != nil {
			h.eventRuntime.Close()
		}
		if h.eventDispatcher != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			require.NoError(t, h.eventDispatcher.Close(ctx), "pre-identity refusal never enters or faults the sink")
		}
		if h.eventSpool != nil {
			require.NoError(t, h.eventSpool.Close())
		}
		require.NoError(t, h.Close())
	})
	require.NoError(t, h.initializeEventForwarding())
	require.NoError(t, h.eventSpool.Close())
	require.False(t, h.eventDispatcher.Enqueue(terminalFaultDNSEvent("callback.test")))
	select {
	case <-h.ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("terminal event production callback did not cancel hunter")
	}
	require.True(t, h.hasTerminalFault())
	first := h.terminalError()
	require.ErrorIs(t, first, eventspool.ErrClosed)
	require.NotErrorIs(t, first, context.Canceled)
	require.False(t, h.eventDispatcher.Enqueue(terminalFaultDNSEvent("after-fault.test")))
	require.Same(t, first, h.terminalError())
	stats := h.eventDispatcher.Stats()
	require.Zero(t, stats.Enqueued)
	require.Zero(t, stats.AssignedRefusals, "closed-store refusal must not allocate delivery identity")
	require.EqualValues(t, 2, stats.UnassignedRefusals)
	require.Empty(t, h.eventSpool.Batches())
	require.False(t, h.eventSpool.HasPendingLosses(), "an unassigned refusal must not fabricate exact loss coverage")
}

func TestHunterTerminalActualEventProducerExhaustionPreservesFinalDurableEvent(t *testing.T) {
	const session = "30313233343536373839616263646566"
	h, err := New(eventFixtureConfig(t, Config{HunterID: "producer-terminal", ProcessorAddr: "processor:55555", ForwardMode: "events", EventSpoolDir: t.TempDir(), EventDeliveryProfile: "reliable"}))
	require.NoError(t, err)
	h.ctx, h.cancel = context.WithCancel(context.Background())
	t.Cleanup(func() {
		h.cancel()
		if h.eventRuntime != nil {
			h.eventRuntime.Close()
		}
		if h.eventDispatcher != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			require.NoError(t, h.eventDispatcher.Close(ctx))
		}
		if h.eventSpool != nil {
			require.NoError(t, h.eventSpool.Close())
		}
		require.NoError(t, h.Close())
	})
	h.eventSpool, err = eventspool.Open(eventFixtureSpoolConfig(t, eventspool.Config{Directory: h.config.EventSpoolDir}))
	require.NoError(t, err)
	require.NoError(t, h.eventSpool.BindSessionPolicy(h.eventSessionPolicy(session)))
	producer, err := events.ResumeLiveProducer(h.config.HunterID, session, ^uint64(0)-1)
	require.NoError(t, err)
	h.eventForwarder, h.eventDispatcher, h.eventRuntime, err = h.newEventPipeline(h.eventSpool, producer, 1)
	require.NoError(t, err)
	require.True(t, h.eventDispatcher.Enqueue(terminalFaultDNSEvent("final-valid.test")))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, h.eventDispatcher.Flush(ctx))
	require.False(t, h.hasTerminalFault(), "the final valid producer identity remains usable")
	batches := h.eventSpool.Batches()
	require.Len(t, batches, 1)
	require.Len(t, batches[0].Events, 1)
	require.Equal(t, ^uint64(0), batches[0].Events[0].Envelope.EventSequence)
	require.False(t, h.eventDispatcher.Enqueue(terminalFaultDNSEvent("identity-unavailable.test")))
	select {
	case <-h.ctx.Done():
	case <-ctx.Done():
		t.Fatal("event identity refusal did not reach hunter terminal callback")
	}
	require.ErrorIs(t, h.terminalError(), events.ErrProducerSequenceExhausted)
	require.NotErrorIs(t, h.terminalError(), context.Canceled)
	require.Len(t, h.eventSpool.Batches(), 1, "identity refusal cannot destroy the final committed event")
	require.Equal(t, ^uint64(0), h.eventSpool.Batches()[0].Events[0].Envelope.EventSequence)
}

type terminalRetentionLogBarrier struct {
	entered, release chan struct{}
	once             sync.Once
}

func (w *terminalRetentionLogBarrier) Write(payload []byte) (int, error) {
	if bytes.Contains(payload, []byte(`"msg":"Raw packet retention fault; stopping hunter"`)) {
		w.once.Do(func() { close(w.entered) })
		<-w.release
	}
	return os.Stderr.Write(payload)
}

func TestHunterTerminalFaultVisibleBeforeBlockedLogger(t *testing.T) {
	const childEnvironment = "LIPPYCAT_TEST_TERMINAL_BLOCKED_LOG_CHILD"
	if os.Getenv(childEnvironment) != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHunterTerminalFaultVisibleBeforeBlockedLogger$", "-test.count=1")
		command.Env = append(os.Environ(), childEnvironment+"=1")
		output, err := command.CombinedOutput()
		require.NoError(t, err, "isolated blocking-log regression: %s", output)
		return
	}
	// Keep the parent test process's global logger untouched. The child owns this
	// public output redirection and restores it after releasing/joining the writer.
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	require.NoError(t, spool.Close())
	h, err := New(eventFixtureConfig(t, Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:1", BufferSize: 8, NoFilterPolicy: "allow"}))
	require.NoError(t, err)
	h.ctx, h.cancel = context.WithCancel(context.Background())
	h.packetSpool = spool
	wasDisabled := logger.IsDisabled()
	barrier := &terminalRetentionLogBarrier{entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(barrier.release) })
	finished := make(chan struct{})
	result := make(chan error, 1)
	logger.UseFile(barrier)
	t.Cleanup(func() {
		release()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("retention worker did not join after logger release")
		}
		if wasDisabled {
			logger.Disable()
		} else {
			logger.UseStderr()
		}
		h.cancel()
		require.NoError(t, h.Close())
	})
	go func() { defer close(finished); result <- h.retainAdmittedPacketBatch(terminalFaultBatch()) }()
	select {
	case <-barrier.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("retention error did not reach log barrier")
	}
	select {
	case <-h.ctx.Done():
	default:
		t.Fatal("terminal cancellation was postponed behind blocked logging")
	}
	require.ErrorIs(t, h.terminalError(), packetspool.ErrClosed)
	first := h.terminalError()
	h.failTerminal(errors.New("later fault while logger blocked"))
	require.Same(t, first, h.terminalError())
	select {
	case <-finished:
		t.Fatal("retention call passed the unreleased logger barrier")
	default:
	}
	release()
	select {
	case err := <-result:
		require.ErrorIs(t, err, packetspool.ErrClosed)
	case <-time.After(5 * time.Second):
		t.Fatal("retention worker did not resume after log release")
	}
}

func TestHunterTerminalReliableQuiesceDeadlinePreservesCaptureJoin(t *testing.T) {
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	h, err := New(eventFixtureConfig(t, Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:1", BufferSize: 8, NoFilterPolicy: "allow", Failover: failover.Config{AttemptTimeout: time.Nanosecond}}))
	require.NoError(t, err)
	h.packetSpool = spool
	file, err := os.Create(filepath.Join(t.TempDir(), "empty.pcap"))
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, file.Close())
	attachment := &lifecycleAttachment{entered: make(chan struct{}), release: make(chan struct{}), cancel: func() {}}
	release := sync.OnceFunc(func() { close(attachment.release) })
	h.captureManager = huntercapture.New(huntercapture.Config{BufferSize: 8, FilterInstaller: lifecycleFilterInstaller{attachment}, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{lifecycleOfflineCapture(file.Name(), attachment)}
	}}, context.Background())
	h.filterManager = filtering.New("edge", h.captureManager, h)
	runContext, cancelRun := context.WithCancel(context.Background())
	done := make(chan struct{})
	var runError error
	t.Cleanup(func() {
		release()
		cancelRun()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("hunter did not join released capture barrier")
		}
		require.NoError(t, h.Close())
	})
	go func() { runError = h.Start(runContext); close(done) }()
	select {
	case <-attachment.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("capture owner did not reach quiesce barrier")
	}
	require.NoError(t, h.ctx.Err(), "the parent run is live before its internal boundary deadline")
	require.NotNil(t, h.packetProducer, "exercise the actual reliable producer boundary")
	applied := false
	err = h.ApplyCaptureSnapshot(nil, func() error { applied = true; return nil })
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.False(t, applied)
	require.ErrorIs(t, h.terminalError(), context.DeadlineExceeded)
	require.ErrorIs(t, h.ctx.Err(), context.Canceled)
	require.ErrorIs(t, h.Close(), ErrHunterRunning)
	select {
	case <-done:
		t.Fatal("terminal boundary failure returned before capture cleanup joined")
	default:
	}
	release()
	select {
	case <-done:
		require.ErrorIs(t, runError, context.DeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("hunter did not finish after capture cleanup released")
	}
}

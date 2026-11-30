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
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

type replayObservationProbe struct {
	advance func(time.Time) error
	process func(capture.PacketInfo) bool
}

func (p replayObservationProbe) AdvanceReplayObservation(at time.Time) error { return p.advance(at) }
func (p replayObservationProbe) ProcessPacket(info capture.PacketInfo) bool  { return p.process(info) }

func TestNativeReplayObservationPrecedesShortCircuitSelection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	buffer := capture.NewPacketBuffer(ctx, 4)
	t.Cleanup(buffer.Close)
	base := time.Time{}
	learningTime := base.Add(time.Minute)
	closedAuthorityTime := learningTime.Add(time.Minute)
	closedProductionTime := closedAuthorityTime.Add(time.Minute)
	var advancingAt, progressAtSelection time.Time
	var advanced, processed []time.Time
	var generation uint64
	var previousCallback, expiredCallback bool
	var production, authority atomic.Bool
	production.Store(true)
	authority.Store(true)
	state := &CapturePolicyState{}
	var manager *Manager
	manager = New(Config{
		BatchSink:                func(*pipeline.PacketBatch) error { return nil },
		CapturePolicyState:       state,
		InitialCapturePolicy:     []byte("initial"),
		RequireCaptureProvenance: true,
		ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true },
		ProductionDecision: func() ProductionDecision {
			if production.Load() {
				return ProductionAdmitted
			}
			return ProductionRefused
		},
		CaptureAllowed: func(time.Time) bool { return authority.Load() },
		LearnedCapture: func(info capture.PacketInfo) (*pipeline.PacketEnvelope, error) {
			if info.ObservationTime.Equal(learningTime) {
				progressAtSelection = advancingAt
				return convertPacket(info, nil), nil
			}
			return nil, nil
		},
	}, &flowStats{}, testPacketBufferProvider{buffer}, ctx, nil)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	manager.SetPacketProcessor(replayObservationProbe{
		advance: func(at time.Time) error {
			advancingAt = at
			advanced = append(advanced, at)
			if at.Equal(learningTime) {
				// TCP analysis may wait for this asynchronous callback before
				// advancing its clock. The callback owns the prior generation.
				callback := make(chan bool, 1)
				go func() {
					callback <- manager.WithObservedCaptureBoundary(generation, func() bool { return true })
				}()
				select {
				case previousCallback = <-callback:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			if at.Equal(closedAuthorityTime) {
				expiredCallback = manager.WithObservedCaptureBoundary(generation, func() bool { return true })
			}
			return nil
		},
		process: func(info capture.PacketInfo) bool {
			generation = capture.CapturePolicyGeneration(info.Packet)
			processed = append(processed, info.ObservationTime)
			return false
		},
	})
	var workers sync.WaitGroup
	workers.Add(1)
	go manager.ForwardPackets(&workers)
	observe := func(at time.Time) {
		t.Helper()
		info := sipPacketInfo(t)
		info.ObservationTime, info.ObservationTimeKnown = at, true
		info.SourcePath = "replay.pcap"
		require.True(t, buffer.Send(info))
		require.NoError(t, buffer.Drain(ctx))
	}
	observe(base)
	observe(learningTime)
	authority.Store(false)
	observe(closedAuthorityTime)
	production.Store(false)
	observe(closedProductionTime)
	buffer.CloseInputs()
	workers.Wait()
	require.Equal(t, []time.Time{base, learningTime, closedAuthorityTime}, advanced)
	require.Equal(t, []time.Time{base}, processed)
	require.Equal(t, learningTime, progressAtSelection)
	require.True(t, previousCallback, "the previous observation settled before learned selection")
	require.False(t, expiredCallback, "analysis progress cannot admit a callback after authority expires")
	require.NotZero(t, generation)
	require.Equal(t, generation, manager.captureGeneration, "progress cannot renew capture authority")
}

func TestNativeReplayObservationFailureFinalizesTheAcceptedPrefix(t *testing.T) {
	buffer := capture.NewPacketBuffer(t.Context(), 4)
	t.Cleanup(buffer.Close)
	base := time.Unix(100, 0)
	firstError := errors.New("native replay retention unavailable")
	var observed []time.Time
	var operations []string
	var reported error
	var sourceEnded bool
	var sealed *pipeline.PacketBatch
	collector := hunterstats.New()
	manager := New(Config{
		BatchSize:    10,
		BatchTimeout: time.Hour,
		BatchSink: func(batch *pipeline.PacketBatch) error {
			operations = append(operations, "seal")
			sealed = batch
			return nil
		},
		ReplayObservationFailed: func(err error) {
			operations = append(operations, "fault")
			reported = err
		},
		FinishCapture: func(ended bool) {
			operations = append(operations, "finish")
			sourceEnded = ended
		},
	}, collector, testPacketBufferProvider{buffer}, t.Context(), nil)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	manager.SetPacketProcessor(replayObservationProbe{
		advance: func(at time.Time) error {
			if at.After(base) {
				return firstError
			}
			return nil
		},
		process: func(info capture.PacketInfo) bool {
			observed = append(observed, info.ObservationTime)
			return true
		},
	})
	for i := range 3 {
		info := sipPacketInfo(t)
		info.SourcePath = "replay.pcap"
		info.ObservationTime, info.ObservationTimeKnown = base.Add(time.Duration(i)*time.Second), true
		require.True(t, buffer.Send(info))
	}
	buffer.CloseInputs()
	var workers sync.WaitGroup
	workers.Add(1)
	manager.ForwardPackets(&workers)
	workers.Wait()
	require.ErrorIs(t, reported, firstError)
	require.Equal(t, []string{"fault", "finish", "seal"}, operations)
	require.False(t, sourceEnded)
	require.Equal(t, []time.Time{base}, observed)
	require.NotNil(t, sealed)
	require.Len(t, sealed.Packets, 1)
	report := collector.ToProto(0)
	require.EqualValues(t, 1, report.GetCaptureQueueRetiredPacketProducts(), "only the second input was dequeued and retired")
	require.True(t, sealed.Stats.CaptureQueueRetiredPacketProductsKnown)
	require.Equal(t, report.GetCaptureQueueRetiredPacketProducts(), sealed.Stats.CaptureQueueRetiredPacketProducts)
	require.Equal(t, report.CounterEpoch, sealed.Stats.CounterEpoch)
	require.Zero(t, sealed.Stats.Dropped)
	require.Zero(t, sealed.Stats.BatchChannelDrops)
	require.Zero(t, sealed.Stats.RetirementDiscards)
}

type finiteObservationProbe struct {
	replayObservationProbe
	enabled bool
	drain   func(context.Context)
}

func (p *finiteObservationProbe) SetFinitePublication(enabled bool)          { p.enabled = enabled }
func (p *finiteObservationProbe) DrainFinitePublication(ctx context.Context) { p.drain(ctx) }

func TestFiniteNativePublicationFencesRecordAcrossUnlockedDrain(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	buffer := capture.NewPacketBuffer(ctx, 4)
	t.Cleanup(buffer.Close)
	queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
	manager, err := NewChecked(Config{BatchSize: 1, BatchTimeout: time.Hour, FiniteReplayQueue: queue}, &flowStats{}, testPacketBufferProvider{buffer}, ctx, queue.batches)
	require.NoError(t, err)
	defer func() { require.NoError(t, manager.Close()) }()
	var order []string
	drainErr := make(chan error, 1)
	probe := &finiteObservationProbe{}
	var pending string
	probe.advance = func(time.Time) error {
		pending = "observation"
		return nil
	}
	probe.process = func(capture.PacketInfo) bool {
		pending = "packet"
		return false
	}
	probe.drain = func(context.Context) {
		if pending == "" {
			return
		}
		order = append(order, pending)
		pending = ""
		if len(order) == 1 {
			if !manager.replayObservationMu.TryLock() {
				drainErr <- errors.New("replay observation lock held during drain")
				return
			}
			manager.replayObservationMu.Unlock()
			if !manager.processingMu.TryLock() {
				drainErr <- errors.New("processing lock held during drain")
				return
			}
			manager.processingMu.Unlock()
			drainErr <- manager.ApplyCapturePolicy([]byte("replacement"), func() error { return nil })
		}
	}
	manager.SetPacketProcessor(probe)
	require.True(t, probe.enabled)
	var workers sync.WaitGroup
	workers.Add(1)
	go manager.ForwardPackets(&workers)
	for i := 0; i < 2; i++ {
		info := sipPacketInfo(t)
		info.ObservationTime, info.ObservationTimeKnown = time.Unix(int64(i), 0), true
		info.SourcePath = "replay.pcap"
		require.True(t, buffer.Send(info))
	}
	buffer.CloseInputs()
	select {
	case err := <-drainErr:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("policy publication blocked during detached drain")
	}
	workers.Wait()
	require.Equal(t, []string{"observation", "observation", "packet"}, order)
}

type failingFiniteClock struct {
	*finiteObservationProbe
	prepareErr, commitErr, publicationErr error
}

func (p failingFiniteClock) PrepareFiniteReplayObservation(context.Context, time.Time) error {
	return p.prepareErr
}
func (p failingFiniteClock) CommitFiniteReplayObservation(time.Time) error { return p.commitErr }
func (p failingFiniteClock) FinitePublicationError() error                 { return p.publicationErr }

func TestFiniteRawReplayRetirementCountsOnlyUnprocessedInputs(t *testing.T) {
	fault := errors.New("native replay publisher failed")
	for _, stage := range []string{"advance", "prepare", "commit", "publication"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			buffer := capture.NewPacketBuffer(ctx, 1)
			t.Cleanup(buffer.Close)
			queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
			collector := hunterstats.New()
			var reported error
			manager, err := NewChecked(Config{FiniteReplayQueue: queue, ReplayObservationFailed: func(err error) { reported = err }}, collector, testPacketBufferProvider{buffer}, ctx, queue.batches)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, manager.Close()) })
			var processed int
			owner := &finiteObservationProbe{drain: func(context.Context) {}}
			owner.advance = func(time.Time) error { return fault }
			owner.process = func(capture.PacketInfo) bool { processed++; return false }
			switch stage {
			case "advance":
				manager.SetPacketProcessor(owner)
			case "prepare":
				manager.SetPacketProcessor(failingFiniteClock{finiteObservationProbe: owner, prepareErr: fault})
			case "commit":
				manager.SetPacketProcessor(failingFiniteClock{finiteObservationProbe: owner, commitErr: fault})
			case "publication":
				manager.SetPacketProcessor(failingFiniteClock{finiteObservationProbe: owner, publicationErr: fault})
			}
			info := sipPacketInfo(t)
			info.ObservationTime, info.ObservationTimeKnown, info.SourcePath = time.Unix(100, 0), true, "input.pcap"
			require.True(t, buffer.Send(info))
			buffer.CloseInputs()
			var workers sync.WaitGroup
			workers.Add(1)
			manager.ForwardPackets(&workers)
			require.ErrorIs(t, reported, fault)
			if stage == "publication" {
				require.Equal(t, 1, processed)
				require.Zero(t, collector.GetCaptureQueueRetiredPacketProducts())
			} else {
				require.Zero(t, processed)
				require.EqualValues(t, 1, collector.GetCaptureQueueRetiredPacketProducts())
			}
			require.Zero(t, collector.GetDropped())
		})
	}
}

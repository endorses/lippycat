package source

import (
	"context"
	"fmt"
	"math"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type nativeSourceOwner struct {
	process func(capture.PacketInfo) bool
	finish  func(context.Context) error
	advance func(time.Time) error
	final   func(time.Time) error
}

func (o *nativeSourceOwner) ProcessPacket(info capture.PacketInfo) bool {
	if o.process != nil {
		return o.process(info)
	}
	return false
}
func (o *nativeSourceOwner) FinishCapture(ctx context.Context) error {
	if o.finish != nil {
		return o.finish(ctx)
	}
	return nil
}
func (o *nativeSourceOwner) AdvanceReplayObservation(at time.Time) error {
	if o.advance != nil {
		return o.advance(at)
	}
	return nil
}
func (o *nativeSourceOwner) RecordFinalReplayObservation(at time.Time) error {
	if o.final != nil {
		return o.final(at)
	}
	return nil
}

func TestNativeRetainedPublicationGuardsAndRetirement(t *testing.T) {
	for _, mode := range []string{"admission", "publication", "consumer", "complete", "drop", "cancel", "quota"} {
		t.Run(mode, func(t *testing.T) {
			limit := uint64(0)
			if mode == "quota" {
				limit = 1
			}
			s := NewLocalSource(LocalSourceConfig{ProtocolMode: "tls", BatchSize: 100, BatchBuffer: 1, ForwardingPayloadBytes: limit})
			require.NoError(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
			s.ctx = t.Context()
			t.Cleanup(s.radiusProcessor.Close)
			defer func() {
				var want uint64
				if mode == "admission" {
					want = 1
				}
				require.Equal(t, &want, s.Stats().PrequeueBoundaryRefusedPacketProducts)
			}()
			info := buildTCPPacket(t, 7)
			var released atomic.Uint32
			active := mode != "admission"
			guard := func(e *pipeline.PacketEnvelope) bool {
				if !active {
					return false
				}
				e.LocalSelection = &pipeline.LocalSelectionProof{Owners: []pipeline.SelectionTokenSet{{"hello": {1}}}}
				e.InheritedMatchedFilterIDs = []string{"hello"}
				e.MatchedFilterIDs = []string{"hello"}
				return true
			}
			metadata := &data.PacketMetadata{Protocol: "TLS", Tls: &data.TLSMetadata{Sni: "hello.example"}}
			err := s.PublishRetainedPacket(info, metadata, guard, func() { released.Add(1) })
			if mode == "admission" {
				require.ErrorIs(t, err, ErrRetainedSelectionRejected)
				require.EqualValues(t, 1, released.Load())
				require.Zero(t, s.Stats().PacketsDropped)
				return
			}
			if mode == "quota" {
				require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
				require.EqualValues(t, 1, released.Load())
				require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
				require.Zero(t, s.Stats().PacketsForwarded)
				return
			}
			require.NoError(t, err)
			// The local queue owns an encoded metadata projection, not this borrowed value.
			metadata.Tls.Sni = "mutated.example"
			require.Zero(t, released.Load())
			if mode == "publication" {
				active = false
			}
			if mode == "drop" {
				s.batches <- &PacketBatch{}
			}
			s.sendBatch()
			if mode == "publication" || mode == "drop" {
				require.EqualValues(t, 1, released.Load())
				require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
				return
			}
			if mode == "cancel" {
				s.closeForwardingPayloads(true)
				require.EqualValues(t, 1, released.Load())
				require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
				return
			}
			batch := <-s.Batches()
			require.Len(t, batch.Envelopes, 1)
			if mode == "consumer" {
				active = false
			}
			batch.RunBeforeProcess()
			if mode == "consumer" {
				require.Empty(t, batch.Envelopes)
				require.EqualValues(t, 1, released.Load())
			} else {
				require.Zero(t, released.Load())
				pb, err := grpcadapter.ToCapturedPacket(batch.Envelopes[0])
				require.NoError(t, err)
				require.Equal(t, "hello.example", pb.Metadata.Tls.Sni)
				require.Equal(t, info.Packet.Data(), batch.Envelopes[0].Data)
				require.Equal(t, info.Packet.Metadata().Timestamp, batch.Envelopes[0].CaptureTime)
				require.Equal(t, []string{"hello"}, batch.Envelopes[0].InheritedMatchedFilterIDs)
				require.NotNil(t, batch.Envelopes[0].LocalSelection)
			}
			batch.RunAfterProcess()
			batch.RunAfterProcess()
			require.EqualValues(t, 1, released.Load())
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

func TestNativePrequeueRefusalsRequireAnActiveOwnerAndPublishStickySnapshots(t *testing.T) {
	s := nativeCounterSource(t)
	packet := buildTCPPacket(t, 1)
	var released int
	release := func() { released++ }
	allow := func(*pipeline.PacketEnvelope) bool { return true }
	refuse := func(*pipeline.PacketEnvelope) bool { return false }
	before := s.Stats()
	require.Nil(t, before.PrequeueBoundaryRefusedPacketProducts)
	require.ErrorIs(t, s.PublishRetainedPacket(packet, nil, refuse, release), ErrRetainedSelectionRejected)
	require.Nil(t, s.localBatchStats().PrequeueBoundaryRefusedPacketProducts)

	require.Error(t, s.SetNativePacketProcessor(nil))
	require.Nil(t, s.Stats().PrequeueBoundaryRefusedPacketProducts)
	require.NoError(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
	zero := s.Stats()
	require.Equal(t, proto.Uint64(0), zero.PrequeueBoundaryRefusedPacketProducts)
	require.Equal(t, before.CounterEpoch, zero.CounterEpoch)
	require.ErrorIs(t, s.PublishRetainedPacket(packet, nil, nil, release), ErrRetainedSelectionRejected)
	require.ErrorContains(t, s.PublishRetainedPacket(capture.PacketInfo{}, nil, refuse, release), "normalize retained original")

	ctx, cancel := context.WithCancel(t.Context())
	s.ctx = ctx
	require.ErrorIs(t, s.PublishRetainedPacket(packet, nil, func(*pipeline.PacketEnvelope) bool {
		cancel()
		return false
	}, release), ErrRetainedSelectionRejected)
	require.ErrorIs(t, s.PublishRetainedPacket(packet, nil, refuse, release), context.Canceled)
	require.Equal(t, proto.Uint64(0), s.Stats().PrequeueBoundaryRefusedPacketProducts)
	require.Equal(t, 5, released)

	s.ctx = t.Context()
	s.stats.nativePrequeueRefusals.Store(math.MaxUint64 - 1)
	checks := 0
	refuseOnce := func(*pipeline.PacketEnvelope) bool { checks++; return false }
	require.ErrorIs(t, s.PublishRetainedPacket(packet, nil, refuseOnce, release), ErrRetainedSelectionRejected)
	require.False(t, s.Stats().CountersSaturated)
	require.ErrorIs(t, s.PublishRetainedPacket(packet, nil, refuseOnce, release), ErrRetainedSelectionRejected)
	require.Equal(t, 2, checks)
	require.Equal(t, 7, released)
	require.NoError(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
	require.NoError(t, s.PublishRetainedPacket(packet, nil, allow, release))
	batch := <-s.Batches()
	wire, err := batch.ToProtoBatchE()
	require.NoError(t, err)
	require.Equal(t, before.CounterEpoch, wire.Stats.CounterEpoch)
	require.Equal(t, proto.Uint64(math.MaxUint64), wire.Stats.PrequeueBoundaryRefusedPacketProducts)
	require.True(t, wire.Stats.GetCountersSaturated())
	require.Zero(t, wire.Stats.Dropped)
	require.Zero(t, wire.Stats.BatchChannelDrops)
	batch.RunAfterProcess()
	s.Stop()
	require.Error(t, s.PublishRetainedPacket(packet, nil, refuseOnce, release))
	require.Equal(t, 2, checks)
	require.Equal(t, 9, released)
	require.Equal(t, proto.Uint64(0), zero.PrequeueBoundaryRefusedPacketProducts)
	require.Equal(t, proto.Uint64(math.MaxUint64), s.Stats().PrequeueBoundaryRefusedPacketProducts)
	require.True(t, s.Stats().CountersSaturated)
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func TestNativeSourceFiniteEOFFinishesBeforePassSettlement(t *testing.T) {
	at := time.Unix(100, 0).UTC()
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "tls", OfflineFiles: []string{finiteLocalFile(t, false, at)}, OfflinePasses: sourceRepeatCount(2), BatchSize: 100, BatchBuffer: 1})
	require.NoError(t, s.EnableReplayPassBoundaries())
	var finished, released atomic.Uint32
	install := func() error {
		var pending *capture.PacketInfo
		var progress, final time.Time
		return s.SetNativePacketProcessor(&nativeSourceOwner{
			process: func(info capture.PacketInfo) bool { require.Equal(t, at, progress); pending = &info; return false },
			advance: func(v time.Time) error { progress = v; return nil },
			final:   func(v time.Time) error { final = v; return nil },
			finish: func(ctx context.Context) error {
				require.NoError(t, ctx.Err())
				require.NotNil(t, pending)
				require.Equal(t, at, final)
				err := s.PublishRetainedPacket(*pending, nil, func(e *pipeline.PacketEnvelope) bool { return true }, func() { released.Add(1) })
				finished.Add(1)
				return err
			},
		})
	}
	require.NoError(t, install())
	require.NoError(t, s.SetReplayPassRearm(func(context.Context, uint32) error {
		require.EqualValues(t, 1, finished.Load())
		require.EqualValues(t, 1, released.Load())
		return install()
	}))
	_, done := finiteLocalStart(t, s)
	var epochs []string
	for pass := uint32(1); pass <= 2; pass++ {
		batch := nextRepeatBatch(t, s)
		require.Len(t, batch.Envelopes, 1)
		require.EqualValues(t, pass, finished.Load())
		require.Equal(t, at, batch.Envelopes[0].CaptureTime)
		epochs = append(epochs, batch.Envelopes[0].Source.ObservationScope.CaptureEpoch())
		batch.RunAfterProcess()
		boundary := nextRepeatBatch(t, s).ReplayPassBoundary
		require.NotNil(t, boundary)
		require.Equal(t, pass, boundary.Pass)
		boundary.Complete(nil)
	}
	require.NoError(t, finiteLocalResult(t, done))
	require.NotEqual(t, epochs[0], epochs[1])
	require.EqualValues(t, 2, released.Load())
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func TestNativeSourceRejectsUnrepresentableSelectorsAndActiveReplacement(t *testing.T) {
	for _, mode := range []string{"voip", "radius"} {
		s := NewLocalSource(LocalSourceConfig{ProtocolMode: mode})
		require.Error(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
		s.radiusProcessor.Close()
	}
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "tls"})
	t.Cleanup(s.radiusProcessor.Close)
	require.NoError(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
	s.started = true
	require.Error(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
	s.started = false
	s.SetTCPAssembler(&offlineOwnerFinisher{})
	require.Error(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
}

func TestNativeSourceAnalysisIncidentDoesNotInventRawLoss(t *testing.T) {
	s := nativeCounterSource(t)
	initial := s.Stats()
	require.Nil(t, initial.NativeAnalysisLostOriginalRecords)
	require.Error(t, s.SetReportingNativePacketProcessor(nil))
	require.NoError(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
	s.RecordNativeAnalysisLoss("legacy", 1)
	require.Nil(t, s.localBatchStats().NativeAnalysisLostOriginalRecords)
	require.EqualValues(t, 1, s.Stats().PacketsDropped)

	require.NoError(t, s.SetReportingNativePacketProcessor(&nativeSourceOwner{}))
	s.RecordNativeAnalysisLoss("malformed", 0)
	zero := s.Stats()
	require.Equal(t, proto.Uint64(0), zero.NativeAnalysisLostOriginalRecords)
	require.EqualValues(t, 1, zero.PacketsDropped)
	s.RecordNativeAnalysisLoss("original_refusal", 2)
	require.NoError(t, s.SetReportingNativePacketProcessor(&nativeSourceOwner{}))
	after := s.Stats()
	require.Equal(t, initial.CounterEpoch, after.CounterEpoch)
	require.Equal(t, proto.Uint64(2), after.NativeAnalysisLostOriginalRecords)
	require.EqualValues(t, 3, after.PacketsDropped)
	require.Equal(t, after.PacketsDropped, after.BatchChannelDrops)
	require.Equal(t, proto.Uint64(0), zero.NativeAnalysisLostOriginalRecords)
	require.NoError(t, s.PublishRetainedPacket(buildTCPPacket(t, 1), nil, func(*pipeline.PacketEnvelope) bool { return true }, nil))
	batch := <-s.Batches()
	defer batch.RunAfterProcess()
	wire, err := batch.ToProtoBatchE()
	require.NoError(t, err)
	require.Equal(t, after.CounterEpoch, wire.Stats.CounterEpoch)
	require.Equal(t, after.NativeAnalysisLostOriginalRecords, wire.Stats.NativeAnalysisLostOriginalRecords)
	require.Equal(t, after.PacketsDropped, wire.Stats.Dropped)
}

func TestNativeAnalysisLostOriginalRecordsSaturateCoherently(t *testing.T) {
	s := nativeCounterSource(t)
	require.NoError(t, s.SetReportingNativePacketProcessor(&nativeSourceOwner{}))
	s.RecordNativeAnalysisLoss("original_limit", math.MaxUint64)
	before := s.localBatchStats()
	require.Equal(t, proto.Uint64(math.MaxUint64), before.NativeAnalysisLostOriginalRecords)
	require.EqualValues(t, uint64(math.MaxUint64), before.Dropped)
	require.False(t, before.GetCountersSaturated())
	s.RecordNativeAnalysisLoss("malformed", 0)
	require.False(t, s.Stats().CountersSaturated)
	s.RecordNativeAnalysisLoss("forward", 1)
	require.NoError(t, s.SetReportingNativePacketProcessor(&nativeSourceOwner{}))
	after := s.localBatchStats()
	require.Equal(t, before.NativeAnalysisLostOriginalRecords, after.NativeAnalysisLostOriginalRecords)
	require.Equal(t, before.Dropped, after.Dropped)
	require.Equal(t, before.CounterEpoch, after.CounterEpoch)
	require.True(t, after.GetCountersSaturated())
	require.False(t, before.GetCountersSaturated())
}

func TestNativeRetainedCanceledPublicationReleases(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{})
	t.Cleanup(s.radiusProcessor.Close)
	ctx, cancel := context.WithCancel(t.Context())
	s.ctx = ctx
	cancel()
	released := 0
	require.ErrorIs(t, s.PublishRetainedPacket(buildTCPPacket(t, 1), nil, func(*pipeline.PacketEnvelope) bool { return true }, func() { released++ }), context.Canceled)
	require.Equal(t, 1, released)
}

func TestNativeRetainedReleaseCanReenterPublication(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{"finite"}, BatchSize: 100, BatchBuffer: 1})
	s.ctx = t.Context()
	t.Cleanup(s.radiusProcessor.Close)
	var active atomic.Bool
	active.Store(true)
	var released atomic.Uint32
	require.NoError(t, s.PublishRetainedPacket(buildTCPPacket(t, 1), nil, func(*pipeline.PacketEnvelope) bool { return active.Load() }, func() {
		s.policyBatchMu.Lock()
		s.policyBatchMu.Unlock()
		s.sendBatch()
		released.Add(1)
	}))
	active.Store(false)
	done := make(chan struct{})
	go func() {
		// The policy change publishes under policyBatchMu. Its rejected native
		// predecessor's release must run only after that lock has been dropped.
		s.appendEnvelope(&pipeline.PacketEnvelope{Data: []byte{1}}, []byte{1}, nil, nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("native lease callback deadlocked on source publication")
	}
	require.EqualValues(t, 1, released.Load())
	batch := <-s.Batches()
	batch.RunAfterProcess()
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func TestNativeSourceStopBeforeStartFinishesInstalledOwner(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{})
	t.Cleanup(s.radiusProcessor.Close)
	var finished atomic.Uint32
	require.NoError(t, s.SetNativePacketProcessor(&nativeSourceOwner{finish: func(context.Context) error { finished.Add(1); return nil }}))
	s.Stop()
	s.Stop()
	require.EqualValues(t, 1, finished.Load())
	require.Error(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
}

func TestNativeSourceCannotBypassIndependentCapturePolicies(t *testing.T) {
	for _, policy := range []capturepolicy.CapturePolicies{
		{Signalling: capturepolicy.SignallingNone, Media: capturepolicy.MediaLocal},
		{Signalling: capturepolicy.SignallingAll, Media: capturepolicy.MediaProcessor},
	} {
		s := NewLocalSource(LocalSourceConfig{ProtocolMode: "tls"})
		s.voipPolicies = policy
		require.Error(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
		s.ctx = t.Context()
		released := 0
		require.Error(t, s.PublishRetainedPacket(buildTCPPacket(t, 1), nil, func(*pipeline.PacketEnvelope) bool { return true }, func() { released++ }))
		require.Equal(t, 1, released)
		require.Empty(t, s.Batches())
		s.radiusProcessor.Close()
	}
}

func TestNativeSourceAllowsDedicatedDNSWithoutLegacySelector(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "dns"})
	t.Cleanup(s.radiusProcessor.Close)
	require.NoError(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
	s.SetDNSProcessor(&repeatStopDNS{})
	require.Error(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
}

func TestNativeRetainedAdmissionRefusalReturnsErrorAndReportsLossOnce(t *testing.T) {
	for _, mode := range []string{"live too large", "live full", "finite too large"} {
		t.Run(mode, func(t *testing.T) {
			config := LocalSourceConfig{ProtocolMode: "tls", BatchSize: 100, BatchBuffer: 1, ForwardingPayloadBytes: 1}
			if mode == "live full" {
				config.ForwardingPayloadBytes = 4096
			}
			if mode == "finite too large" {
				config.OfflineFiles = []string{"finite"}
			}
			s := NewLocalSource(config)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s.ctx, s.cancel = ctx, cancel
			t.Cleanup(s.radiusProcessor.Close)
			var held *payloadbudget.Lease
			if mode == "live full" {
				var err error
				held, err = s.forwardingPayloadPool.TryAcquire(nil, make([]byte, 4096))
				require.NoError(t, err)
				defer held.Release()
			}
			released := 0
			err := s.PublishRetainedPacket(buildTCPPacket(t, 7), nil, func(*pipeline.PacketEnvelope) bool { return true }, func() { released++; s.sendBatch() })
			expected := payloadbudget.ErrTooLarge
			if mode == "live full" {
				expected = payloadbudget.ErrFull
			}
			require.ErrorIs(t, err, expected)
			require.Equal(t, 1, released, "refusal releases outside source publication locks")
			require.Empty(t, s.currentBatch)
			require.Empty(t, s.Batches())
			require.Zero(t, s.Stats().PacketsForwarded)
			require.Zero(t, s.Stats().PacketsDropped, "native owner owns this preadmission loss")
			s.RecordNativeAnalysisLoss("forward", 1)
			require.EqualValues(t, 1, s.Stats().PacketsDropped)
			if mode == "finite too large" {
				require.ErrorIs(t, ctx.Err(), context.Canceled)
				require.ErrorIs(t, s.offlineError, expected)
				require.True(t, s.finitePayloadFailed.Load())
			}
			held.Release()
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
			require.Zero(t, s.ForwardingPayloadSnapshot().Allocations)
		})
	}
}

func TestNativeRetainedAdmissionSuccessSurvivesLaterInlineGuardRefusal(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "tls", BatchSize: 1, BatchBuffer: 1})
	s.ctx = t.Context()
	t.Cleanup(s.radiusProcessor.Close)
	checks, released := 0, 0
	err := s.PublishRetainedPacket(buildTCPPacket(t, 7), nil, func(*pipeline.PacketEnvelope) bool { checks++; return checks == 1 }, func() { released++ })
	require.NoError(t, err, "collector admission is distinct from subsequent publication")
	require.Equal(t, 2, checks)
	require.Equal(t, 1, released)
	require.Empty(t, s.Batches())
	require.EqualValues(t, 1, s.Stats().PacketsForwarded)
	require.EqualValues(t, 1, s.Stats().PacketsDropped)
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func TestLegacyDirectAdmissionStillAccountsOwnPayloadRefusal(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{ForwardingPayloadBytes: 1})
	s.ctx = t.Context()
	t.Cleanup(s.radiusProcessor.Close)
	info := buildTCPPacket(t, 7)
	envelope := pipeline.NewDecodedPacketEnvelope(info.Packet, info.LinkType)
	s.appendEnvelopeDirect(envelope, nil, nil, nil)
	require.EqualValues(t, 1, s.Stats().PacketsDropped)
	require.Zero(t, s.Stats().PacketsForwarded)
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func TestNativeSourceAllowsDedicatedHTTP(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "http"})
	t.Cleanup(s.radiusProcessor.Close)
	require.NoError(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
}

type nativePolicyTestOwner struct {
	nativeSourceOwner
	quiesce func(context.Context) error
	resume  func(context.Context) error
}

func (o *nativePolicyTestOwner) QuiescePolicy(ctx context.Context) error { return o.quiesce(ctx) }
func (o *nativePolicyTestOwner) ResumePolicy(ctx context.Context) error  { return o.resume(ctx) }

func TestNativeSourcePolicyBoundaryJoinsPublicationBeforeApply(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "http", Interfaces: []string{"test0"}, BatchSize: 100, BatchTimeout: time.Hour, BufferSize: 5, BatchBuffer: 4})
	installLocalCaptureFixture(t, s)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.ctx, s.cancel = ctx, cancel
	var applied, resumed, released atomic.Bool
	owner := &nativePolicyTestOwner{
		quiesce: func(context.Context) error {
			return s.PublishRetainedPacket(buildTCPPacket(t, 1), nil, func(*pipeline.PacketEnvelope) bool { return true }, func() { require.False(t, applied.Load()); released.Store(true) })
		},
		resume: func(resumeCtx context.Context) error {
			require.NoError(t, resumeCtx.Err())
			require.True(t, applied.Load())
			require.True(t, released.Load())
			resumed.Store(true)
			return nil
		},
	}
	require.NoError(t, s.SetNativePacketProcessor(owner))
	s.started = true
	s.captureDone = make(chan struct{})
	close(s.captureDone)
	s.batchingDone = make(chan struct{})
	pb := capture.NewPacketBuffer(ctx, 1)
	s.packetBuffer.Store(pb)
	s.wg.Add(1)
	go func() { defer close(s.batchingDone); s.batchingLoopWithWorkers(1) }()
	consumerDone := make(chan struct{})
	go func() {
		defer close(consumerDone)
		for batch := range s.batches {
			batch.RunBeforeProcess()
			batch.RunAfterProcess()
		}
	}()
	require.NoError(t, s.ApplyPolicyBoundary(t.Context(), "tcp", func() error { require.True(t, released.Load()); applied.Store(true); return nil }))
	require.True(t, resumed.Load())
	cancel()
	s.packetBuffer.Load().Close()
	s.wg.Wait()
	close(s.batches)
	<-consumerDone
	s.radiusProcessor.Close()
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func TestNativeSourceFailedPolicyQuiesceLeavesCaptureFenced(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "http", Interfaces: []string{"test0"}})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.ctx, s.cancel = ctx, cancel
	var applied, resumed atomic.Bool
	failure := fmt.Errorf("native parser join failed")
	require.NoError(t, s.SetNativePacketProcessor(&nativePolicyTestOwner{quiesce: func(context.Context) error { return failure }, resume: func(context.Context) error { resumed.Store(true); return nil }}))
	s.started = true
	s.captureDone = make(chan struct{})
	close(s.captureDone)
	s.batchingDone = make(chan struct{})
	close(s.batchingDone)
	pb := capture.NewPacketBuffer(ctx, 1)
	s.packetBuffer.Store(pb)
	require.ErrorIs(t, s.ApplyPolicyBoundary(t.Context(), "tcp", func() error { applied.Store(true); return nil }), failure)
	require.False(t, applied.Load())
	require.False(t, resumed.Load())
	pb.Close()
	s.radiusProcessor.Close()
}

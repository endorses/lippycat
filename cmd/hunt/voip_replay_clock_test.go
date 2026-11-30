//go:build hunter || all

package hunt

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/stretchr/testify/require"
)

type replayCaptureForwarder struct{ captureFinishForwarder }

func (*replayCaptureForwarder) IsOfflineCapture() bool { return true }

type guardedReplayCaptureForwarder struct {
	replayCaptureForwarder
	manager *forwarding.Manager
}

func (f *guardedReplayCaptureForwarder) WithObservedCaptureBoundary(generation uint64, apply func() bool) bool {
	return f.manager.WithObservedCaptureBoundary(generation, apply)
}

type replayCaptureBuffer struct{ *capture.PacketBuffer }

func (p replayCaptureBuffer) GetPacketBuffer() *capture.PacketBuffer { return p.PacketBuffer }

type finiteClockForwarder struct {
	guardedReplayCaptureForwarder
	deliver func(context.Context, string) error
}

func (f *finiteClockForwarder) ForwardPacketInfoWithSelectionChecksContext(ctx context.Context, _ capture.PacketInfo, metadata *data.PacketMetadata, _, _ []string, _ []byte, _, _ func() bool, _ *pipeline.LocalSelectionProof, release func()) error {
	if release != nil {
		defer release()
	}
	return f.deliver(ctx, metadata.GetSip().GetCallId())
}

func TestFiniteVoIPPublishesBeforeFirstKnownTimestamp(t *testing.T) {
	forwarder := &replayCaptureForwarder{}
	owner := testCaptureOwner(t, t.Context(), forwarder)
	owner.SetFinitePublication(true)
	untimed := retirementTCPPacket(t, 1, captureOwnerMessage("untimed"))
	untimed.SourcePath = "untimed.pcapng"
	untimed.Packet.Metadata().Timestamp = time.Time{}
	require.False(t, owner.ProcessPacket(untimed))
	owner.DrainFinitePublication(t.Context())
	require.NoError(t, owner.FinitePublicationError())
	require.False(t, owner.observationKnown)
	ids, _ := forwarder.snapshot()
	require.Equal(t, []string{"untimed"}, ids)
	at := time.Unix(42, 0)
	require.NoError(t, owner.PrepareFiniteReplayObservation(t.Context(), at))
	owner.DrainFinitePublication(t.Context())
	require.NoError(t, owner.CommitFiniteReplayObservation(at))
	require.Equal(t, at, owner.observationClock.Now())
}

func TestFiniteVoIPClockWaitsForTCPPublication(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	forwarder := &finiteClockForwarder{}
	owner := testCaptureOwner(t, ctx, forwarder)
	buffer := capture.NewPacketBuffer(ctx, 4)
	t.Cleanup(buffer.Close)
	batches := make(chan *pipeline.PacketBatch, 1)
	manager := forwarding.New(forwarding.Config{
		BatchSize: 1, BatchTimeout: time.Hour, FiniteReplayQueue: forwarding.NewFiniteReplayQueue(batches),
	}, stats.New(), replayCaptureBuffer{buffer}, ctx, batches)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	forwarder.manager = manager
	manager.SetPacketProcessor(owner)
	base := time.Unix(100, 0)
	second := base.Add(time.Second)
	final := second.Add(pipeline.DefaultReassemblyConfig().IdleTimeout)
	type publication struct {
		id    string
		clock time.Time
	}
	var published []publication
	entered, resume := make(chan struct{}), make(chan struct{})
	forwarder.deliver = func(ctx context.Context, id string) error {
		published = append(published, publication{id, owner.observationClock.Now()})
		if id == "after-gap" {
			close(entered)
			select {
			case <-resume:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	var workers sync.WaitGroup
	workers.Add(1)
	go manager.ForwardPackets(&workers)
	send := func(info capture.PacketInfo, at time.Time) {
		t.Helper()
		info.SourcePath = "clock.pcap"
		info.Packet.Metadata().Timestamp = at
		info.ObservationTime, info.ObservationTimeKnown = at, true
		require.True(t, buffer.Send(info))
	}
	first := captureOwnerMessage("initial")
	send(retirementTCPPacket(t, 1, first), base)
	send(retirementTCPPacket(t, uint32(len(first))+10, captureOwnerMessage("after-gap")), second)
	send(admissionUDPPacket(t, "example0", []byte("advance only")), final)
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("the time advance did not release the older TCP message")
	}
	require.Equal(t, second, owner.observationClock.Now())
	require.NoError(t, manager.ApplySelectionPolicy(func() error { return nil }))
	close(resume)
	buffer.CloseInputs()
	workers.Wait()
	require.Equal(t, []publication{{"initial", base}, {"after-gap", second}}, published)
	require.Equal(t, final, owner.observationClock.Now())
}

func TestHunterReplayLearnedSelectionWaitsForGuardedNativeSIPExpiry(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	buffer := capture.NewPacketBuffer(ctx, 4)
	t.Cleanup(buffer.Close)
	forwarder := &guardedReplayCaptureForwarder{}
	owner := testCaptureOwner(t, ctx, forwarder)
	base := time.Unix(100, 0)
	deadline := base.Add(time.Second + pipeline.DefaultReassemblyConfig().IdleTimeout)
	var learnedSIP []string
	manager := forwarding.New(forwarding.Config{
		BatchSink:                func(*pipeline.PacketBatch) error { return nil },
		RequireCaptureProvenance: true,
		CaptureAllowed:           func(time.Time) bool { return true },
		ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true },
		LearnedCapture: func(info capture.PacketInfo) (*pipeline.PacketEnvelope, error) {
			if !info.ObservationTime.Equal(deadline) {
				return nil, nil
			}
			learnedSIP, _ = forwarder.snapshot()
			return &pipeline.PacketEnvelope{Data: info.Packet.Data(), Source: pipeline.SourceProvenance{
				CapturePolicyGeneration: capture.CapturePolicyGeneration(info.Packet),
			}}, nil
		},
	}, stats.New(), replayCaptureBuffer{buffer}, ctx, nil)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	forwarder.manager = manager
	manager.SetPacketProcessor(owner)
	var workers sync.WaitGroup
	workers.Add(1)
	go manager.ForwardPackets(&workers)

	observe := func(info capture.PacketInfo, at time.Time) {
		t.Helper()
		info.SourcePath = "clock.pcap"
		info.Packet.Metadata().Timestamp = at
		info.ObservationTime, info.ObservationTimeKnown = at, true
		require.True(t, buffer.Send(info))
		require.NoError(t, buffer.Drain(ctx))
	}
	first := captureOwnerMessage("initial")
	observe(retirementTCPPacket(t, 1, first), base)
	observe(retirementTCPPacket(t, uint32(len(first))+10, captureOwnerMessage("buffered")), base.Add(time.Second))
	observe(admissionUDPPacket(t, "example0", []byte("learned selection")), deadline)
	buffer.CloseInputs()
	workers.Wait()
	require.Equal(t, []string{"initial", "buffered"}, learnedSIP)
	require.Equal(t, deadline, owner.observationClock.Now())
}

func TestHunterReplayProgressWaitsForEarlierForwarding(t *testing.T) {
	forwarder := &replayCaptureForwarder{captureFinishForwarder: captureFinishForwarder{entered: make(chan struct{}), release: make(chan struct{})}}
	released := false
	defer func() {
		if !released {
			close(forwarder.release)
		}
	}()
	owner := testCaptureOwner(t, t.Context(), forwarder)
	base := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	packet := retirementTCPPacket(t, 1, captureOwnerMessage("ordered-replay"))
	packet.SourcePath = "clock.pcap"
	packet.Packet.Metadata().Timestamp = base
	packet.ObservationTime, packet.ObservationTimeKnown = base, true
	require.False(t, owner.ProcessPacket(packet), "TCP output is delivered asynchronously")
	select {
	case <-forwarder.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("callback did not enter")
	}
	advanced := make(chan error, 1)
	go func() { advanced <- owner.AdvanceReplayObservation(base.Add(time.Hour)) }()
	select {
	case err := <-advanced:
		t.Fatalf("progress passed blocked callback: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	require.True(t, owner.observationClock.Now().Equal(base))
	close(forwarder.release)
	released = true
	require.NoError(t, <-advanced)
	require.True(t, owner.observationClock.Now().Equal(base.Add(time.Hour)))
}

func TestHunterReplayFinalProgressWaitsForNativeAndSinkJoin(t *testing.T) {
	forwarder := &replayCaptureForwarder{captureFinishForwarder: captureFinishForwarder{entered: make(chan struct{}), release: make(chan struct{})}}
	released := false
	defer func() {
		if !released {
			close(forwarder.release)
		}
	}()
	owner := testCaptureOwner(t, t.Context(), forwarder)
	base := time.Time{}
	packet := retirementTCPPacket(t, 1, captureOwnerMessage("final-replay"))
	packet.SourcePath = "clock.pcap"
	packet.Packet.Metadata().Timestamp = base
	packet.ObservationTime, packet.ObservationTimeKnown = base, true
	require.False(t, owner.ProcessPacket(packet), "TCP output is delivered asynchronously")
	select {
	case <-forwarder.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("callback did not enter")
	}
	require.NoError(t, owner.RecordFinalReplayObservation(base.Add(time.Hour)))
	require.True(t, owner.observationClock.Now().Equal(base), "recording raw final progress must not age accepted callbacks")
	finished := make(chan error, 1)
	go func() { finished <- owner.FinishCapture(context.Background()) }()
	select {
	case err := <-finished:
		t.Fatalf("finish passed blocked callback: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	require.True(t, owner.observationClock.Now().Equal(base))
	close(forwarder.release)
	released = true
	require.NoError(t, <-finished)
	require.True(t, owner.observationClock.Now().Equal(base.Add(time.Hour)))
	ids, _ := forwarder.snapshot()
	require.Equal(t, []string{"final-replay"}, ids)
}

func TestHunterReplayUDPProgressRetiresIdleSIPTCPBeforeEOF(t *testing.T) {
	forwarder := &replayCaptureForwarder{}
	owner := testCaptureOwner(t, t.Context(), forwarder)
	base := time.Unix(100, 0)
	observe := func(info capture.PacketInfo, at time.Time) {
		info.SourcePath = "clock.pcap"
		info.Packet.Metadata().Timestamp = at
		info.ObservationTime, info.ObservationTimeKnown = at, true
		owner.ProcessPacket(info)
	}
	first := captureOwnerMessage("initial")
	observe(retirementTCPPacket(t, 1, first), base)
	observe(retirementTCPPacket(t, uint32(len(first))+10, captureOwnerMessage("buffered")), base.Add(time.Second))
	ids, _ := forwarder.snapshot()
	require.Equal(t, []string{"initial"}, ids, "the full second message is queued beyond a TCP gap")

	deadline := base.Add(time.Second + pipeline.DefaultReassemblyConfig().IdleTimeout)
	udp := func() capture.PacketInfo { return admissionUDPPacket(t, "example0", []byte("clock progress")) }
	observe(udp(), deadline.Add(-time.Nanosecond))
	ids, _ = forwarder.snapshot()
	require.Equal(t, []string{"initial"}, ids, "the queued stream is still live before its inclusive deadline")

	observe(udp(), deadline)
	ids, _ = forwarder.snapshot()
	require.Equal(t, []string{"initial", "buffered"}, ids, "UDP progress must retire TCP and join the callback before returning")
	require.Positive(t, owner.assembler.LimitStats().ExplicitFlushDiscontinuities)
	require.True(t, owner.observationClock.Now().Equal(deadline))
	observe(udp(), base.Add(-time.Second))
	require.True(t, owner.observationClock.Now().Equal(deadline))
}

func TestHunterReplayRecordAdvancesAllCaptureDomains(t *testing.T) {
	forwarder := &replayCaptureForwarder{}
	cfg := mediaadmission.Config{InterfaceDomains: map[string]mediaadmission.DomainID{"other": 1}}
	router, err := newScopedHunterRouter(t.Context(), forwarder, cfg, []string{"first", "other"}, *voip.DefaultConfig(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close()) })
	router.SetApplicationFilter(&admissionMatch{selected: true})
	base := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	packet := admissionUDPPacket(t, "first", captureOwnerMessage("domain-progress"))
	packet.SourcePath = "clock.pcap"
	packet.ObservationTime, packet.ObservationTimeKnown = base, true
	router.ProcessPacket(packet)
	for _, domain := range router.domains {
		require.True(t, domain.owner.observationClock.Now().Equal(base))
	}
	packet.Interface = "other"
	packet.ObservationTime = base.Add(time.Hour)
	router.ProcessPacket(packet)
	for _, domain := range router.domains {
		require.True(t, domain.owner.observationClock.Now().Equal(base.Add(time.Hour)))
	}
}

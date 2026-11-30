//go:build hunter || all

package hunt

import (
	"context"
	"sync"
	"testing"
	"time"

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

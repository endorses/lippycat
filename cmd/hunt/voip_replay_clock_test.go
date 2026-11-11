//go:build hunter || all

package hunt

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/stretchr/testify/require"
)

type replayCaptureForwarder struct{ captureFinishForwarder }

func (*replayCaptureForwarder) IsOfflineCapture() bool { return true }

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

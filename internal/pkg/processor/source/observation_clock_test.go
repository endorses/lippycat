package source

import (
	"context"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestLocalObservationAdvancesBeforeDemandWithoutPacketInspection(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{})
	s.SetPacketDemand(func() bool { return false })
	t.Cleanup(s.radiusProcessor.Close)
	clock := observationclock.NewReplay()
	require.NoError(t, s.SetObservationClock(clock))
	at := time.Unix(500, 0)
	s.processCapturedPacket(capture.PacketInfo{Packet: &untouchedDemandPacket{}, ObservationTime: at, ObservationTimeKnown: true}, nil)
	require.Equal(t, at, clock.Now())
	s.recordFinalObservation(at.Add(time.Hour), true)
	require.Equal(t, at, clock.Now(), "reader final callback only records; it cannot age earlier queued packets")
	s.finishObservation()
	require.Equal(t, at.Add(time.Hour), clock.Now(), "drained owner applies excluded tail before finalization")
	require.Error(t, s.SetObservationClock(observationclock.NewReplay()))
}

type observationEOFFinisher struct {
	clock    *observationclock.Clock
	at       time.Time
	finished bool
	t        *testing.T
}

func (*observationEOFFinisher) AssemblePacket(capture.PacketInfo) bool { return false }
func (f *observationEOFFinisher) FinishCapture(context.Context) error {
	require.True(f.t, f.clock.Now().Equal(f.at), "BPF-excluded tail must age evidence before the actual TCP finalizer")
	f.finished = true
	return nil
}
func TestLocalObservationEOFExcludedInputAppliesBeforeProtocolFinalizer(t *testing.T) {
	start := time.Unix(100, 0)
	tail := start.Add(time.Hour)
	path := finiteLocalFile(t, false, start, tail)
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, BPFFilter: "tcp", BatchSize: 1, BatchTimeout: time.Hour, BufferSize: 8, BatchBuffer: 1})
	clock := observationclock.NewReplay()
	require.NoError(t, s.SetObservationClock(clock))
	finisher := &observationEOFFinisher{clock: clock, at: tail, t: t}
	s.SetTCPAssembler(finisher)
	_, done := finiteLocalStart(t, s)
	require.Empty(t, finiteLocalCollect(t, s))
	require.NoError(t, finiteLocalResult(t, done))
	require.True(t, finisher.finished)
}

type voipObservationEOFFinisher struct {
	source *LocalSource
	at     time.Time
	t      *testing.T
}

func (*voipObservationEOFFinisher) AssemblePacket(capture.PacketInfo) bool { return false }
func (*voipObservationEOFFinisher) DrainCapture(context.Context) error     { return nil }
func (f *voipObservationEOFFinisher) FinishCapture(context.Context) error {
	require.True(f.t, f.at.Equal(f.source.ObservationClock().Now()), "VoIP final raw progress must wait for earlier native callbacks")
	_, ok := f.source.callFilterCache.Load("accepted")
	require.True(f.t, ok, "earlier native callbacks may still need accepted call-selection evidence")
	return nil
}
func TestLocalVoIPFinalCallEvidenceWaitsForNativeDrain(t *testing.T) {
	at := time.Unix(100, 0)
	tail := at.Add(time.Hour)
	path := finiteLocalFile(t, false, at, tail)
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, ProtocolMode: "voip", BPFFilter: "tcp", BatchSize: 1})
	s.ObservationClock().Advance(at)
	s.callFilterCache.Store("accepted", cachedFilterIDs{storedAt: at, filterIDs: []string{"original"}})
	s.SetTCPAssembler(&voipObservationEOFFinisher{source: s, at: at, t: t})
	_, done := finiteLocalStart(t, s)
	require.Empty(t, finiteLocalCollect(t, s))
	require.NoError(t, finiteLocalResult(t, done))
	require.True(t, tail.Equal(s.ObservationClock().Now()))
	_, ok := s.callFilterCache.Load("accepted")
	require.False(t, ok, "final excluded tail applies only after native finalizer joins")
}

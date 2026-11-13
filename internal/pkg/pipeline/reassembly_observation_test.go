package pipeline

import (
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type timedReassemblyContext struct {
	at    time.Time
	known bool
}

func (c timedReassemblyContext) GetCaptureInfo() gopacket.CaptureInfo {
	return gopacket.CaptureInfo{Timestamp: c.at}
}
func (c timedReassemblyContext) ReassemblyObservationTime() (time.Time, bool) { return c.at, c.known }

func TestReassemblyObservationAvailabilityIsIndependentOfZeroAndWallTime(t *testing.T) {
	factory := &testReassemblyFactory{}
	engine := NewReassemblyEngine(factory, ReassemblyConfig{IdleTimeout: time.Minute})
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	require.NoError(t, engine.AssembleWithContext(serializedTCPEnvelope(t, time.Time{}, 1, SourcePCAPReplay), timedReassemblyContext{}))
	require.True(t, engine.captureTimeAging)
	require.False(t, engine.captureTimeKnown)
	engine.flushOlder()
	require.Zero(t, factory.completed.Load(), "paused unknown replay must never age from wall time")
	at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(t, engine.AssembleWithContext(serializedTCPEnvelope(t, at, 2, SourcePCAPReplay), timedReassemblyContext{at: at, known: true}))
	require.True(t, engine.captureTimeKnown)
	require.Equal(t, at, engine.latestCaptureTime, "a synthetic zero cannot supersede the first known earlier date")
	later := at.Add(time.Minute)
	require.NoError(t, engine.AssembleWithContext(serializedTCPEnvelope(t, later, 3, SourcePCAPReplay), timedReassemblyContext{at: later, known: true}))
	require.EqualValues(t, 1, factory.completed.Load(), "known replay streams expire at their configured inclusive deadline")
}

func TestReassemblyLegacyReplayZeroRemainsKnown(t *testing.T) {
	engine := NewReassemblyEngine(&testReassemblyFactory{}, DefaultReassemblyConfig())
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	require.NoError(t, engine.Assemble(serializedTCPEnvelope(t, time.Time{}, 1, SourcePCAPReplay)))
	require.True(t, engine.captureTimeKnown)
	require.True(t, engine.latestCaptureTime.IsZero())
}

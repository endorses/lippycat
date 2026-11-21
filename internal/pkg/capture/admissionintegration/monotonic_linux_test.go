//go:build linux

package admissionintegration

import (
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/admissiontelemetry"
	"github.com/endorses/lippycat/internal/pkg/capture/ebpfadmission"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func failingSessionClock() *sessionClock {
	return newSessionClockWithReader(func(int32, *unix.Timespec) error { return errors.New("synthetic clock failure") })
}
func TestMonotonicFailureIsCountedAndCannotSupplyEvidence(t *testing.T) {
	c := failingSessionClock()
	c.errors.Store(math.MaxUint64 - 1)
	require.Zero(t, c.now())
	epoch, count, saturated := c.snapshot()
	require.NotEmpty(t, epoch)
	require.Equal(t, uint64(math.MaxUint64), count)
	require.False(t, saturated)
	for range 3 {
		require.Zero(t, c.now())
	}
	_, count, saturated = c.snapshot()
	require.Equal(t, uint64(math.MaxUint64), count)
	require.True(t, saturated)
	require.Zero(t, c.at(time.Now()))
	good := newSessionClockWithReader(func(clock int32, ts *unix.Timespec) error {
		require.Equal(t, int32(unix.CLOCK_MONOTONIC), clock)
		ts.Sec = 1
		ts.Nsec = 2
		return nil
	})
	require.Equal(t, uint64(1000000002), good.now())
	require.Positive(t, good.at(time.Now().Add(-time.Millisecond)))
	require.Zero(t, good.at(time.Now().Add(time.Hour)))
	require.Zero(t, good.at(time.Now().Add(-time.Hour)))
	_, count, saturated = good.snapshot()
	require.Zero(t, count)
	require.False(t, saturated)
	require.NotEqual(t, epoch, good.epoch)
}

func TestSessionClockHooksAndReaderFailuresRemainIsolated(t *testing.T) {
	s := evidenceCounterSession(t, 2)
	good := evidenceCounterSession(t, 2)
	s.telemetry.clock = failingSessionClock()
	s.telemetry.clock.errors.Store(math.MaxUint64)
	owner := mediaadmission.OwnerID{Session: 1, Generation: 1}
	at := time.Now()
	s.RecordSelection(owner, 0, true, true, at) // one conversion
	s.RecordSelectionLifetime(owner, 0, at, at) // two conversions
	s.RecordObservedPacket(0, []byte{1, 2, 3, 4})
	s.RecordAttributedPacket(owner, 0, []byte{1, 2, 3, 4})
	s.RecordAttributionUnavailable()
	s.RecordFinalized(owner)
	s.telemetry.handleEvidenceReadError(errors.New("reader failure"))
	s.telemetry.handleEvidenceRecord(evidenceDecision(t, 1), 2)
	s.maintainTelemetry()
	snap := s.Status()
	require.Equal(t, uint64(math.MaxUint64), snap.Evidence.ClockReadErrors)
	require.True(t, snap.Evidence.ClockCountersSaturated)
	require.NotEmpty(t, snap.Evidence.ClockCounterEpoch)
	require.True(t, snap.Evidence.Incomplete)
	wire := admissiontelemetry.ToProto(snap)
	require.Equal(t, snap.Evidence.ClockCounterEpoch, wire.ClockCounters.CounterEpoch)
	require.True(t, wire.ClockCounters.CountersSaturated)
	require.Equal(t, uint64(math.MaxUint64), wire.EvidenceClockReadErrors)
	require.False(t, wire.EvidenceCounters.CountersSaturated)
	require.Zero(t, wire.EvidenceKernelLost)
	require.NotEqual(t, wire.ClockCounters.CounterEpoch, wire.EvidenceCounters.CounterEpoch)
	require.Zero(t, snap.Shadow.Admitted)
	require.Zero(t, snap.Shadow.RejectedAfterPublication)
	require.Zero(t, good.Status().Evidence.ClockReadErrors)
	require.False(t, good.Status().Evidence.ClockCountersSaturated)
	require.NotEqual(t, snap.Evidence.ClockCounterEpoch, good.Status().Evidence.ClockCounterEpoch)
	require.NoError(t, s.closeTelemetry())
	require.Equal(t, snap.Evidence, s.Status().Evidence)
}

func TestSessionClockConcurrentOwnersAndPassiveAvailability(t *testing.T) {
	cfg := mediaadmission.DefaultConfig()
	cfg.Enabled = true
	enforce := &Session{Config: cfg}
	require.NoError(t, enforce.initTelemetry(t.Context(), &ebpfadmission.Backend{}))
	require.NotEmpty(t, enforce.Status().Evidence.ClockCounterEpoch)
	require.Empty(t, enforce.Status().Evidence.CounterEpoch)
	require.NoError(t, enforce.closeTelemetry())
	require.NotEmpty(t, enforce.Status().Evidence.ClockCounterEpoch)
	require.Empty(t, (*Session)(nil).Status().Evidence.ClockCounterEpoch)
	literal := &Session{telemetry: &sessionTelemetry{}}
	require.Empty(t, literal.Status().Evidence.ClockCounterEpoch)
	var absent *sessionClock
	require.Zero(t, absent.now())
	require.Zero(t, absent.at(time.Now()))
	epoch, count, saturated := (&sessionClock{}).snapshot()
	require.Empty(t, epoch)
	require.Zero(t, count)
	require.False(t, saturated)
	clocks := []*sessionClock{failingSessionClock(), failingSessionClock()}
	var wg sync.WaitGroup
	for i, c := range clocks {
		wg.Go(func() {
			for range (i + 1) * 100 {
				c.now()
			}
		})
	}
	wg.Wait()
	for i, c := range clocks {
		_, count, saturated := c.snapshot()
		require.EqualValues(t, (i+1)*100, count)
		require.False(t, saturated)
	}
	require.NotEqual(t, clocks[0].epoch, clocks[1].epoch)
}

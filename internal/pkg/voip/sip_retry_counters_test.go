package voip

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
)

func TestSIPRetryCounterActualRecoveryAndRejectedOldGeneration(t *testing.T) {
	ca := NewCallAggregator()
	now := time.Unix(1000, 0)
	ca.SetClock(func() time.Time { return now })
	epoch := ca.RetryTelemetry().CounterEpoch
	const id = "retry-counter-call"
	ca.ProcessPacket(transactionPacket(id, "INVITE", "INVITE", 0, 1, "first", now), "source")
	ca.ProcessPacket(transactionPacket(id, "RESPONSE", "INVITE", 503, 1, "first", now), "source")
	failed, ok := ca.GetCall(id)
	require.True(t, ok)
	require.Equal(t, CallStateFailed, failed.State)
	require.False(t, ca.AcceptSIP(transactionPacket(id, "RESPONSE", "INVITE", 200, 1, "first", now).Metadata.Sip))
	now = now.Add(time.Minute)
	retry := transactionPacket(id, "INVITE", "INVITE", 0, 2, "second", now)
	require.True(t, ca.AcceptSIP(retry.Metadata.Sip))
	ca.ProcessPacket(retry, "source")
	ca.ProcessPacket(retry, "source") // Retransmission cannot create another retry.
	trying, ok := ca.GetCall(id)
	require.True(t, ok)
	require.Greater(t, trying.AttemptVersion, failed.AttemptVersion)
	answer := transactionPacket(id, "RESPONSE", "INVITE", 200, 2, "second", now)
	answer.Metadata.Sip.MediaPorts = []uint32{18000}
	require.True(t, ca.AcceptSIP(answer.Metadata.Sip))
	ca.ProcessPacket(answer, "source")
	ca.ProcessPacket(answer, "source")
	recovered, ok := ca.GetCall(id)
	require.True(t, ok)
	require.Equal(t, CallStateActive, recovered.State)
	s := ca.RetryTelemetry()
	require.EqualValues(t, 1, s.RetriesSeen)
	require.EqualValues(t, 1, s.RecoveredCalls)
	require.EqualValues(t, 1, s.RejectedAttempts)
	ca.ResetCall(id)
	require.Equal(t, s, ca.RetryTelemetry(), "ordinary removal/reset retains the diagnostic lifetime")
	ca.ProcessPacket(transactionPacket(id, "INVITE", "INVITE", 0, 3, "third", now), "source")
	require.False(t, ca.AcceptSIP(answer.Metadata.Sip), "old transaction remains inadmissible")
	media := &data.CapturedPacket{Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: id}, Rtp: &data.RTPMetadata{Ssrc: 1}, SrcPort: 18000}}
	require.False(t, ca.AcceptRTP(media), "retired media port remains inadmissible")
	final := ca.RetryTelemetry()
	require.Equal(t, epoch, final.CounterEpoch)
	require.EqualValues(t, 2, final.RejectedAttempts)
	require.EqualValues(t, 1, final.RejectedMedia)
	require.False(t, final.CountersSaturated)
	require.Zero(t, final.WindowExpiries)
}

func TestSIPRetryCounterExactDeadlineAndFinalizationNotification(t *testing.T) {
	ca := NewCallAggregator()
	now := time.Unix(1000, 0)
	ca.SetClock(func() time.Time { return now })
	ca.SetRetryWindow(time.Minute)
	const id = "expiry-counter-call"
	ca.ProcessPacket(transactionPacket(id, "INVITE", "INVITE", 0, 1, "first", now), "source")
	ca.ProcessPacket(transactionPacket(id, "RESPONSE", "INVITE", 503, 1, "first", now), "source")
	call, ok := ca.GetCall(id)
	require.True(t, ok)
	require.Equal(t, now.Add(time.Minute), call.RetryDeadline)
	retry := transactionPacket(id, "INVITE", "INVITE", 0, 2, "second", now)
	now = call.RetryDeadline.Add(-time.Nanosecond)
	require.True(t, ca.AcceptSIP(retry.Metadata.Sip))
	require.Zero(t, ca.RetryTelemetry().RejectedAttempts)
	now = call.RetryDeadline
	require.False(t, ca.AcceptSIP(retry.Metadata.Sip), "exact deadline remains expired")
	require.Zero(t, ca.RetryTelemetry().WindowExpiries, "refusal is not a finalization notification")
	ca.MarkFinalized(id)
	ca.RecordRetryExpiry() // Existing completion owner supplies this after successful finalization.
	s := ca.RetryTelemetry()
	require.EqualValues(t, 1, s.RejectedAttempts)
	require.EqualValues(t, 1, s.WindowExpiries)
	require.Zero(t, s.RetriesSeen)
	require.Zero(t, s.RecoveredCalls)
	require.True(t, ca.WasFinalized(id))
	ca.ResetCall(id)
	require.Equal(t, s, ca.RetryTelemetry())
}

func TestSIPRetryCounterEachBoundaryAndStickyZero(t *testing.T) {
	for _, tc := range []struct {
		name    string
		counter func(*CallAggregator) *atomic.Uint64
		value   func(SIPRetryTelemetry) uint64
	}{
		{"retries", func(ca *CallAggregator) *atomic.Uint64 { return &ca.retriesSeen }, func(s SIPRetryTelemetry) uint64 { return s.RetriesSeen }},
		{"recovered", func(ca *CallAggregator) *atomic.Uint64 { return &ca.recoveredCalls }, func(s SIPRetryTelemetry) uint64 { return s.RecoveredCalls }},
		{"expiry", func(ca *CallAggregator) *atomic.Uint64 { return &ca.retryExpiries }, func(s SIPRetryTelemetry) uint64 { return s.WindowExpiries }},
		{"rejected attempts", func(ca *CallAggregator) *atomic.Uint64 { return &ca.rejectedAttempts }, func(s SIPRetryTelemetry) uint64 { return s.RejectedAttempts }},
		{"rejected media", func(ca *CallAggregator) *atomic.Uint64 { return &ca.rejectedMedia }, func(s SIPRetryTelemetry) uint64 { return s.RejectedMedia }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca := NewCallAggregator()
			epoch := ca.RetryTelemetry().CounterEpoch
			ca.addRetryCounter(tc.counter(ca), math.MaxUint64)
			exact := ca.RetryTelemetry()
			require.Equal(t, uint64(math.MaxUint64), tc.value(exact))
			require.False(t, exact.CountersSaturated)
			ca.addRetryCounter(tc.counter(ca), 0)
			require.Equal(t, exact, ca.RetryTelemetry())
			ca.addRetryCounter(tc.counter(ca), 1)
			ca.addRetryCounter(tc.counter(ca), 0)
			overflow := ca.RetryTelemetry()
			require.Equal(t, uint64(math.MaxUint64), tc.value(overflow))
			require.True(t, overflow.CountersSaturated)
			require.Equal(t, epoch, overflow.CounterEpoch)
			overflow.CounterEpoch = "mutated"
			require.Equal(t, epoch, ca.RetryTelemetry().CounterEpoch)
		})
	}
}

func TestSIPRetryCounterConcurrentSnapshotsDoNotAcquireCallLock(t *testing.T) {
	ca := NewCallAggregator()
	ca.mu.Lock()
	snapshot := make(chan SIPRetryTelemetry, 1)
	go func() { snapshot <- ca.RetryTelemetry() }()
	select {
	case s := <-snapshot:
		require.NotEmpty(t, s.CounterEpoch)
	case <-time.After(time.Second):
		ca.mu.Unlock()
		t.Fatal("diagnostic snapshot waits for call state lock")
	}
	ca.mu.Unlock()
	ca.retriesSeen.Store(math.MaxUint64 - 4)
	ca.recoveredCalls.Store(math.MaxUint64 - 4)
	ca.retryExpiries.Store(math.MaxUint64 - 4)
	ca.rejectedAttempts.Store(math.MaxUint64 - 4)
	ca.rejectedMedia.Store(math.MaxUint64 - 4)
	var completed atomic.Bool
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for i := range 100 {
				for _, counter := range []*atomic.Uint64{&ca.retriesSeen, &ca.recoveredCalls, &ca.retryExpiries, &ca.rejectedAttempts, &ca.rejectedMedia} {
					ca.addRetryCounter(counter, 1)
				}
				if i >= 5 {
					completed.Store(true)
				}
			}
		})
	}
	for range 1000 {
		done := completed.Load()
		s := ca.RetryTelemetry()
		if done {
			require.True(t, s.CountersSaturated)
			require.Equal(t, uint64(math.MaxUint64), s.RetriesSeen)
			require.Equal(t, uint64(math.MaxUint64), s.RecoveredCalls)
			require.Equal(t, uint64(math.MaxUint64), s.WindowExpiries)
			require.Equal(t, uint64(math.MaxUint64), s.RejectedAttempts)
			require.Equal(t, uint64(math.MaxUint64), s.RejectedMedia)
		}
	}
	wg.Wait()
}

func TestSIPRetryCounterNilLiteralAndFreshOwners(t *testing.T) {
	var absent *CallAggregator
	require.Equal(t, SIPRetryTelemetry{}, absent.RetryTelemetry())
	require.NotPanics(t, absent.RecordRetryExpiry)
	var literal CallAggregator
	require.Equal(t, SIPRetryTelemetry{}, literal.RetryTelemetry())
	literal.RecordRetryExpiry()
	require.Empty(t, literal.RetryTelemetry().CounterEpoch)
	require.EqualValues(t, 1, literal.RetryTelemetry().WindowExpiries)
	first, second := NewCallAggregator(), NewCallAggregatorWithCapacity(1)
	require.NotEmpty(t, first.RetryTelemetry().CounterEpoch)
	require.NotEqual(t, first.RetryTelemetry().CounterEpoch, second.RetryTelemetry().CounterEpoch)
	require.Zero(t, second.RetryTelemetry().WindowExpiries)
}

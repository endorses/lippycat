//go:build (processor || tap || all) && li

package processor

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type radiusCounterAllocator struct {
	err           error
	calls, closes int
}

func (a *radiusCounterAllocator) Allocate(*radius.Observation) (uint64, error) {
	a.calls++
	return 1, a.err
}
func (a *radiusCounterAllocator) Close() error { a.closes++; return nil }

func radiusCounterSnapshot(p *Processor) radiusDeliveryStats {
	p.radiusLIMu.Lock()
	defer p.radiusLIMu.Unlock()
	return p.radiusLIStats
}

func TestRADIUSCountersActualCallbackBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		field func(*radiusDeliveryStats) *uint64
	}{
		{"stale generation", func(s *radiusDeliveryStats) *uint64 { return &s.StaleGeneration }},
		{"allocation errors", func(s *radiusDeliveryStats) *uint64 { return &s.AllocationErrors }},
		{"encoding errors", func(s *radiusDeliveryStats) *uint64 { return &s.EncodingErrors }},
		{"encoded", func(s *radiusDeliveryStats) *uint64 { return &s.Encoded }},
		{"queue accepted", func(s *radiusDeliveryStats) *uint64 { return &s.QueueAccepted }},
		{"queue errors", func(s *radiusDeliveryStats) *uint64 { return &s.QueueErrors }},
		{"skipped", func(s *radiusDeliveryStats) *uint64 { return &s.Skipped }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, task, _ := radiusPOIProcessor(t, 16)
			_, observations := radiusPOIBatch(t, p, task)
			observation := observations[0]
			candidate := *task
			oldEncoder := liRADIUSEncoder
			t.Cleanup(func() { liRADIUSEncoder = oldEncoder })
			switch tc.name {
			case "stale generation":
				candidate.ActivationGeneration++
				p.radiusLIAllocator = &radiusForbiddenAllocator{t: t}
			case "allocation errors":
				p.radiusLIAllocator = &radiusCounterAllocator{err: errors.New("synthetic allocation failure")}
			case "encoding errors":
				sequencer := x2x3.NewSequencer(1)
				_, err := sequencer.Next(x2x3.SequenceContext{PDUType: x2x3.PDUTypeX2, XID: uuid.New(), CorrelationID: 1})
				require.NoError(t, err)
				liRADIUSEncoder = x2x3.NewRADIUSEncoder(sequencer, "", "counter", "counter")
			case "queue errors":
				liDeliveryClient.Stop() // Actual enqueue refusal, without stopping the callback's owner.
			case "skipped":
				liRADIUSEncoder = nil
				p.radiusLIAllocator = &radiusForbiddenAllocator{t: t}
			}
			beforeGlobal := p.getLIEncodingStats()
			p.radiusLIMu.Lock()
			*tc.field(&p.radiusLIStats) = math.MaxUint64 - 1
			p.radiusLIStats.addCounter(tc.field(&p.radiusLIStats), 0)
			epoch := p.radiusLIStats.CounterEpoch
			p.radiusLIMu.Unlock()
			require.NotEmpty(t, epoch, "actual Processor constructor must own the lifetime")
			for n := 1; n <= 2; n++ {
				p.deliverLIRADIUS(&candidate, observation)
				snapshot := radiusCounterSnapshot(p)
				require.Equal(t, uint64(math.MaxUint64), *tc.field(&snapshot))
				require.Equal(t, n == 2, snapshot.CountersSaturated)
				require.Equal(t, epoch, snapshot.CounterEpoch)
				p.radiusLIMu.Lock()
				p.radiusLIStats.addCounter(tc.field(&p.radiusLIStats), 0)
				p.radiusLIMu.Unlock()
				require.Equal(t, snapshot, radiusCounterSnapshot(p))
			}
			afterGlobal := p.getLIEncodingStats()
			require.Equal(t, beforeGlobal.CounterEpoch, afterGlobal.CounterEpoch, "private callback ownership cannot replace process encoding lifetime")
			switch tc.name {
			case "allocation errors", "encoding errors", "queue errors":
				require.Equal(t, beforeGlobal.X2Errors+2, afterGlobal.X2Errors, "existing overlapping process accounting remains functional")
			case "encoded", "queue accepted":
				require.Equal(t, beforeGlobal.X2Encoded+2, afterGlobal.X2Encoded)
			case "skipped":
				require.Equal(t, beforeGlobal.NoEncoder+2, afterGlobal.NoEncoder)
			}
		})
	}
}

func TestRADIUSCountersLifetimeAllocatorReplacementAndShutdown(t *testing.T) {
	p, task, _ := radiusPOIProcessor(t, 16)
	_, observations := radiusPOIBatch(t, p, task)
	failed := &radiusCounterAllocator{err: errors.New("synthetic allocation failure")}
	p.radiusLIAllocator = failed
	p.radiusLIMu.Lock()
	p.radiusLIStats.AllocationErrors = math.MaxUint64
	epoch := p.radiusLIStats.CounterEpoch
	reportAt := time.Now()
	p.radiusLILastReport = reportAt
	p.radiusLIMu.Unlock()
	p.deliverLIRADIUS(task, observations[0])
	require.Equal(t, 1, failed.calls)
	require.True(t, radiusCounterSnapshot(p).CountersSaturated)
	require.Equal(t, reportAt, p.radiusLILastReport, "counter changes do not renew or bypass the report interval")
	require.NoError(t, failed.Close())
	healthy := &radiusCounterAllocator{}
	p.radiusLIAllocator = healthy
	p.deliverLIRADIUS(task, observations[0])
	beforeClose := radiusCounterSnapshot(p)
	require.Equal(t, epoch, beforeClose.CounterEpoch)
	require.Equal(t, uint64(math.MaxUint64), beforeClose.AllocationErrors)
	require.EqualValues(t, 1, beforeClose.Encoded)
	require.EqualValues(t, 1, beforeClose.QueueAccepted, "saturated diagnostics cannot prevent a valid callback")
	require.Equal(t, 1, healthy.calls)
	p.closeLIRADIUS()
	require.Equal(t, 1, healthy.closes)
	require.Nil(t, p.radiusLIAllocator)
	require.True(t, p.radiusLIStopped)
	require.Equal(t, beforeClose, radiusCounterSnapshot(p))
	p.deliverLIRADIUS(task, observations[0])
	afterClose := radiusCounterSnapshot(p)
	require.Equal(t, epoch, afterClose.CounterEpoch)
	require.True(t, afterClose.CountersSaturated)
	require.EqualValues(t, 1, afterClose.Skipped)
	require.Equal(t, 1, healthy.calls, "retired callback cannot reopen or reuse its allocator")
	require.NoError(t, p.Shutdown())
	replacement, err := newTestProcessor(t, Config{ProcessorID: "radius-replacement", ListenAddr: "127.0.0.1:0", MaxHunters: 1, LIEnabled: true})
	require.NoError(t, err)
	replacementStats := radiusCounterSnapshot(replacement)
	require.NotEmpty(t, replacementStats.CounterEpoch)
	require.NotEqual(t, epoch, replacementStats.CounterEpoch)
	require.Zero(t, replacementStats.AllocationErrors)
	require.False(t, replacementStats.CountersSaturated)
	require.Equal(t, afterClose, radiusCounterSnapshot(p))
}

type radiusCounterLogBuffer struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (b *radiusCounterLogBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.Write(data)
}
func (b *radiusCounterLogBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.data.Bytes()...)
}

func TestRADIUSCountersLogsAndPassiveLiteralAvailability(t *testing.T) {
	p, _, _ := radiusPOIProcessor(t, 16)
	p.radiusLIMu.Lock()
	p.radiusLIStats.addCounter(&p.radiusLIStats.QueueAccepted, math.MaxUint64)
	p.radiusLIStats.addCounter(&p.radiusLIStats.QueueAccepted, 1)
	baseline := p.radiusLIStats
	p.radiusLIMu.Unlock()
	var buffer radiusCounterLogBuffer
	wasDisabled := logger.IsDisabled()
	logger.UseFile(&buffer)
	t.Cleanup(func() {
		if wasDisabled {
			logger.Disable()
		} else {
			logger.UseStderr()
		}
	})
	p.radiusLIMu.Lock()
	p.logRADIUSDeliveryStats()
	p.radiusLIMu.Unlock()
	p.closeLIRADIUS()
	literal := &Processor{}
	literal.radiusLIMu.Lock()
	literal.logRADIUSDeliveryStats()
	literal.radiusLIMu.Unlock()
	require.Equal(t, radiusDeliveryStats{}, literal.radiusLIStats)
	require.Equal(t, radiusDeliveryStats{}, newRadiusDeliveryStats(false))
	var reports []map[string]json.RawMessage
	for _, line := range bytes.Split(bytes.TrimSpace(buffer.Bytes()), []byte{'\n'}) {
		var value map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(line, &value))
		if string(value["msg"]) == `"RADIUS X2 counters"` {
			reports = append(reports, value)
		}
	}
	require.Len(t, reports, 3)
	for _, report := range reports[:2] {
		require.JSONEq(t, `1`, string(report["counter_version"]))
		require.JSONEq(t, `true`, string(report["counters_saturated"]))
		var epoch string
		require.NoError(t, json.Unmarshal(report["counter_epoch"], &epoch))
		require.Equal(t, baseline.CounterEpoch, epoch)
		require.Equal(t, `18446744073709551615`, string(report["queue_accepted"]))
	}
	require.JSONEq(t, `0`, string(reports[2]["counter_version"]))
	require.JSONEq(t, `""`, string(reports[2]["counter_epoch"]))
	require.Equal(t, baseline, radiusCounterSnapshot(p))
}

func TestRADIUSCountersConcurrentActualRefusalsAndSnapshots(t *testing.T) {
	p, task, _ := radiusPOIProcessor(t, 16)
	_, observations := radiusPOIBatch(t, p, task)
	oldEncoder := liRADIUSEncoder
	liRADIUSEncoder = nil
	t.Cleanup(func() { liRADIUSEncoder = oldEncoder })
	forbidden := &radiusForbiddenAllocator{t: t}
	p.radiusLIAllocator = forbidden
	p.radiusLIMu.Lock()
	p.radiusLIStats.Skipped = math.MaxUint64
	epoch := p.radiusLIStats.CounterEpoch
	p.radiusLIMu.Unlock()
	p.deliverLIRADIUS(task, observations[0])
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			for range 50 {
				p.deliverLIRADIUS(task, observations[0])
				snapshot := radiusCounterSnapshot(p)
				if snapshot.Skipped != math.MaxUint64 || !snapshot.CountersSaturated || snapshot.CounterEpoch != epoch || snapshot.Encoded != 0 || snapshot.QueueAccepted != 0 {
					t.Error("incoherent callback diagnostic snapshot")
				}
			}
		})
	}
	workers.Wait()
	require.Same(t, forbidden, p.radiusLIAllocator)
}

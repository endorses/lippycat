package eventanalysis

import (
	"context"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

func TestRetentionCountersSaturateWithoutChangingEnforcement(t *testing.T) {
	for _, kind := range []string{"workspace", "buffer", "metadata", "pages", "decode"} {
		t.Run(kind, func(t *testing.T) {
			var observed []bool
			budget := newAnalysisRetentionBudget(8, func(saturated bool) { observed = append(observed, saturated) })
			epoch := budget.snapshot().CounterEpoch
			require.NotEmpty(t, epoch)
			budget.stats.Rejected = math.MaxUint64 - 1
			category := map[string]*uint64{"workspace": &budget.stats.WorkspaceRejected, "buffer": &budget.stats.BufferRejected, "metadata": &budget.stats.MetadataRejected, "pages": &budget.stats.PagesRejected, "decode": &budget.stats.DecodeRejected}[kind]
			*category = math.MaxUint64 - 1
			require.True(t, budget.reserve(8, kind))
			require.False(t, budget.reserve(1, kind))
			exact := budget.snapshot()
			require.EqualValues(t, uint64(math.MaxUint64), exact.Rejected)
			require.EqualValues(t, uint64(math.MaxUint64), *category)
			require.False(t, exact.CountersSaturated)
			require.EqualValues(t, 8, exact.Used)
			budget.release(8)
			require.False(t, budget.reserve(9, kind))
			final := budget.snapshot()
			require.EqualValues(t, uint64(math.MaxUint64), final.Rejected)
			require.EqualValues(t, uint64(math.MaxUint64), *category)
			require.True(t, final.CountersSaturated)
			require.Equal(t, []bool{false, true}, observed, "each actual refusal has an outcome even after diagnostics saturate")
			require.Equal(t, epoch, final.CounterEpoch)
			require.Zero(t, final.Used)
			require.EqualValues(t, 8, final.Peak)
			require.EqualValues(t, 8, final.Limit)
			require.Equal(t, final, budget.snapshot(), "snapshots do not publish refusal callbacks")
			require.True(t, budget.reserve(8, kind), "saturated diagnostics cannot deny a valid reservation")
			budget.release(8)
			require.NotEqual(t, epoch, newAnalysisRetentionBudget(8, nil).snapshot().CounterEpoch)
		})
	}
	var unlimited *analysisRetentionBudget
	require.True(t, unlimited.reserve(math.MaxUint64, "buffer"))
	require.False(t, unlimited.reject("metadata"))
	require.Equal(t, AnalysisRetentionStats{}, unlimited.snapshot())
}

func retentionOutcomeDatagram(t *testing.T, port uint16, id uint16) capture.PacketInfo {
	t.Helper()
	info, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 41000, port, canonicalDNSPayload(t, id, "query.test", false), time.Unix(100, 0))
	require.NoError(t, err)
	return info
}

func TestRetentionOutcomeMultipleAttemptsAndConcurrentIsolation(t *testing.T) {
	payload := canonicalDNSPayload(t, 7, "query.test", false)
	reservation, err := DNSDecodingReservation(payload)
	require.NoError(t, err)
	r, _, _ := dnsRetentionRuntime(t, reservation-1, true, nil)
	// Both inventory proof and semantic DNS decoding have independent refusal
	// opportunities for one input. Preserve their existing attempt units.
	r.cfg.Policy.Inventory.Enabled = true
	var callbacks atomic.Uint64
	r.cfg.OnRetentionCountersSaturated = func() {
		callbacks.Add(1)
		require.True(t, r.stats.RetentionCountersSaturated)
		require.Nil(t, r.activeObservationOutcome, "operation outcome must detach before notifying the parent")
		require.True(t, r.dnsRetention.mu.TryLock(), "parent notification runs after the ledger releases its lock")
		r.dnsRetention.mu.Unlock()
	}
	source := Source{NodeID: "node"}
	outcome, err := r.ObservePacketWithOutcome(source, retentionOutcomeDatagram(t, 18053, 7))
	require.NoError(t, err)
	require.Equal(t, ObservationOutcome{RetentionRefusals: 2}, outcome)
	require.EqualValues(t, 2, r.DNSRetentionStats().Rejected)
	require.Zero(t, callbacks.Load())
	r.dnsRetention.stats.Rejected, r.dnsRetention.stats.DecodeRejected = math.MaxUint64, math.MaxUint64
	type result struct {
		index   int
		outcome ObservationOutcome
		err     error
	}
	results := make(chan result, 32)
	var workers sync.WaitGroup
	for i := range 32 {
		port := uint16(18053)
		if i%2 != 0 {
			port = 19000
		}
		info := retentionOutcomeDatagram(t, port, uint16(i+10))
		workers.Go(func() {
			got, err := r.ObservePacketWithOutcome(source, info)
			results <- result{index: i, outcome: got, err: err}
			_ = r.Stats()
		})
	}
	workers.Wait()
	close(results)
	for result := range results {
		require.NoError(t, result.err)
		want := uint64(0)
		if result.index%2 == 0 {
			want = 2
		}
		require.Equal(t, ObservationOutcome{RetentionRefusals: want}, result.outcome, "input %d cannot borrow another call's refusals", result.index)
	}
	require.EqualValues(t, 1, callbacks.Load())
	require.Nil(t, r.activeObservationOutcome)
	require.EqualValues(t, uint64(math.MaxUint64), r.DNSRetentionStats().Rejected)
	require.True(t, r.DNSRetentionStats().CountersSaturated)
	require.True(t, r.Stats().RetentionCountersSaturated)
	require.False(t, r.Stats().OwnedCountersSaturated, "retention saturation has its own population")
	require.Zero(t, r.Stats().Invalid)
	require.Zero(t, r.Stats().Dropped)
	require.Zero(t, r.DNSRetentionStats().Used)
	_, err = r.ObservePacketWithOutcome(source, capture.PacketInfo{})
	require.Error(t, err)
	require.Nil(t, r.activeObservationOutcome, "error exits detach their operation-local outcome")
	epoch := r.DNSRetentionStats().CounterEpoch
	r.EOF()
	require.NoError(t, r.Reset())
	r.Close()
	require.Equal(t, epoch, r.DNSRetentionStats().CounterEpoch)
	require.True(t, r.DNSRetentionStats().CountersSaturated)
	require.True(t, r.Stats().RetentionCountersSaturated)
	require.EqualValues(t, 1, callbacks.Load(), "snapshot/reset/EOF/close cannot repeat notification")
	outcome, err = r.ObservePacketWithOutcome(source, retentionOutcomeDatagram(t, 18053, 9))
	require.Error(t, err)
	require.Equal(t, ObservationOutcome{}, outcome)
	require.Nil(t, r.activeObservationOutcome)
}

func TestRetentionOutcomeLocalCountSaturatesAsExplicitLowerBound(t *testing.T) {
	r, d, _ := testRuntime(t, 16)
	defer func() { r.Close(); require.NoError(t, d.Close(context.Background())) }()
	// A single real call cannot practically execute 2^64 refusals. Seed only
	// its accumulator and exercise real ledger refusal events at the boundary.
	r.mu.Lock()
	outcome := ObservationOutcome{RetentionRefusals: math.MaxUint64 - 1}
	r.activeObservationOutcome = &outcome
	require.False(t, r.reassemblyRetention.reject("metadata"))
	require.EqualValues(t, uint64(math.MaxUint64), outcome.RetentionRefusals)
	require.False(t, outcome.RetentionRefusalsSaturated)
	require.False(t, r.reassemblyRetention.reject("workspace"))
	require.EqualValues(t, uint64(math.MaxUint64), outcome.RetentionRefusals)
	require.True(t, outcome.RetentionRefusalsSaturated)
	r.activeObservationOutcome = nil
	r.mu.Unlock()
	require.EqualValues(t, 2, r.ReassemblyRetentionStats().Rejected)
}

func TestDNSRetentionOutcomeClassifiesSaturatedRefusalAndMalformedFrames(t *testing.T) {
	r, d, sink := dnsRetentionRuntime(t, dnsRetentionLimit(t), false, nil)
	source := Source{NodeID: "dns"}
	at := time.Unix(100, 0)
	payload := canonicalDNSPayload(t, 7, "query.test", false)
	frame := canonicalDNSFrame(payload)
	sequence := uint32(101)
	observe := func(flags string, data []byte) ObservationOutcome {
		t.Helper()
		seq := sequence
		if flags == "S" {
			seq = 100
		}
		info := inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, seq, 0, flags, string(data), at, 18053)
		outcome, err := r.ObservePacketWithOutcome(source, info)
		require.NoError(t, err)
		sequence += uint32(len(data))
		return outcome
	}
	require.Equal(t, ObservationOutcome{}, observe("S", nil))
	require.Equal(t, ObservationOutcome{}, observe("A", frame), "warm reusable framing capacity with a complete valid query")
	reservation, err := DNSDecodingReservation(payload)
	require.NoError(t, err)
	before := r.DNSRetentionStats()
	temporary := sourceContextReservation(source, "dns") + uint64(len(events.CaptureScopeFull))
	require.Greater(t, before.Limit-before.Used, temporary+reservation)
	held := before.Limit - before.Used - temporary - reservation + 1
	require.True(t, r.dnsRetention.reserve(held, "workspace"))
	r.dnsRetention.stats.Rejected, r.dnsRetention.stats.DecodeRejected = math.MaxUint64, math.MaxUint64
	require.Equal(t, ObservationOutcome{RetentionRefusals: 1}, observe("A", frame))
	require.Zero(t, r.Stats().Invalid, "actual decode refusal must not become malformed merely because diagnostics stopped changing")
	require.True(t, r.Stats().RetentionCountersSaturated)
	r.dnsRetention.release(held)
	require.Equal(t, before.Used, r.DNSRetentionStats().Used)
	bad := canonicalDNSFrame(payload[:len(payload)-1])
	require.Equal(t, ObservationOutcome{}, observe("A", bad))
	require.EqualValues(t, 1, r.Stats().Invalid, "a separately malformed frame still reports invalid input with saturated diagnostics")
	require.Equal(t, ObservationOutcome{}, observe("A", frame))
	dns, _ := dnsReassemblyOutput(t, d, sink)
	require.Len(t, dns, 2, "the refused and malformed frames neither publish nor prevent the later complete query")
	r.EOF()
	require.Zero(t, r.DNSRetentionStats().Used)
}

func TestRetentionSaturationExactMaximumDoesNotNotify(t *testing.T) {
	payload := canonicalDNSPayload(t, 7, "query.test", false)
	reservation, err := DNSDecodingReservation(payload)
	require.NoError(t, err)
	r, _, _ := dnsRetentionRuntime(t, reservation-1, true, nil)
	r.dnsRetention.stats.Rejected, r.dnsRetention.stats.DecodeRejected = math.MaxUint64-1, math.MaxUint64-1
	var calls int
	r.cfg.OnRetentionCountersSaturated = func() { calls++ }
	for i := range 2 {
		outcome, err := r.ObservePacketWithOutcome(Source{NodeID: "dns"}, retentionOutcomeDatagram(t, 18053, uint16(i+1)))
		require.NoError(t, err)
		require.Equal(t, ObservationOutcome{RetentionRefusals: 1}, outcome)
		require.Equal(t, i == 1, r.DNSRetentionStats().CountersSaturated, fmt.Sprint(i))
		require.Equal(t, i, calls)
	}
}

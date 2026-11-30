package dhcp

import (
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/stretchr/testify/require"
)

func TestClockDomainsSeparateDHCPAssociationAndIdleExpiry(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Timeout = time.Minute
	tkr := tracker(t, cfg)
	replay := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	live := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	first := tkr.ObserveDomain(clockdomain.Replay, "same-scope", replay, message(t, 1))
	require.Equal(t, AssociationRequest, first.Status)
	require.Equal(t, AssociationMissing, tkr.ObserveDomain(clockdomain.Live, "same-scope", live, message(t, 2)).Status)
	second := tkr.ObserveDomain(clockdomain.Live, "same-scope", live, message(t, 1))
	require.Equal(t, AssociationRequest, second.Status)
	require.NotEqual(t, first.ID, second.ID)
	require.Equal(t, 2, tkr.Stats().Entries)
	tkr.ExpireIdleDomain(clockdomain.Live, live.Add(time.Minute))
	require.Equal(t, 1, tkr.Stats().Entries)
	matched := tkr.ObserveDomain(clockdomain.Replay, "same-scope", replay.Add(time.Second), message(t, 2))
	require.Equal(t, AssociationUnique, matched.Status)
	require.Equal(t, first.ID, matched.ID)
	tkr.AdvanceDomain(clockdomain.Live, live.Add(100*time.Minute))
	require.Equal(t, 1, tkr.Stats().Entries)
	tkr.AdvanceDomain(clockdomain.Replay, replay.Add(time.Minute))
	require.Zero(t, tkr.Stats().Entries)
}

func TestClockDomainsDHCPResetAndKnownZeroReadiness(t *testing.T) {
	tkr := tracker(t, DefaultConfig())
	zero := time.Time{}
	live := time.Unix(100, 0)
	replay := tkr.ObserveDomain(clockdomain.Replay, "scope", zero, message(t, 1))
	require.Equal(t, AssociationRequest, replay.Status)
	liveRequest := tkr.ObserveDomain(clockdomain.Live, "scope", live, message(t, 1))
	require.Equal(t, AssociationRequest, liveRequest.Status)
	tkr.ResetDomain(clockdomain.Replay)
	require.Equal(t, 1, tkr.Stats().Entries)
	require.Equal(t, liveRequest.ID, tkr.ObserveDomain(clockdomain.Live, "scope", live.Add(time.Second), message(t, 2)).ID)
	old := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	require.Equal(t, AssociationRequest, tkr.ObserveDomain(clockdomain.Replay, "scope", old, message(t, 1)).Status)
	before := tkr.Stats()
	tkr.AdvanceDomain(clockdomain.Domain(255), live)
	tkr.ResetDomain(clockdomain.Domain(255))
	require.Equal(t, before, tkr.Stats())
	tkr.Reset()
	require.Zero(t, tkr.Stats().Entries)
	require.Zero(t, tkr.Stats().Bytes)
}

func TestClockDomainsDHCPShareGlobalCapacityAndLogicalPressure(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxEntries = 1
	cfg.MaxBytes = EntryBytes
	tkr := tracker(t, cfg)
	future := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	past := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	require.Equal(t, AssociationRequest, tkr.ObserveDomain(clockdomain.Replay, "scope", future, message(t, 1)).Status)
	require.Equal(t, AssociationRequest, tkr.ObserveDomain(clockdomain.Live, "scope", past, message(t, 1)).Status)
	require.Equal(t, 1, tkr.Stats().Entries)
	require.Equal(t, EntryBytes, tkr.Stats().Bytes)
	require.Equal(t, AssociationMissing, tkr.ObserveDomain(clockdomain.Replay, "scope", future.Add(time.Second), message(t, 2)).Status)
	require.Equal(t, AssociationUnique, tkr.ObserveDomain(clockdomain.Live, "scope", past.Add(time.Second), message(t, 2)).Status)
	require.EqualValues(t, 1, tkr.Stats().Evicted)
	require.LessOrEqual(t, int(unsafe.Sizeof(entry{}))+int(unsafe.Sizeof(key{})), EntryBytes, "domain fields must fit existing fixed state charge")
}

func TestNativeDHCPUsesElapsedExpiryAndPhysicalRequestOrder(t *testing.T) {
	const age = 10 * time.Second
	cfg := Config{MaxEntries: 3, MaxBytes: 3 * EntryBytes, Timeout: age}
	tr, err := NewTracker(cfg)
	require.NoError(t, err)
	hw := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	elapsed := time.Time{}
	const local = clockdomain.NativeLiveFlow
	query, reply := message(t, 1), message(t, 2)
	native := tr.ObserveDomainAt(local, "scope", hw, elapsed, query)
	transported := tr.ObserveDomain(clockdomain.Live, "scope", hw, query)
	replay := tr.ObserveDomain(clockdomain.Replay, "scope", hw, query)
	require.Equal(t, AssociationRequest, native.Status)
	require.NotEqual(t, transported.ID, native.ID)
	require.NotEqual(t, replay.ID, native.ID)
	require.Equal(t, 3*EntryBytes, tr.Stats().Bytes)

	tr.AdvanceDomain(clockdomain.Live, hw.Add(time.Hour))
	require.Equal(t, AssociationMissing, tr.ObserveDomainAt(local, "scope", hw.Add(-time.Nanosecond), elapsed, reply).Status)
	before := elapsed.Add(age - time.Nanosecond)
	require.Equal(t, native.ID, tr.ObserveDomainAt(local, "scope", hw.Add(24*time.Hour), before, reply).ID)
	// A physically older retransmission cannot refresh the pending deadline.
	require.Equal(t, native.ID, tr.ObserveDomainAt(local, "scope", hw.Add(-time.Hour), before, query).ID)
	require.Equal(t, AssociationMissing, tr.ObserveDomainAt(local, "scope", hw.Add(time.Second), elapsed.Add(age), reply).Status)
	require.Equal(t, replay.ID, tr.ObserveDomain(clockdomain.Replay, "scope", hw.Add(time.Second), reply).ID)
	renewed := tr.ObserveDomainAt(local, "scope", hw, elapsed.Add(age), query)
	require.Equal(t, AssociationRequest, renewed.Status)
	require.NotEqual(t, native.ID, renewed.ID)
	// An ordered retransmission refreshes elapsed retention even with the same
	// physical timestamp. An unrelated jump never changes the hardware facts.
	require.Equal(t, renewed.ID, tr.ObserveDomainAt(local, "scope", hw, elapsed.Add(2*age-time.Nanosecond), query).ID)
	require.Equal(t, renewed.ID, tr.ObserveDomainAt(local, "scope", hw, elapsed.Add(2*age), reply).ID)
	tr.ResetDomain(local)
	require.Empty(t, tr.ownedClocks)
	require.Equal(t, 1, tr.Stats().Entries)
	require.Equal(t, AssociationRequest, tr.ObserveDomainAt(local, "scope", hw.Add(-time.Hour), elapsed, query).Status)

	// Different arrival clocks cannot change the producer's first native ID.
	another, err := NewTracker(cfg)
	require.NoError(t, err)
	require.Equal(t, native.ID, another.ObserveDomainAt(local, "scope", hw, hw.Add(7*time.Hour), query).ID)
	another.ObserveDomain(clockdomain.Replay, "scope", hw, query)
	another.ObserveDomain(clockdomain.Live, "scope", hw, query)
	another.ObserveDomain(clockdomain.Live, "other", hw, query)
	require.EqualValues(t, 1, another.Stats().Evicted)
	require.Equal(t, 3*EntryBytes, another.Stats().Bytes)
	require.Equal(t, AssociationMissing, another.ObserveDomainAt(local, "scope", hw, hw.Add(7*time.Hour), reply).Status)
}

func TestDHCPReorderedRetransmissionRefreshesOnlyActiveFileExchange(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Timeout = 10 * time.Second
	query, reply := message(t, 1), message(t, 2)
	at := func(s int64) time.Time { return time.Unix(s, 0) }
	for _, domain := range []clockdomain.Domain{clockdomain.Replay, clockdomain.NewReplay(), clockdomain.Live} {
		tr := tracker(t, cfg)
		first := tr.ObserveDomain(domain, "scope", at(0), query)
		tr.AdvanceDomain(domain, at(8))
		retry := tr.ObserveDomain(domain, "scope", at(5), query)
		require.Equal(t, first.ID, retry.ID)
		got := tr.ObserveDomain(domain, "scope", at(16), reply)
		if domain == clockdomain.Live {
			require.Equal(t, AssociationMissing, got.Status, "transported input retains its physical activity clock")
			continue
		}
		require.Equal(t, AssociationUnique, got.Status)
		require.Equal(t, first.ID, got.ID)
		// A request older than the last accepted one cannot extend the window.
		require.Equal(t, AssociationExpired, tr.ObserveDomain(domain, "scope", at(4), query).Status)
		require.Equal(t, AssociationMissing, tr.ObserveDomain(domain, "scope", at(18), reply).Status)
		require.Equal(t, AssociationExpired, tr.ObserveDomain(domain, "scope", at(11), query).Status)
		require.Zero(t, tr.Stats().Entries)
		// Reordering within the physical age window is also insufficient if
		// the retransmission predates a previous request on the same exchange.
		reopened := tr.ObserveDomain(domain, "scope", at(20), query)
		tr.ObserveDomain(domain, "scope", at(23), query)
		tr.AdvanceDomain(domain, at(28))
		require.Equal(t, reopened.ID, tr.ObserveDomain(domain, "scope", at(22), query).ID)
		require.Equal(t, AssociationMissing, tr.ObserveDomain(domain, "scope", at(33), reply).Status)
	}
}

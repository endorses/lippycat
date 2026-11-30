package ntp

import (
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/stretchr/testify/require"
)

func TestClockDomainsSeparateNTPAssociationAndExpiry(t *testing.T) {
	a, err := NewAssociator(DefaultConfig())
	require.NoError(t, err)
	client, server := netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("192.0.2.2:123")
	request := Observation{Mode: 3, Transmit: Timestamp{Raw: 123}}
	reply := Observation{Mode: 4, Origin: request.Transmit}
	replay := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	live := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	first := a.ObserveDomain(clockdomain.Replay, "scope", client, server, replay, &request)
	require.Equal(t, AssociationRequest, first.Status)
	require.Equal(t, AssociationMissing, a.ObserveDomain(clockdomain.Live, "scope", server, client, live, &reply).Status)
	second := a.ObserveDomain(clockdomain.Live, "scope", client, server, live, &request)
	require.Equal(t, AssociationRequest, second.Status)
	require.NotEqual(t, first.ID, second.ID)
	a.ExpireIdleDomain(clockdomain.Live, live.Add(DefaultConfig().Timeout))
	require.Equal(t, 1, a.Stats().Entries)
	matched := a.ObserveDomain(clockdomain.Replay, "scope", server, client, replay.Add(time.Second), &reply)
	require.Equal(t, AssociationUnique, matched.Status)
	require.Equal(t, first.ID, matched.ID)
	a.AdvanceDomain(clockdomain.Live, live.Add(time.Hour))
	require.Equal(t, 1, a.Stats().Entries)
	a.AdvanceDomain(clockdomain.Replay, replay.Add(DefaultConfig().Timeout))
	require.Zero(t, a.Stats().Entries)
}

func TestClockDomainsNTPKnownZeroAndSelectiveReset(t *testing.T) {
	a, err := NewAssociator(DefaultConfig())
	require.NoError(t, err)
	client, server := netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("192.0.2.2:123")
	request := Observation{Mode: 3, Transmit: Timestamp{Raw: 123}}
	reply := Observation{Mode: 4, Origin: request.Transmit}
	require.Equal(t, AssociationMissing, a.Observe("scope", client, server, time.Time{}, &request).Status)
	first := a.ObserveDomain(clockdomain.Replay, "scope", client, server, time.Time{}, &request)
	require.Equal(t, AssociationRequest, first.Status)
	require.Equal(t, AssociationUnique, a.ObserveDomain(clockdomain.Replay, "scope", server, client, time.Time{}.Add(time.Second), &reply).Status)
	a.ObserveDomain(clockdomain.Live, "scope", client, server, time.Unix(100, 0), &request)
	a.ResetDomain(clockdomain.Replay)
	require.Equal(t, 1, a.Stats().Entries)
	require.Equal(t, AssociationUnique, a.ObserveDomain(clockdomain.Live, "scope", server, client, time.Unix(101, 0), &reply).Status)
	require.Equal(t, AssociationRequest, a.ObserveDomain(clockdomain.Replay, "scope", client, server, time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), &request).Status)
	before := a.Stats()
	a.AdvanceDomain(clockdomain.Domain(255), time.Now())
	a.ResetDomain(clockdomain.Domain(255))
	require.Equal(t, before, a.Stats())
	a.Reset()
	require.Zero(t, a.Stats().Entries)
}

func TestClockDomainsNTPGlobalPressureIgnoresIncomparableDates(t *testing.T) {
	a, err := NewAssociator(Config{MaxEntries: 2, MaxBytes: 2 * AssociationEntryBytes, Timeout: time.Minute})
	require.NoError(t, err)
	client, server := netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("192.0.2.2:123")
	request := Observation{Mode: 3, Transmit: Timestamp{Raw: 1}}
	reply := Observation{Mode: 4, Origin: request.Transmit}
	future := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	past := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	a.ObserveDomain(clockdomain.Replay, "scope", client, server, future, &request)
	live := a.ObserveDomain(clockdomain.Live, "scope", client, server, past, &request)
	extra := Observation{Mode: 3, Transmit: Timestamp{Raw: 2}}
	require.Equal(t, AssociationRequest, a.ObserveDomain(clockdomain.Live, "scope", client, server, past.Add(time.Second), &extra).Status)
	require.Equal(t, 2, a.Stats().Entries)
	require.Equal(t, 2*AssociationEntryBytes, a.Stats().Bytes)
	require.EqualValues(t, 1, a.Stats().Evicted)
	require.Equal(t, AssociationMissing, a.ObserveDomain(clockdomain.Replay, "scope", server, client, future.Add(time.Second), &reply).Status)
	require.Equal(t, live.ID, a.ObserveDomain(clockdomain.Live, "scope", server, client, past.Add(2*time.Second), &reply).ID)
	require.LessOrEqual(t, int64(unsafe.Sizeof(associationEntry{}))+32, AssociationEntryBytes)
}

func TestNativeNTPUsesElapsedExpiryAndPhysicalRequestOrder(t *testing.T) {
	const age = 10 * time.Second
	cfg := Config{MaxEntries: 3, MaxBytes: 3 * AssociationEntryBytes, Timeout: age}
	a, err := NewAssociator(cfg)
	require.NoError(t, err)
	client, server := netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("192.0.2.2:123")
	hw := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	elapsed := time.Time{}
	const local = clockdomain.NativeLiveFlow
	query := Observation{Mode: 3, Transmit: Timestamp{Raw: 123}}
	reply := Observation{Mode: 4, Origin: query.Transmit}
	native := a.ObserveDomainAt(local, "scope", client, server, hw, elapsed, &query)
	transported := a.ObserveDomain(clockdomain.Live, "scope", client, server, hw, &query)
	replay := a.ObserveDomain(clockdomain.Replay, "scope", client, server, hw, &query)
	require.Equal(t, AssociationRequest, native.Status)
	require.NotEqual(t, transported.ID, native.ID)
	require.NotEqual(t, replay.ID, native.ID)
	require.Equal(t, 3*AssociationEntryBytes, a.Stats().Bytes)

	a.AdvanceDomain(clockdomain.Live, hw.Add(time.Hour))
	require.Equal(t, AssociationMissing, a.ObserveDomainAt(local, "scope", server, client, hw.Add(-time.Nanosecond), elapsed, &reply).Status)
	before := elapsed.Add(age - time.Nanosecond)
	require.Equal(t, native.ID, a.ObserveDomainAt(local, "scope", server, client, hw.Add(24*time.Hour), before, &reply).ID)
	// A duplicate is ambiguous, but cannot renew the original request's deadline.
	require.Equal(t, AssociationAmbiguous, a.ObserveDomainAt(local, "scope", client, server, hw, before, &query).Status)
	require.Equal(t, AssociationMissing, a.ObserveDomainAt(local, "scope", server, client, hw.Add(time.Second), elapsed.Add(age), &reply).Status)
	require.Equal(t, replay.ID, a.ObserveDomain(clockdomain.Replay, "scope", server, client, hw.Add(time.Second), &reply).ID)
	renewed := a.ObserveDomainAt(local, "scope", client, server, hw, elapsed.Add(age), &query)
	require.Equal(t, AssociationRequest, renewed.Status)
	require.NotEqual(t, native.ID, renewed.ID, "elapsed expiry permits a fresh exchange with identical physical time")
	a.ResetDomain(local)
	require.Empty(t, a.ownedClocks)
	require.Equal(t, 1, a.Stats().Entries)
	require.Equal(t, AssociationRequest, a.ObserveDomainAt(local, "scope", client, server, hw.Add(-time.Hour), elapsed, &query).Status)

	another, err := NewAssociator(cfg)
	require.NoError(t, err)
	require.Equal(t, native.ID, another.ObserveDomainAt(local, "scope", client, server, hw, hw.Add(7*time.Hour), &query).ID)
	another.ObserveDomain(clockdomain.Replay, "scope", client, server, hw, &query)
	another.ObserveDomain(clockdomain.Live, "scope", client, server, hw, &query)
	another.ObserveDomain(clockdomain.Live, "other", client, server, hw, &query)
	require.EqualValues(t, 1, another.Stats().Evicted)
	require.Equal(t, 3*AssociationEntryBytes, another.Stats().Bytes)
	require.Equal(t, AssociationMissing, another.ObserveDomainAt(local, "scope", server, client, hw, hw.Add(7*time.Hour), &reply).Status)
}

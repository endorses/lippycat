package flowid

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

func TestScopedIdentitiesPreserveTupleCommunityIDAndLegacyNamespace(t *testing.T) {
	c, err := NewCache(Config{MaxEntries: 8, IdleTimeout: time.Minute, Seed: 17})
	require.NoError(t, err)
	tuple := flow(ProtocolTCP, "192.0.2.1", 42000, "192.0.2.2", 443)
	reverse := flow(ProtocolTCP, "192.0.2.2", 443, "192.0.2.1", 42000)
	at := time.Time{}
	legacy, err := c.LookupObservedDomain(tuple, at, clockdomain.Live)
	require.NoError(t, err)
	zero, err := c.LookupObservedDomainScoped(tuple, at, clockdomain.Live, Scope{})
	require.NoError(t, err)
	a, err := c.LookupObservedDomainScoped(tuple, at, clockdomain.Live, Scope{1})
	require.NoError(t, err)
	b, err := c.LookupObservedDomainScoped(tuple, at, clockdomain.Live, Scope{2})
	require.NoError(t, err)
	uids := map[string]bool{}
	for _, id := range []Identity{legacy, zero, a, b} {
		require.NotEmpty(t, id.UID)
		require.False(t, uids[id.UID])
		uids[id.UID] = true
		require.Equal(t, legacy.CommunityID, id.CommunityID)
	}
	same, err := c.LookupObservedDomainScoped(reverse, at, clockdomain.Live, Scope{1})
	require.NoError(t, err)
	require.Equal(t, a, same)
	stillLegacy, err := c.LookupObserved(tuple, at)
	require.NoError(t, err)
	require.Equal(t, legacy, stillLegacy)
	physical := time.Unix(500, 0)
	env, err := c.EnrichObservedDomainScoped(events.Envelope{Timestamp: physical, Flow: reverse}, at, clockdomain.Live, Scope{2})
	require.NoError(t, err)
	require.Equal(t, b.UID, env.UID)
	require.Equal(t, b.CommunityID, env.CommunityID)
	require.Equal(t, physical, env.Timestamp)
	require.Equal(t, 4, c.Stats().Size)
}

func TestScopedIdentitiesShareCapacityAndSelectedDomainExpiry(t *testing.T) {
	c, err := NewCache(Config{MaxEntries: 3, IdleTimeout: time.Second})
	require.NoError(t, err)
	tuple := flow(ProtocolUDP, "192.0.2.1", 42000, "192.0.2.2", 53)
	live := time.Unix(1900000000, 0)
	historical := time.Time{}
	a, err := c.LookupObservedDomainScoped(tuple, live, clockdomain.Live, Scope{1})
	require.NoError(t, err)
	b, err := c.LookupObservedDomainScoped(tuple, historical, clockdomain.Replay, Scope{1})
	require.NoError(t, err)
	require.NotEqual(t, a.UID, b.UID)
	_, err = c.LookupObservedDomainScoped(tuple, live, clockdomain.Live, Scope{2})
	require.NoError(t, err)
	// A fourth namespace evicts the global least-recently-used entry, rather
	// than allocating another per-source capacity.
	_, err = c.LookupObservedDomainScoped(tuple, live, clockdomain.Live, Scope{3})
	require.NoError(t, err)
	require.Equal(t, 3, c.Stats().Size)
	require.EqualValues(t, 1, c.Stats().Evictions)
	c.ExpireDomain(live.Add(time.Second), clockdomain.Live)
	require.Equal(t, 1, c.Stats().Size)
	require.EqualValues(t, 2, c.Stats().Expired)
	same, err := c.LookupObservedDomainScoped(tuple, historical, clockdomain.Replay, Scope{1})
	require.NoError(t, err)
	require.Equal(t, b, same)
	c.CloseDomain(clockdomain.Live)
	require.Equal(t, 1, c.Stats().Size)
	c.CloseDomain(clockdomain.Replay)
	require.Zero(t, c.Stats().Size)
}

func TestInvalidScopedLookupDoesNotMutateCacheOrExpirePeers(t *testing.T) {
	c, err := NewCache(Config{MaxEntries: 2, IdleTimeout: time.Second})
	require.NoError(t, err)
	tuple := flow(ProtocolTCP, "192.0.2.1", 42000, "192.0.2.2", 443)
	at := time.Time{}
	_, err = c.LookupObservedDomainScoped(tuple, at, clockdomain.Live, Scope{1})
	require.NoError(t, err)
	before := c.Stats()
	_, err = c.LookupObservedDomainScoped(events.FlowTuple{}, at.Add(time.Hour), clockdomain.Live, Scope{2})
	require.ErrorIs(t, err, ErrInvalidTuple)
	_, err = c.LookupObservedDomainScoped(tuple, at.Add(time.Hour), clockdomain.Domain(255), Scope{2})
	require.Error(t, err)
	require.Equal(t, before, c.Stats())
}

func TestUnorderedIdentityExpiresOnlyTheObservedFlow(t *testing.T) {
	c, err := NewCache(Config{MaxEntries: 2, IdleTimeout: time.Minute})
	require.NoError(t, err)
	at := time.Unix(100, 0)
	scope := Scope{1}
	earlier := flow(ProtocolTCP, "192.0.2.1", 42000, "192.0.2.2", 443)
	later := flow(ProtocolTCP, "192.0.2.1", 42001, "192.0.2.2", 443)
	first, err := c.LookupObservedDomainScoped(earlier, at, clockdomain.Replay, scope)
	require.NoError(t, err)
	start := at.Add(15 * time.Minute)
	env := events.Envelope{Flow: later, Timestamp: start}
	laterFirst, err := c.EnrichUnorderedDomainScoped(env, start, clockdomain.Replay, scope)
	require.NoError(t, err)
	require.Zero(t, c.Stats().Expired)

	// An older asynchronous completion cannot move the entry's idle deadline back.
	backward, err := c.EnrichUnorderedDomainScoped(env, start.Add(-time.Minute), clockdomain.Replay, scope)
	require.NoError(t, err)
	require.Equal(t, laterFirst.UID, backward.UID)
	beforeDeadline, err := c.EnrichUnorderedDomainScoped(env, start.Add(time.Minute-time.Nanosecond), clockdomain.Replay, scope)
	require.NoError(t, err)
	require.Equal(t, laterFirst.UID, beforeDeadline.UID)
	newAt := start.Add(2*time.Minute - time.Nanosecond)
	env.Timestamp = newAt
	laterNext, err := c.EnrichUnorderedDomainScoped(env, newAt, clockdomain.Replay, scope)
	require.NoError(t, err)
	require.NotEqual(t, laterFirst.UID, laterNext.UID)
	require.Equal(t, newAt, laterNext.Timestamp)
	require.EqualValues(t, 1, c.Stats().Expired)

	stillFirst, err := c.LookupObservedDomainScoped(earlier, at, clockdomain.Replay, scope)
	require.NoError(t, err)
	require.Equal(t, first, stillFirst)
	c.ExpireDomain(at.Add(time.Minute), clockdomain.Replay)
	require.EqualValues(t, 2, c.Stats().Expired)
	require.Equal(t, 1, c.Stats().Size)
}

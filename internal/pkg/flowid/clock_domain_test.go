package flowid

import (
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestClockDomainsShareIdentityCapacityWithoutPeerExpiry(t *testing.T) {
	c, err := NewCache(Config{MaxEntries: 2, IdleTimeout: time.Second})
	require.NoError(t, err)
	tuple := flow(ProtocolTCP, "192.0.2.1", 42000, "192.0.2.2", 443)
	historical := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	live := time.Unix(1900000000, 0)
	replayID, err := c.LookupObservedDomain(tuple, historical, clockdomain.Replay)
	require.NoError(t, err)
	liveID, err := c.LookupObserved(tuple, live)
	require.NoError(t, err)
	require.NotEqual(t, replayID.UID, liveID.UID)
	require.Equal(t, replayID.CommunityID, liveID.CommunityID)
	require.Equal(t, 2, c.Stats().Size)
	c.ExpireDomain(live.Add(time.Second), clockdomain.Live)
	require.Equal(t, 1, c.Stats().Size)
	same, err := c.LookupObservedDomain(tuple, historical, clockdomain.Replay)
	require.NoError(t, err)
	require.Equal(t, replayID, same)
	c.ExpireDomain(historical.Add(time.Second), clockdomain.Replay)
	require.Zero(t, c.Stats().Size)
	// Pressure remains one global cap, and may evict the least recently used peer.
	_, err = c.LookupObservedDomain(tuple, historical, clockdomain.Replay)
	require.NoError(t, err)
	_, err = c.LookupObserved(tuple, live)
	require.NoError(t, err)
	other := flow(ProtocolTCP, "192.0.2.3", 42000, "192.0.2.2", 443)
	_, err = c.LookupObserved(other, live)
	require.NoError(t, err)
	require.Equal(t, 2, c.Stats().Size)
	require.EqualValues(t, 1, c.Stats().Evictions)
	c.CloseDomain(clockdomain.Replay)
	require.Equal(t, 2, c.Stats().Size)
	c.CloseDomain(clockdomain.Live)
	require.Zero(t, c.Stats().Size)
}

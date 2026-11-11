package flowid

import (
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestObservedIdentityUsesExplicitZeroAndRetentionTime(t *testing.T) {
	c, err := NewCache(Config{MaxEntries: 4, IdleTimeout: time.Second})
	require.NoError(t, err)
	tuple := flow(ProtocolTCP, "192.0.2.1", 42000, "192.0.2.2", 443)
	first, err := c.LookupObserved(tuple, time.Time{})
	require.NoError(t, err)
	same, err := c.LookupObserved(tuple, time.Time{}.Add(time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, first, same)
	later, err := c.LookupObserved(tuple, time.Time{}.Add(time.Second+time.Millisecond))
	require.NoError(t, err)
	require.NotEqual(t, first.UID, later.UID)
	physical := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	env, err := c.EnrichObserved(events.Envelope{Timestamp: physical, Flow: tuple}, time.Time{}.Add(time.Second+time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, physical, env.Timestamp)
	require.Equal(t, later.UID, env.UID)
}

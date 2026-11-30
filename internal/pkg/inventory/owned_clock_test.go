package inventory

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

func TestOwnedReplayClocksShareInventoryLimitsAndRetireIndependently(t *testing.T) {
	cfg := policy()
	cfg.MaxEntries = 4
	cfg.MaxBytes = 4 * EntryBytes
	cfg.MaxEntriesPerScope = 4
	cfg.MaxBytesPerScope = 4 * EntryBytes
	tr, err := New(cfg)
	require.NoError(t, err)
	a, b := clockdomain.NewReplay(), clockdomain.NewReplay()
	old, future := time.Unix(100, 0), time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	conn, proof := connection(17), Evidence{Host: events.EvidenceUDPBidirectional}
	require.Len(t, tr.ObserveDomain(a, "scope", old, conn, proof), 2)
	require.Len(t, tr.ObserveDomain(b, "scope", future, conn, proof), 2)
	require.Empty(t, tr.ObserveDomain(a, "scope", old.Add(time.Second), conn, proof))
	require.Equal(t, 4, tr.Stats().Entries)
	tr.ResetDomain(b)
	require.Equal(t, 2, tr.Stats().Entries)
	require.Len(t, tr.ownedClocks, 1)
	tr.ResetDomain(a)
	require.Zero(t, tr.Stats().Bytes)
	require.Empty(t, tr.ownedClocks)
}

package dhcp

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/stretchr/testify/require"
)

func TestOwnedReplayClocksShareDHCPLimitsAndRetireIndependently(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxEntries = 2
	cfg.MaxBytes = 2 * EntryBytes
	tr := tracker(t, cfg)
	a, b, c := clockdomain.NewReplay(), clockdomain.NewReplay(), clockdomain.NewReplay()
	old, future := time.Unix(100, 0), time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	first := tr.ObserveDomain(a, "scope", old, message(t, 1))
	second := tr.ObserveDomain(b, "scope", future, message(t, 1))
	require.NotEqual(t, first.ID, second.ID)
	require.Equal(t, first.ID, tr.ObserveDomain(a, "scope", old.Add(time.Second), message(t, 2)).ID)
	tr.ResetDomain(b)
	require.Len(t, tr.ownedClocks, 1)
	require.Equal(t, 1, tr.Stats().Entries)
	tr.ObserveDomain(b, "scope", future, message(t, 1))
	tr.ObserveDomain(c, "scope", old, message(t, 1))
	require.Equal(t, 2, tr.Stats().Entries)
	require.Equal(t, 2*EntryBytes, tr.Stats().Bytes)
	require.Positive(t, tr.Stats().Evicted)
	for _, domain := range []clockdomain.Domain{a, b, c} {
		tr.ResetDomain(domain)
	}
	require.Empty(t, tr.ownedClocks)
	require.Zero(t, tr.Stats().Bytes)
}

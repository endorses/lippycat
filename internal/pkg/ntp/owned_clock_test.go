package ntp

import (
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/stretchr/testify/require"
)

func TestOwnedReplayClocksShareNTPLimitsAndRetireIndependently(t *testing.T) {
	a, err := NewAssociator(Config{MaxEntries: 2, MaxBytes: 2 * AssociationEntryBytes, Timeout: time.Minute})
	require.NoError(t, err)
	client, server := netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("192.0.2.2:123")
	request := Observation{Mode: 3, Transmit: Timestamp{Raw: 123}}
	reply := Observation{Mode: 4, Origin: request.Transmit}
	one, two, three := clockdomain.NewReplay(), clockdomain.NewReplay(), clockdomain.NewReplay()
	old, future := time.Unix(100, 0), time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	first := a.ObserveDomain(one, "scope", client, server, old, &request)
	second := a.ObserveDomain(two, "scope", client, server, future, &request)
	require.NotEqual(t, first.ID, second.ID)
	match := a.ObserveDomain(one, "scope", server, client, old.Add(time.Second), &reply)
	require.Equal(t, AssociationUnique, match.Status)
	require.Equal(t, first.ID, match.ID)
	a.ResetDomain(two)
	require.Len(t, a.ownedClocks, 1)
	a.ObserveDomain(two, "scope", client, server, future, &request)
	a.ObserveDomain(three, "scope", client, server, old, &request)
	require.Equal(t, 2, a.Stats().Entries)
	require.Equal(t, 2*AssociationEntryBytes, a.Stats().Bytes)
	require.Positive(t, a.Stats().Evicted)
	for _, domain := range []clockdomain.Domain{one, two, three} {
		a.ResetDomain(domain)
	}
	require.Empty(t, a.ownedClocks)
	require.Zero(t, a.Stats().Entries)
}

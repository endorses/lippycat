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

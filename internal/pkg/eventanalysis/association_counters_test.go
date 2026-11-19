package eventanalysis

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

func TestAssociationDiagnosticLifetimesAndDeferredParentObservation(t *testing.T) {
	r, d, _ := testRuntime(t, 64)
	t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
	policy, err := json.Marshal(r.cfg.Policy)
	require.NoError(t, err)
	packets, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	source := Source{NodeID: "association-node", CaptureEpoch: "one"}
	require.NoError(t, r.ObservePacket(source, packets[0]))
	require.NoError(t, r.ObservePacket(source, packets[3]))
	before := r.Stats()
	require.NotEmpty(t, before.DHCP.CounterEpoch)
	require.NotEmpty(t, before.NTP.CounterEpoch)
	require.Positive(t, before.DHCP.Entries)
	require.Positive(t, before.NTP.Entries)
	var observed atomic.Uint64
	r.cfg.OnAssociationCountersSaturated = func() {
		// Public notification is outside the nested tracker locks. Reading their
		// snapshots here would deadlock if it still ran under either lock.
		require.NotEmpty(t, r.dhcp.Stats().CounterEpoch)
		require.NotEmpty(t, r.ntp.Stats().CounterEpoch)
		require.True(t, r.stats.AssociationCountersSaturated)
		observed.Add(1)
	}
	// Tracker package regressions drive real near-maximum overflows. Seed only
	// their private parent observation here to exercise the publication barrier
	// and replacement lifecycle independently of a 2^64-message workload.
	r.mu.Lock()
	r.recordAssociationCountersSaturatedLocked()
	r.mu.Unlock()
	require.True(t, r.Stats().AssociationCountersSaturated)
	require.Zero(t, observed.Load(), "diagnostic reads must not notify or consume the observation")
	r.EOF()
	require.EqualValues(t, 1, observed.Load())
	afterEOF := r.Stats()
	require.Equal(t, before.DHCP.CounterEpoch, afterEOF.DHCP.CounterEpoch)
	require.Equal(t, before.NTP.CounterEpoch, afterEOF.NTP.CounterEpoch)
	require.Zero(t, afterEOF.DHCP.Entries)
	require.Zero(t, afterEOF.NTP.Entries)
	oldGeneration := r.generation
	require.NoError(t, r.Reset())
	afterReset := r.Stats()
	require.NotEqual(t, before.DHCP.CounterEpoch, afterReset.DHCP.CounterEpoch)
	require.NotEqual(t, before.NTP.CounterEpoch, afterReset.NTP.CounterEpoch)
	require.True(t, afterReset.AssociationCountersSaturated, "new tracker owners cannot hide an overflow already observed by their parent")
	require.Equal(t, oldGeneration+1, r.generation)
	require.Equal(t, before.CounterEpoch, afterReset.CounterEpoch)
	require.False(t, afterReset.OwnedCountersSaturated)
	require.False(t, afterReset.RetentionCountersSaturated)
	require.Zero(t, afterReset.Invalid)
	require.Zero(t, afterReset.Dropped)
	r.Close()
	require.True(t, r.Stats().AssociationCountersSaturated)
	require.EqualValues(t, 1, observed.Load(), "EOF, replacement, close and snapshots cannot repeat parent notification")
	currentPolicy, err := json.Marshal(r.cfg.Policy)
	require.NoError(t, err)
	require.Equal(t, policy, currentPolicy, "internal observers do not change serializable policy or its fingerprint")
}

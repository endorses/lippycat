//go:build li

package li

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/stretchr/testify/require"
)

func TestRADIUSReplayEpochCannotRenewRequestDeadlineOrCapacity(t *testing.T) {
	cfg, original := correlationFixture(t)
	now := original.Association.RequestFirstSeen
	cfg.Now = func() time.Time { return now }
	cfg.RequestLifetime = 30 * time.Second
	cfg.MaxEntries = 2
	a, err := NewRADIUSCorrelationAllocator(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, a.Close()) })
	pass := func(epoch byte) *radius.Observation {
		o := original.Clone()
		o.Scope.Epoch = [16]byte{epoch}
		o.Capture.ID.Epoch = o.Scope.Epoch
		o.Association.RequestInstanceID.Epoch = o.Scope.Epoch
		return o
	}
	first, err := a.Allocate(pass(1))
	require.NoError(t, err)
	now = now.Add(time.Second)
	second, err := a.Allocate(pass(2))
	require.NoError(t, err)
	require.NotEqual(t, first, second, "physical exchanges have distinct capture identities")
	response := pass(2)
	response.Capture.ID.Sequence++
	response.Association.Status = radius.AssociationUnique
	got, err := a.Allocate(response)
	require.NoError(t, err)
	require.Equal(t, second, got)
	_, err = a.Allocate(pass(3))
	require.ErrorContains(t, err, "capacity")
	require.Len(t, a.entries, 2, "passes share the configured allocator budget")
	for _, entry := range a.entries {
		require.Equal(t, original.Association.RequestFirstSeen.Add(cfg.RequestLifetime), entry.deadline)
	}
	before := a.next
	now = original.Association.RequestFirstSeen.Add(cfg.RequestLifetime)
	_, err = a.Allocate(pass(3))
	require.ErrorContains(t, err, "expired")
	require.Equal(t, before, a.next, "a fresh capture scope cannot allocate at the original deadline")
	require.Len(t, a.entries, 2, "expiry rejection precedes allocation or cleanup mutation")
}

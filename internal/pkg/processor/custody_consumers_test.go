//go:build processor || tap || all

package processor

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestRawConsumerOwnerCallbackTransfersAfterRetirementCheck(t *testing.T) {
	var wakes atomic.Int32
	var owner *rawConsumerOwner
	owner = newRawConsumerOwner(func() { wakes.Add(1); require.True(t, owner.SealAndReady(), "wake runs outside owner mutex") })
	callback, err := owner.Admit()
	require.NoError(t, err)
	require.False(t, owner.SealAndReady())
	// Durable ingress is closed, but this already accepted callback may transfer
	// work into reorder before it releases its own ownership.
	child, err := owner.Admit()
	require.NoError(t, err)
	callback()
	callback()
	require.False(t, owner.SealAndReady())
	require.Zero(t, wakes.Load())
	child()
	child()
	require.EqualValues(t, 1, wakes.Load())
	require.True(t, owner.SealAndReady())
	_, err = owner.Admit()
	require.ErrorIs(t, err, errRawConsumerOwnerSealed)
}

func TestRawConsumerOwnerConcurrentIdempotentRelease(t *testing.T) {
	var wakes atomic.Int32
	owner := newRawConsumerOwner(func() { wakes.Add(1) })
	const count = 32
	releases := make([]func(), count)
	for i := range releases {
		var err error
		releases[i], err = owner.Admit()
		require.NoError(t, err)
	}
	require.False(t, owner.SealAndReady())
	var wg sync.WaitGroup
	for _, release := range releases {
		for i := 0; i < 3; i++ {
			wg.Add(1)
			go func(release func()) { defer wg.Done(); release() }(release)
		}
	}
	wg.Wait()
	require.EqualValues(t, 1, wakes.Load())
	require.True(t, owner.SealAndReady())
	owner.mu.Lock()
	require.Zero(t, owner.active)
	owner.mu.Unlock()
}

func TestDeferredConsumerAdmissionDoesNotProjectOntoWire(t *testing.T) {
	owner := newRawConsumerOwner(nil)
	batch := &source.PacketBatch{DeferredConsumerAdmission: owner.Admit}
	wire, err := batch.ToProtoBatchE()
	require.NoError(t, err)
	restored, err := source.FromProtoBatchE(wire)
	require.NoError(t, err)
	require.Nil(t, restored.DeferredConsumerAdmission)
	require.True(t, owner.SealAndReady())
	// The local display field is deliberately excluded from operator snapshots.
	raw, err := json.Marshal(types.PacketDisplay{DeferredConsumerAdmission: owner.Admit})
	require.NoError(t, err)
	require.NotContains(t, string(raw), "DeferredConsumerAdmission")
}

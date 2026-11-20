package reassembly

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestInclusiveExpiryPreservesStrictAPIAndNamespacePredicate(t *testing.T) {
	for _, at := range []time.Time{time.Unix(100, 0), {}, time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(at.String(), func(t *testing.T) {
			factory := &namespaceFactory{}
			assembler := NewAssembler(NewStreamPool(factory))
			t.Cleanup(func() { assembler.FlushAll() })
			feedNamespace(assembler, "older", false, 100, "S", "", at.Add(-time.Nanosecond))
			feedNamespace(assembler, "deadline", false, 100, "S", "", at)
			feedNamespace(assembler, "independent", false, 100, "S", "", at)
			feedNamespace(assembler, "newer", false, 100, "S", "", at.Add(time.Nanosecond))
			require.Len(t, factory.streams, 4)
			assembler.FlushCloseOlderThanMatching(at, nil)
			require.Equal(t, 1, factory.streams[0].completed)
			require.Zero(t, factory.streams[1].completed, "strict-before API must preserve exact-deadline owners")
			assembler.FlushCloseAtOrBeforeMatching(at, func(namespace string) bool { return namespace == "deadline" })
			require.Equal(t, 1, factory.streams[1].completed)
			require.Zero(t, factory.streams[2].completed, "expiry cannot cross its supplied namespace predicate")
			require.Zero(t, factory.streams[3].completed)
			assembler.FlushCloseAtOrBeforeMatching(at, nil)
			require.Equal(t, 1, factory.streams[2].completed)
			require.Zero(t, factory.streams[3].completed, "newer records remain before their deadline")
			require.Len(t, assembler.connPool.conns, 1)
		})
	}
}

func TestInclusiveExpiryFlushesExactDeadlinePendingPagesAndJoinsBothHalves(t *testing.T) {
	factory := &namespaceFactory{}
	assembler := NewAssembler(NewStreamPool(factory))
	t.Cleanup(func() { assembler.FlushAll() })
	at := time.Unix(100, 0)
	feedNamespace(assembler, "expire", false, 100, "S", "", at)
	feedNamespace(assembler, "expire", false, 110, "A", "pending", at)
	feedNamespace(assembler, "keep", false, 100, "S", "", at)
	feedNamespace(assembler, "keep", false, 110, "A", "other", at)
	assembler.FlushCloseOlderThanMatching(at, nil)
	require.Empty(t, factory.streams[0].data[0])
	require.Empty(t, factory.streams[1].data[0])
	flushed, closed := assembler.FlushCloseAtOrBeforeMatching(at, func(namespace string) bool { return namespace == "expire" })
	require.Positive(t, flushed)
	require.Positive(t, closed)
	require.Equal(t, "pending", string(factory.streams[0].data[0]))
	require.Equal(t, []int{9}, factory.streams[0].gaps)
	require.Equal(t, 1, factory.streams[0].completed)
	require.Empty(t, factory.streams[1].data[0])
	require.Zero(t, factory.streams[1].completed)
	require.Len(t, assembler.connPool.conns, 1)
	assembler.FlushCloseAtOrBeforeMatching(at, nil)
	require.Equal(t, 1, factory.streams[1].completed)
	require.Empty(t, assembler.connPool.conns)
}

func TestInclusiveExpiryRemovesClosedUtilityRetentionAtDeadline(t *testing.T) {
	factory := &namespaceRetainingFactory{}
	assembler := NewAssembler(NewStreamPool(factory))
	t.Cleanup(func() { assembler.FlushAll() })
	at := time.Unix(100, 0)
	feedNamespace(assembler, "retain", false, 100, "S", "payload", at)
	assembler.FlushCloseOlderThanMatching(at, nil)
	require.Zero(t, factory.stream.completed)
	assembler.FlushCloseAtOrBeforeMatching(at, nil)
	require.Equal(t, 1, factory.stream.completed)
	require.Empty(t, assembler.connPool.conns, "an expired closed utility stream cannot retain a same-tuple tombstone")
	assembler.FlushCloseAtOrBeforeMatching(at, nil)
	require.Equal(t, 1, factory.stream.completed)
}

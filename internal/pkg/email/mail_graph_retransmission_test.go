//go:build hunter || all

package email

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func replayPacket(t *testing.T, seq uint32, syn, server bool, text string) capture.PacketInfo {
	return processorMailDirectionalPacket(t, observationscope.Scope{}, seq, syn, server, text, time.Unix(10, 0))
}
func TestMailGraphReplayRetainsPendingResolvedAndClosedOwnerIdentity(t *testing.T) {
	for _, state := range []string{"pending", "resolved", "native_closed"} {
		t.Run(state, func(t *testing.T) {
			g, q := graphForTest(t)
			source := graphOriginal(t, g, replayPacket(t, 100, false, false, "abcdef"), 7, 0, 6)
			graphRange(t, g, source, 0, 6, 0)
			owner := g.owner(0)
			common := owner.common
			if state != "pending" {
				graphComplete(t, g, 0)
			}
			if state == "native_closed" {
				require.NoError(t, g.closeOwnersThrough(0))
			}
			// Even a leased source remains authoritative while its external consumer is
			// using the original; independent early publication does not erase history.
			lease, err := g.acquireReady(true, true)
			require.NoError(t, err)
			require.NotNil(t, lease)
			retrans := graphOriginal(t, g, replayPacket(t, 101, false, false, "bcde"), 1, 1, 5)
			before := q.used
			require.NoError(t, g.replayRetainedPrefix(retrans, 5))
			require.Same(t, owner, retrans.record.edges.owner)
			require.False(t, retrans.record.edges.contributed)
			require.Same(t, common, owner.common)
			require.Equal(t, before+mailGraphRangeBytes+mailGraphEdgeBytes, q.used)
			require.Equal(t, 2, owner.refs)
			lease.release()
			require.Same(t, owner, g.owner(0), "replayed edge pins owner after source releases")
			if state == "pending" {
				graphComplete(t, g, 0)
			}
			retransLease, err := g.acquireReady(true)
			require.NoError(t, err)
			require.NotNil(t, retransLease)
			require.Equal(t, mailOwnerAccepted, retransLease.verdict)
			require.Same(t, common, retransLease.owners[0].Common)
			retransLease.release()
		})
	}
}
func TestMailGraphReplayConflictRefusesBeforeMutation(t *testing.T) {
	g, q := graphForTest(t)
	source := graphOriginal(t, g, replayPacket(t, 100, false, false, "abcdef"), 7, 0, 6)
	graphRange(t, g, source, 0, 6, 0)
	retrans := graphOriginal(t, g, replayPacket(t, 100, false, false, "abcXef"), 1, 0, 6)
	before := q.used
	require.ErrorContains(t, g.replayRetainedPrefix(retrans, 6), "conflicting")
	require.Equal(t, before, q.used)
	require.Equal(t, int64(0), retrans.record.covered)
	require.Nil(t, retrans.record.edges)
	require.Nil(t, retrans.record.ranges)
	require.Equal(t, 1, g.owner(0).refs)
}
func TestMailGraphReplayNovelSuffixContributesOnce(t *testing.T) {
	for _, resolved := range []bool{false, true} {
		t.Run(map[bool]string{false: "pending", true: "resolved"}[resolved], func(t *testing.T) {
			g, q := graphForTest(t)
			source := graphOriginal(t, g, replayPacket(t, 100, false, false, "abc"), 7, 0, 3)
			graphRange(t, g, source, 0, 3, 0)
			retrans := graphOriginal(t, g, replayPacket(t, 100, false, false, "abcdef"), 2, 0, 6)
			require.NoError(t, g.replayRetainedPrefix(retrans, 3))
			require.EqualValues(t, 7, g.owner(0).common.(*mailGraphTestSnapshot).mask)
			if resolved {
				graphComplete(t, g, 0)
			}
			before := q.used
			err := g.assignRange(retrans, smtpOwnedRange{begin: 3, end: 5, transaction: 0, kind: smtpOwnershipTransaction})
			if resolved {
				require.Error(t, err)
				require.Equal(t, before, q.used)
				require.Equal(t, int64(3), retrans.record.covered)
				return
			}
			require.NoError(t, err)
			require.True(t, retrans.record.edges.contributed)
			common := g.owner(0).common
			require.EqualValues(t, 2, common.(*mailGraphTestSnapshot).mask)
			require.NoError(t, g.assignRange(retrans, smtpOwnedRange{begin: 5, end: 6, transaction: 0, kind: smtpOwnershipTransaction}))
			require.Same(t, common, g.owner(0).common)
		})
	}
}
func TestMailGraphReplayHolesDirectionsAndReleasedHistory(t *testing.T) {
	g, _ := graphForTest(t)
	first := graphOriginal(t, g, replayPacket(t, 100, false, false, "ab"), 7, 0, 2)
	graphRange(t, g, first, 0, 2, 0)
	last := graphOriginal(t, g, replayPacket(t, 104, false, false, "ef"), 7, 4, 6)
	graphRange(t, g, last, 4, 6, 0)
	opposite := graphServerOriginal(t, g, replayPacket(t, 102, false, true, "XX"), 7, 2, 4)
	require.NoError(t, g.assignRange(opposite, smtpOwnedRange{begin: 2, end: 4, kind: smtpOwnershipEncrypted}))
	target := graphOriginal(t, g, replayPacket(t, 100, false, false, "abcdef"), 1, 0, 6)
	require.NoError(t, g.replayRetainedPrefix(target, 6))
	require.Equal(t, smtpOwnershipTransaction, target.record.ranges.value.kind)
	require.Equal(t, smtpOwnershipUnavailable, target.record.ranges.next.value.kind)
	require.Equal(t, int64(2), target.record.ranges.next.value.begin)
	require.Equal(t, int64(4), target.record.ranges.next.value.end)
	require.Equal(t, smtpOwnershipTransaction, target.record.lastRange.value.kind)
	graphComplete(t, g, 0)
	require.NoError(t, g.closeOwnersThrough(0))
	for g.head != nil {
		lease, err := g.acquireReady(true)
		require.NoError(t, err)
		require.NotNil(t, lease)
		lease.release()
	}
	require.Nil(t, g.live)
	require.Nil(t, g.owner(0))
	late := graphOriginal(t, g, replayPacket(t, 100, false, false, "ab"), 1, 0, 2)
	require.NoError(t, g.replayRetainedPrefix(late, 2))
	require.Equal(t, smtpOwnershipUnavailable, late.record.ranges.value.kind)
	require.Nil(t, late.record.edges)
	require.Nil(t, g.owner(0))
}
func TestMailGraphStoreRetainedOverlapChecksLeasedWrapAndSYN(t *testing.T) {
	s, session := graphStoreForTest(t, MailBufferConfig{})
	require.NoError(t, s.enableGraph(session))
	// SYN occupies sequence fffffffe; its payload begins at ffffffff and wraps.
	info := replayPacket(t, 0xfffffffe, true, false, "abcdef")
	require.True(t, s.Buffer(session, info, time.Unix(10, 0)))
	require.NoError(t, s.syncGraphOwnership(session, func(capture.PacketInfo) (int, int64, int64, bool) { return 0, 0, 6, true }, &smtpOwnershipSnapshot{ranges: [2][]smtpOwnedRange{{{begin: 0, end: 6, transaction: 0, kind: smtpOwnershipTransaction}}, nil}}, true))
	require.EqualValues(t, 0, s.compareGraphRetainedOverlap(session, 0, 0, []byte("bcde")))
	require.EqualValues(t, 1, s.compareGraphRetainedOverlap(session, 0, 0, []byte("bcXe")))
	require.EqualValues(t, 0, s.compareGraphRetainedOverlap(session, 1, 0, []byte("XXXX")))
	require.NoError(t, s.resolveGraphOwner(session, 0, &types.EmailMetadata{Protocol: "SMTP"}, mailOwnerAccepted))
	lease, err := s.acquireGraphReady(session, true)
	require.NoError(t, err)
	require.NotNil(t, lease)
	require.EqualValues(t, 1, s.compareGraphRetainedOverlap(session, 0, 0, []byte("Xcde")), "blocked publication retains overlap evidence")
	lease.Release()
	require.EqualValues(t, 0, s.compareGraphRetainedOverlap(session, 0, 0, []byte("XXXX")), "released raw history supplies no evidence")
	s.closeGraph(session)
	s.End(session)
	require.Zero(t, s.Stats().RetainedBytes)
}
func TestMailGraphReplayQuotaRefusalDoesNotAcquireOwnerReference(t *testing.T) {
	g, q := graphForTest(t)
	source := graphOriginal(t, g, replayPacket(t, 100, false, false, "abc"), 7, 0, 3)
	graphRange(t, g, source, 0, 3, 0)
	target := graphOriginal(t, g, replayPacket(t, 100, false, false, "abc"), 1, 0, 3)
	before := q.used
	q.limit = before + mailGraphRangeBytes + mailGraphEdgeBytes - 1
	require.Error(t, g.replayRetainedPrefix(target, 3))
	require.Equal(t, before, q.used)
	require.Equal(t, 1, g.owner(0).refs)
	require.Nil(t, target.record.edges)
	require.Equal(t, int64(0), target.record.covered)
}

func TestMailGraphStoreReplaysRetiredPrefixThenClassifiesNovelSuffix(t *testing.T) {
	s, session := graphStoreForTest(t, MailBufferConfig{})
	require.NoError(t, s.enableGraph(session))
	mapping := func(info capture.PacketInfo) (int, int64, int64, bool) {
		return 0, 0, int64(len(info.Packet.TransportLayer().(*layers.TCP).Payload)), true
	}
	require.True(t, s.Buffer(session, replayPacket(t, 100, false, false, "abc"), time.Unix(10, 0)))
	require.NoError(t, s.syncGraphOwnership(session, mapping, &smtpOwnershipSnapshot{ranges: [2][]smtpOwnedRange{{{begin: 0, end: 3, transaction: 0, kind: smtpOwnershipTransaction}}, nil}}, true))
	owner := session.graph.owner(0)
	oldcommon := owner.common
	require.True(t, s.Buffer(session, replayPacket(t, 100, false, false, "abcdef"), time.Unix(10, 0)))
	require.NoError(t, s.syncGraphOwnership(session, mapping, &smtpOwnershipSnapshot{retired: [2]int64{3, 0}, ranges: [2][]smtpOwnedRange{{{begin: 3, end: 6, transaction: 0, kind: smtpOwnershipTransaction}}, nil}}, true))
	require.NotSame(t, oldcommon, owner.common, "novel suffix contributes the new original snapshot")
	require.Equal(t, 2, owner.refs)
	require.True(t, session.graph.tail.edges.contributed)
	require.Equal(t, int64(6), session.graph.tail.covered)
	require.NoError(t, s.resolveGraphOwner(session, 0, &types.EmailMetadata{Protocol: "SMTP"}, mailOwnerAccepted))
	require.NoError(t, s.closeGraphOwnersThrough(session, 0))
	for i := 0; i < 2; i++ {
		lease, err := s.acquireGraphReady(session, true)
		require.NoError(t, err)
		require.NotNil(t, lease)
		require.True(t, lease.graph.transactionOnly)
		lease.Release()
	}
	require.Nil(t, session.graph.owner(0))
	s.closeGraph(session)
	s.End(session)
	require.Zero(t, s.Stats().RetainedBytes)
}

func TestMailGraphStoreOverlapCountsUniqueConflictingBytes(t *testing.T) {
	s, session := graphStoreForTest(t, MailBufferConfig{})
	require.NoError(t, s.enableGraph(session))
	for i := 0; i < 2; i++ {
		require.True(t, s.Buffer(session, replayPacket(t, 100, false, false, "abcdef"), time.Unix(10, 0)))
	}
	require.NoError(t, s.registerGraphQueued(session, func(capture.PacketInfo) (int, int64, int64, bool) { return 0, 0, 6, true }))
	require.EqualValues(t, 2, s.compareGraphRetainedOverlap(session, 0, 100, []byte("aXcdYfNOVEL")))
	require.EqualValues(t, 0, s.compareGraphRetainedOverlap(session, 0, 106, []byte("NOVEL")))
	s.closeGraph(session)
	s.End(session)
	require.Zero(t, s.Stats().RetainedBytes)
}

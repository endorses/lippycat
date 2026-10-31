//go:build hunter || all

package email

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func requireMailGraphGauges(t *testing.T, s *MailBufferStore, originals, owners, unresolved, links, ranges, leases, pending int) {
	t.Helper()
	stats := s.Stats()
	require.Equal(t, originals, stats.GraphOriginals, "originals")
	require.Equal(t, owners, stats.GraphOwners, "owners")
	require.Equal(t, unresolved, stats.GraphUnresolvedOwners, "unresolved owners")
	require.Equal(t, links, stats.GraphOwnerLinks, "owner links")
	require.Equal(t, ranges, stats.GraphRanges, "ranges")
	require.Equal(t, leases, stats.GraphLeases, "leases")
	require.Equal(t, pending, stats.PendingSharedOriginals, "pending shared originals")
}

func TestMailGraphStatsRetainDetachedUsageThroughTerminalCleanup(t *testing.T) {
	for _, terminal := range []string{"end", "abort", "store_close"} {
		t.Run(terminal, func(t *testing.T) {
			s, session := graphStoreForTest(t, MailBufferConfig{})
			t.Cleanup(s.Close)
			requireMailGraphGauges(t, s, 0, 0, 0, 0, 0, 0, 0)
			require.True(t, s.Buffer(session, mailStorePacket("shared"), time.Unix(10, 0)))
			require.True(t, s.Buffer(session, mailStorePacket("later"), time.Unix(10, 0)))
			first := session.packets[0].Packet
			require.NoError(t, s.enableGraph(session))
			require.NoError(t, s.syncGraphOwnership(session, func(info capture.PacketInfo) (int, int64, int64, bool) {
				if info.Packet == first {
					return 0, 0, 20, true
				}
				return 0, 20, 30, true
			}, &smtpOwnershipSnapshot{ranges: [2][]smtpOwnedRange{{
				{begin: 0, end: 10, transaction: 0, kind: smtpOwnershipTransaction},
				{begin: 10, end: 30, transaction: 10, kind: smtpOwnershipTransaction},
			}, nil}}, true))
			requireMailGraphGauges(t, s, 2, 2, 2, 3, 3, 0, 1)
			require.NoError(t, s.resolveGraphOwner(session, 0, &types.EmailMetadata{Subject: "first private content"}, mailOwnerAccepted))
			requireMailGraphGauges(t, s, 2, 2, 1, 3, 3, 0, 1)
			require.NoError(t, s.resolveGraphOwner(session, 10, &types.EmailMetadata{Subject: "second private content"}, mailOwnerAccepted))
			// Ready originals have no pending semantic decision, even before
			// publication removes them from the ordered queue.
			requireMailGraphGauges(t, s, 2, 2, 0, 3, 3, 0, 0)
			lease, err := s.acquireGraphReady(session, true)
			require.NoError(t, err)
			require.NotNil(t, lease)
			t.Cleanup(lease.Release)
			requireMailGraphGauges(t, s, 2, 2, 0, 3, 3, 1, 0)
			before := s.Stats()
			require.Equal(t, before, s.Stats(), "reading gauges does not mutate retained accounting")
			switch terminal {
			case "end":
				s.End(session)
				s.closeGraph(session)
			case "abort":
				s.Abort(session, "integrity_failure")
				s.End(session)
			case "store_close":
				s.Close()
			}
			// Closing drops the queued original; the detached original and
			// its two summaries/ranges/edges remain live until producer release.
			requireMailGraphGauges(t, s, 1, 2, 0, 2, 2, 1, 0)
			require.Equal(t, 1, s.Stats().InFlightPackets)
			require.Positive(t, s.Stats().RetainedMetadataBytes)
			lease.Release()
			lease.Release()
			requireMailGraphGauges(t, s, 0, 0, 0, 0, 0, 0, 0)
			require.Zero(t, s.Stats().RetainedBytes)
			require.Zero(t, s.Stats().ActiveBuffers)
		})
	}
}

func TestMailGraphStatsIncompleteCoverageAndIndependentLease(t *testing.T) {
	s, session := graphStoreForTest(t, MailBufferConfig{})
	t.Cleanup(s.Close)
	require.True(t, s.Buffer(session, mailStorePacket("shared with unclassified tail"), time.Unix(10, 0)))
	require.NoError(t, s.enableGraph(session))
	mapping := func(capture.PacketInfo) (int, int64, int64, bool) { return 0, 0, 25, true }
	view := &smtpOwnershipSnapshot{ranges: [2][]smtpOwnedRange{{
		{begin: 0, end: 10, transaction: 0, kind: smtpOwnershipTransaction},
		{begin: 10, end: 20, transaction: 10, kind: smtpOwnershipTransaction},
	}, nil}}
	require.NoError(t, s.syncGraphOwnership(session, mapping, view, true))
	requireMailGraphGauges(t, s, 1, 2, 2, 2, 2, 0, 1)
	view.ranges[0] = append(view.ranges[0], smtpOwnedRange{begin: 20, end: 25, kind: smtpOwnershipControl})
	require.NoError(t, s.syncGraphOwnership(session, mapping, view, true))
	// Independent packet authority may detach without resolving semantic
	// owners. The owners remain visible, while the original is no longer queued.
	lease, err := s.acquireGraphReady(session, true, true)
	require.NoError(t, err)
	require.NotNil(t, lease)
	t.Cleanup(lease.Release)
	requireMailGraphGauges(t, s, 1, 2, 2, 2, 3, 1, 0)
	s.Close()
	requireMailGraphGauges(t, s, 1, 2, 2, 2, 3, 1, 0)
	lease.Release()
	requireMailGraphGauges(t, s, 0, 0, 0, 0, 0, 0, 0)
}

func TestMailGraphStatsResolvedOwnersStillWaitForCoverage(t *testing.T) {
	s, session := graphStoreForTest(t, MailBufferConfig{})
	t.Cleanup(s.Close)
	require.True(t, s.Buffer(session, mailStorePacket("unclassified suffix"), time.Unix(10, 0)))
	require.NoError(t, s.enableGraph(session))
	require.NoError(t, s.syncGraphOwnership(session, func(capture.PacketInfo) (int, int64, int64, bool) {
		return 0, 0, 25, true
	}, &smtpOwnershipSnapshot{ranges: [2][]smtpOwnedRange{{
		{begin: 0, end: 10, transaction: 0, kind: smtpOwnershipTransaction},
		{begin: 10, end: 20, transaction: 10, kind: smtpOwnershipTransaction},
	}, nil}}, true))
	require.NoError(t, s.resolveGraphOwner(session, 0, nil, mailOwnerUnavailable))
	require.NoError(t, s.resolveGraphOwner(session, 10, nil, mailOwnerRejected))
	requireMailGraphGauges(t, s, 1, 2, 0, 2, 2, 0, 1)
	s.Close()
	requireMailGraphGauges(t, s, 0, 0, 0, 0, 0, 0, 0)
}

//go:build hunter || all

package email

import (
	"fmt"
	"math"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

type mailGraphTestQuota struct {
	used, limit, peak, releases int
	closed                      bool
}

func (q *mailGraphTestQuota) Grow(n int) bool {
	if q.closed || n < 0 || n > q.limit-q.used {
		return false
	}
	q.used += n
	q.peak = max(q.peak, q.used)
	return true
}
func (q *mailGraphTestQuota) Shrink(n int) bool {
	if q.closed || n < 0 || n > q.used {
		return false
	}
	q.used -= n
	return true
}
func (q *mailGraphTestQuota) Release() {
	if !q.closed {
		q.used = 0
		q.closed = true
		q.releases++
	}
}

type mailGraphTestSnapshot struct {
	mask uint64
	size int
}

func (s *mailGraphTestSnapshot) Bytes() int { return s.size }
func (s *mailGraphTestSnapshot) Intersect(other MailSelectionSnapshot, limit int) (MailSelectionSnapshot, error) {
	n, ok := other.(*mailGraphTestSnapshot)
	if !ok || limit < s.size {
		return nil, fmt.Errorf("snapshot reservation too small")
	}
	return &mailGraphTestSnapshot{s.mask & n.mask, s.size}, nil
}

// A smaller intersection verifies that the graph retains the returned charge,
// rather than charging the entire preflight bound for the owner's lifetime.
type mailGraphShrinkingSnapshot struct{ size int }

func (s *mailGraphShrinkingSnapshot) Bytes() int { return s.size }
func (s *mailGraphShrinkingSnapshot) Intersect(other MailSelectionSnapshot, limit int) (MailSelectionSnapshot, error) {
	n, ok := other.(*mailGraphShrinkingSnapshot)
	if !ok {
		return nil, fmt.Errorf("unexpected snapshot")
	}
	size := min(s.size, n.size) / 2
	if size > limit {
		return nil, fmt.Errorf("snapshot limit")
	}
	return &mailGraphShrinkingSnapshot{size}, nil
}

func graphForTest(t *testing.T) (*mailOwnershipGraph, *mailGraphTestQuota) {
	t.Helper()
	q := &mailGraphTestQuota{limit: 1 << 20}
	g, err := newMailOwnershipGraph(q, 2048)
	require.NoError(t, err)
	t.Cleanup(func() { g.close(); require.Zero(t, q.used); require.Equal(t, 1, q.releases) })
	return g, q
}
func graphOriginal(t *testing.T, g *mailOwnershipGraph, info capture.PacketInfo, mask uint64, begin, end int64) mailOriginalRef {
	t.Helper()
	r, err := g.registerOriginal(info, &mailGraphTestSnapshot{mask, 16}, 0, begin, end)
	require.NoError(t, err)
	return r
}
func graphServerOriginal(t *testing.T, g *mailOwnershipGraph, info capture.PacketInfo, mask uint64, begin, end int64) mailOriginalRef {
	t.Helper()
	r, err := g.registerOriginal(info, &mailGraphTestSnapshot{mask, 16}, 1, begin, end)
	require.NoError(t, err)
	return r
}
func graphRange(t *testing.T, g *mailOwnershipGraph, r mailOriginalRef, begin, end, owner int64) {
	t.Helper()
	require.NoError(t, g.assignRange(r, smtpOwnedRange{begin: begin, end: end, transaction: owner, kind: smtpOwnershipTransaction}))
}
func graphComplete(t *testing.T, g *mailOwnershipGraph, id int64) {
	t.Helper()
	require.NoError(t, g.resolveOwner(id, &types.EmailMetadata{Protocol: "SMTP", MailFrom: fmt.Sprint(id), Command: "DATA_COMPLETE"}, mailOwnerAccepted))
}

func TestMailOwnershipGraphSharesOneOriginalAcrossOwners(t *testing.T) {
	for _, count := range []int{2, 3} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			g, q := graphForTest(t)
			info := mailStorePacket("one retained original")
			ref := graphOriginal(t, g, info, 7, 0, int64(count*10))
			for i := 0; i < count; i++ {
				graphRange(t, g, ref, int64(i*10), int64((i+1)*10), int64(i))
			}
			// Resolve out of native order. The pending earlier owner keeps the whole
			// shared original blocked rather than publishing its first selected fragment.
			for i := count - 1; i > 0; i-- {
				graphComplete(t, g, int64(i))
				lease, err := g.acquireReady(true)
				require.NoError(t, err)
				require.Nil(t, lease)
			}
			graphComplete(t, g, 0)
			lease, err := g.acquireReady(true)
			require.NoError(t, err)
			require.NotNil(t, lease)
			packet, snapshot, ok := lease.packet()
			require.True(t, ok)
			require.Same(t, info.Packet, packet.Packet)
			require.Same(t, ref.record.snapshot, snapshot)
			require.Equal(t, &info.Packet.Data()[0], &packet.Packet.Data()[0])
			require.Len(t, lease.owners, count)
			require.True(t, lease.transactionOnly)
			require.Equal(t, mailOwnerAccepted, lease.verdict)
			for i, owner := range lease.owners {
				require.Equal(t, fmt.Sprint(i), owner.Metadata.MailFrom)
				require.EqualValues(t, 7, owner.Common.(*mailGraphTestSnapshot).mask)
			}
			require.Nil(t, g.head)
			again, err := g.acquireReady(true)
			require.NoError(t, err)
			require.Nil(t, again)
			before := q.used
			require.NoError(t, g.closeOwnersThrough(int64(count-1)))
			require.Equal(t, before, q.used, "leased owners remain charged after native close")
			lease.release()
			require.Equal(t, mailGraphBytes, q.used)
			require.Nil(t, g.owners)
			lease.release()
			require.Equal(t, mailGraphBytes, q.used)
			_, _, ok = lease.packet()
			require.False(t, ok)
		})
	}
}
func TestMailOwnershipGraphIntersectsEveryContributionBeforeCompletion(t *testing.T) {
	g, _ := graphForTest(t)
	a := graphOriginal(t, g, mailStorePacket("a"), 7, 0, 10)
	b := graphOriginal(t, g, mailStorePacket("b"), 3, 10, 30)
	c := graphOriginal(t, g, mailStorePacket("c"), 6, 30, 40)
	graphRange(t, g, a, 0, 10, 0)
	graphRange(t, g, b, 10, 20, 0)
	graphRange(t, g, b, 20, 30, 0) // one edge despite two classified portions
	graphRange(t, g, c, 30, 40, 0)
	require.Equal(t, 3, g.owner(0).refs)
	require.EqualValues(t, 2, g.owner(0).common.(*mailGraphTestSnapshot).mask)
	graphComplete(t, g, 0)
	for _, ref := range []mailOriginalRef{a, b, c} {
		lease, err := g.acquireReady(true)
		require.NoError(t, err)
		require.NotNil(t, lease)
		require.Equal(t, ref.id, lease.original.id)
		require.EqualValues(t, 2, lease.owners[0].Common.(*mailGraphTestSnapshot).mask)
		lease.release()
	}
	require.NotNil(t, g.owner(0), "completion alone must not retire native reply association")
	require.NoError(t, g.closeOwnersThrough(0))
	require.Nil(t, g.owner(0))
}
func TestMailOwnershipGraphPartialCoverageAndQueueOrder(t *testing.T) {
	g, _ := graphForTest(t)
	head := graphOriginal(t, g, mailStorePacket("first"), 1, 0, 10)
	next := graphOriginal(t, g, mailStorePacket("second"), 1, 10, 20)
	graphRange(t, g, head, 0, 5, 0)
	graphRange(t, g, next, 10, 20, 1)
	graphComplete(t, g, 1)
	lease, err := g.acquireReady(true)
	require.NoError(t, err)
	require.Nil(t, lease, "an incomplete earlier original cannot be skipped")
	graphComplete(t, g, 0)
	lease, err = g.acquireReady(true)
	require.NoError(t, err)
	require.Nil(t, lease, "completion does not imply full original classification")
	// Further classification for the already contributing original cannot widen
	// the common proof, and is permitted even after parser completion.
	graphRange(t, g, head, 5, 10, 0)
	lease, err = g.acquireReady(true)
	require.NoError(t, err)
	require.Equal(t, head.id, lease.original.id)
	lease.release()
	lease, err = g.acquireReady(true)
	require.NoError(t, err)
	require.Equal(t, next.id, lease.original.id)
	lease.release()
}
func TestMailOwnershipGraphRefusesLateAndForeignContributions(t *testing.T) {
	g, q := graphForTest(t)
	foreign, _ := graphForTest(t)
	ref := graphOriginal(t, g, mailStorePacket("first"), 7, 0, 5)
	other := graphOriginal(t, foreign, mailStorePacket("foreign"), 7, 0, 5)
	before := q.used
	require.Error(t, g.assignRange(other, smtpOwnedRange{begin: 0, end: 5, kind: smtpOwnershipControl}))
	require.Equal(t, before, q.used)
	forged := ref
	forged.id++
	require.Error(t, g.assignRange(forged, smtpOwnedRange{begin: 0, end: 5, kind: smtpOwnershipControl}))
	graphRange(t, g, ref, 0, 5, 0)
	graphComplete(t, g, 0)
	late := graphOriginal(t, g, mailStorePacket("late"), 7, 0, 5)
	before = q.used
	require.Error(t, g.assignRange(late, smtpOwnedRange{begin: 0, end: 5, transaction: 0, kind: smtpOwnershipTransaction}))
	require.Equal(t, before, q.used)
	require.Equal(t, int64(0), late.record.covered)
	require.NoError(t, g.closeOwnersThrough(0))
	lease, err := g.acquireReady(true)
	require.NoError(t, err)
	lease.release()
	require.Nil(t, g.owner(0))
	require.Error(t, g.assignRange(late, smtpOwnedRange{begin: 0, end: 5, transaction: 0, kind: smtpOwnershipTransaction}), "retired owner must not be recreated")
	require.Error(t, g.assignRange(ref, smtpOwnedRange{begin: 0, end: 5, kind: smtpOwnershipControl}), "retired original reference must not be reusable")
	require.Error(t, g.closeOwnersThrough(-1))
}
func TestMailOwnershipGraphMetadataAndLocalVerdictsRemainTruthful(t *testing.T) {
	for _, verdict := range []mailOwnerVerdict{mailOwnerUnavailable, mailOwnerRejected, mailOwnerAccepted} {
		t.Run(fmt.Sprint(verdict), func(t *testing.T) {
			g, _ := graphForTest(t)
			ref := graphOriginal(t, g, mailStorePacket("shared"), 3, 0, 10)
			graphRange(t, g, ref, 0, 5, 0)
			graphRange(t, g, ref, 5, 10, 5)
			m := &types.EmailMetadata{Protocol: "SMTP", MailFrom: "original", RcptTo: []string{"first"}, IMAPFlags: []string{"seen"}, Subject: "subject", BodyPreview: "bounded body"}
			require.NoError(t, g.resolveOwner(0, m, mailOwnerAccepted))
			require.NoError(t, g.resolveOwner(5, m, verdict))
			m.MailFrom = "changed"
			m.RcptTo[0] = "changed"
			m.IMAPFlags[0] = "changed"
			lease, err := g.acquireReady(true)
			require.NoError(t, err)
			require.NotNil(t, lease)
			require.Equal(t, verdict, lease.verdict)
			for _, summary := range lease.owners {
				require.Equal(t, "original", summary.Metadata.MailFrom)
				require.Equal(t, []string{"first"}, summary.Metadata.RcptTo)
				require.Equal(t, []string{"seen"}, summary.Metadata.IMAPFlags)
			}
			lease.release()
		})
	}
}
func TestMailOwnershipGraphControlAndUnavailableRequireIndependentVerdict(t *testing.T) {
	for _, kind := range []smtpOwnershipKind{smtpOwnershipControl, smtpOwnershipUnavailable, smtpOwnershipEncrypted} {
		for _, allowed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/%t", kind, allowed), func(t *testing.T) {
				g, _ := graphForTest(t)
				ref := graphOriginal(t, g, mailStorePacket("control"), 1, 0, 10)
				require.NoError(t, g.assignRange(ref, smtpOwnedRange{begin: 0, end: 5, kind: kind}))
				graphRange(t, g, ref, 5, 10, 0)
				graphComplete(t, g, 0)
				lease, err := g.acquireReady(allowed)
				require.NoError(t, err)
				require.NotNil(t, lease)
				require.False(t, lease.transactionOnly)
				expected := mailOwnerRejected
				if allowed {
					expected = mailOwnerAccepted
				}
				require.Equal(t, expected, lease.verdict)
				lease.release()
			})
		}
	}
	g, _ := graphForTest(t)
	graphOriginal(t, g, mailStorePacket("ACK"), 1, 8, 8)
	lease, err := g.acquireReady(false)
	require.NoError(t, err)
	require.NotNil(t, lease)
	require.Empty(t, lease.owners)
	require.Equal(t, mailOwnerRejected, lease.verdict)
	lease.release()
}
func TestMailOwnershipGraphExactQuotaRefusalIsAtomic(t *testing.T) {
	q := &mailGraphTestQuota{limit: mailGraphBytes - 1}
	g, err := newMailOwnershipGraph(q, 16)
	require.Error(t, err)
	require.Nil(t, g)
	require.Zero(t, q.used)
	q.limit = mailGraphBytes
	g, err = newMailOwnershipGraph(q, 16)
	require.NoError(t, err)
	defer g.close()
	_, err = g.registerOriginal(mailStorePacket("x"), &mailGraphTestSnapshot{7, 16}, 0, 0, 10)
	require.Error(t, err)
	require.Zero(t, g.nextID)
	require.Equal(t, mailGraphBytes, q.used)
	q.limit += mailGraphOriginalBytes
	ref := graphOriginal(t, g, mailStorePacket("x"), 7, 0, 10)
	before := q.used
	descriptor := mailGraphRangeBytes + mailGraphEdgeBytes + mailGraphOwnerBytes
	q.limit = before + descriptor + 15
	require.Error(t, g.assignRange(ref, smtpOwnedRange{begin: 0, end: 10, transaction: 0, kind: smtpOwnershipTransaction}))
	require.Equal(t, before, q.used)
	require.Nil(t, g.owner(0))
	require.Nil(t, ref.record.ranges)
	require.Equal(t, int64(0), ref.record.covered)
	q.limit++
	graphRange(t, g, ref, 0, 10, 0)
	require.Equal(t, q.limit, q.used)
	metadata := &types.EmailMetadata{Protocol: "SMTP"}
	metadataBytes, ok := mailGraphMetadataBytes(metadata, 2048)
	require.True(t, ok)
	g.limit = 2048
	q.limit = q.used + metadataBytes - 1
	require.Error(t, g.resolveOwner(0, metadata, mailOwnerAccepted))
	require.False(t, g.owner(0).resolved)
	q.limit++
	require.NoError(t, g.resolveOwner(0, metadata, mailOwnerAccepted))
	require.Equal(t, q.limit, q.used)
	before = q.used
	q.limit = before + mailGraphLeaseBytes + mailGraphSummaryBytes - 1
	lease, err := g.acquireReady(true)
	require.Error(t, err)
	require.Nil(t, lease)
	require.Same(t, ref.record, g.head)
	require.Equal(t, before, q.used)
	q.limit++
	lease, err = g.acquireReady(true)
	require.NoError(t, err)
	require.NotNil(t, lease)
	require.Equal(t, q.limit, q.used)
	lease.release()
}
func TestMailOwnershipGraphIntersectionReservesOnlySmallerInput(t *testing.T) {
	g, q := graphForTest(t)
	ref := graphOriginal(t, g, mailStorePacket("small proof"), 7, 0, 10)
	before := q.used
	// The configured per-operation maximum is far larger than the remaining
	// envelope. The actual 16-byte intersection still has exactly enough room.
	q.limit = before + mailGraphRangeBytes + mailGraphEdgeBytes + mailGraphOwnerBytes + 16
	require.Greater(t, g.limit, 16)
	graphRange(t, g, ref, 0, 10, 0)
	require.Equal(t, q.limit, q.used)
	require.EqualValues(t, 7, g.owner(0).common.(*mailGraphTestSnapshot).mask)
}

func TestMailOwnershipGraphChargesReturnedCommonRepresentation(t *testing.T) {
	g, q := graphForTest(t)
	a, err := g.registerOriginal(mailStorePacket("a"), &mailGraphShrinkingSnapshot{32}, 0, 0, 5)
	require.NoError(t, err)
	b, err := g.registerOriginal(mailStorePacket("b"), &mailGraphShrinkingSnapshot{32}, 0, 5, 10)
	require.NoError(t, err)
	graphRange(t, g, a, 0, 5, 0)
	require.Equal(t, 16, g.owner(0).commonBytes)
	graphRange(t, g, b, 5, 10, 0)
	require.Equal(t, 8, g.owner(0).commonBytes)
	expected := mailGraphBytes + 2*mailGraphOriginalBytes + 2*mailGraphRangeBytes + 2*mailGraphEdgeBytes + mailGraphOwnerBytes + 8
	require.Equal(t, expected, q.used)
	require.Equal(t, expected, g.bytes)
}

func TestMailOwnershipGraphClosePinsBlockedPublication(t *testing.T) {
	g, q := graphForTest(t)
	ref := graphOriginal(t, g, mailStorePacket("blocked publisher"), 1, 0, 10)
	graphRange(t, g, ref, 0, 10, 0)
	graphComplete(t, g, 0)
	lease, err := g.acquireReady(true)
	require.NoError(t, err)
	before := q.used
	g.close()
	require.Equal(t, before, q.used)
	require.False(t, q.closed)
	require.NotNil(t, g.owner(0))
	packet, _, ok := lease.packet()
	require.True(t, ok)
	require.Same(t, ref.record.info.Packet, packet.Packet)
	require.Error(t, g.resolveOwner(0, nil, mailOwnerUnavailable))
	_, err = g.registerOriginal(mailStorePacket("late"), &mailGraphTestSnapshot{1, 16}, 0, 0, 1)
	require.Error(t, err)
	lease.release()
	require.True(t, q.closed)
	require.Zero(t, q.used)
	require.Nil(t, g.owners)
	require.Nil(t, ref.record.info.Packet)
	require.Nil(t, ref.record.snapshot)
	g.close()
	lease.release()
	require.Equal(t, 1, q.releases)
}
func TestMailOwnershipGraphRejectsMalformedAndExhaustedInputs(t *testing.T) {
	g, q := graphForTest(t)
	snapshot := &mailGraphTestSnapshot{1, 16}
	info := mailStorePacket("x")
	_, err := g.registerOriginal(capture.PacketInfo{}, snapshot, 0, 0, 1)
	require.Error(t, err)
	for _, args := range [][3]int64{{-1, 0, 1}, {2, 0, 1}, {0, -1, 1}, {0, 2, 1}} {
		_, err := g.registerOriginal(info, snapshot, int(args[0]), args[1], args[2])
		require.Error(t, err)
	}
	_, err = g.registerOriginal(info, nil, 0, 0, 1)
	require.Error(t, err)
	ref := graphOriginal(t, g, info, 1, 0, 10)
	before := q.used
	require.False(t, g.charge(math.MaxInt))
	require.Equal(t, before, q.used)
	for _, r := range []smtpOwnedRange{{begin: -1, end: 1}, {begin: 1, end: 2}, {begin: 0, end: 0}, {begin: 0, end: 11}, {begin: 0, end: 1, kind: 99}, {begin: 0, end: 1, kind: smtpOwnershipTransaction, transaction: -1}} {
		require.Error(t, g.assignRange(ref, r))
		require.Equal(t, before, q.used)
	}
	graphRange(t, g, ref, 0, 5, 0)
	before = q.used
	require.Error(t, g.assignRange(ref, smtpOwnedRange{begin: 4, end: 6, kind: smtpOwnershipControl}))
	require.Equal(t, before, q.used)
	require.Error(t, g.resolveOwner(0, nil, mailOwnerAccepted))
	require.Error(t, g.resolveOwner(0, &types.EmailMetadata{BodySize: -1}, mailOwnerAccepted))
	require.Error(t, g.resolveOwner(0, nil, 99))
	require.False(t, g.owner(0).resolved)
	g.nextID = math.MaxUint64
	_, err = g.registerOriginal(info, snapshot, 0, 0, 1)
	require.Error(t, err)
}
func TestMailOwnershipGraphFailedCommonIntersectionKeepsEarlierEvidence(t *testing.T) {
	g, q := graphForTest(t)
	a := graphOriginal(t, g, mailStorePacket("a"), 7, 0, 5)
	graphRange(t, g, a, 0, 5, 0)
	b := graphOriginal(t, g, mailStorePacket("b"), 3, 5, 10)
	old := g.owner(0).common
	before := q.used
	g.limit = 15
	require.Error(t, g.assignRange(b, smtpOwnedRange{begin: 5, end: 10, kind: smtpOwnershipTransaction, transaction: 0}))
	require.Same(t, old, g.owner(0).common)
	require.Equal(t, 1, g.owner(0).refs)
	require.Equal(t, before, q.used)
	require.Equal(t, int64(5), b.record.covered)
}

func TestMailOwnershipGraphNativeReplyKeepsCompletedCommonAndCaptureOrder(t *testing.T) {
	g, q := graphForTest(t)
	message := graphOriginal(t, g, mailStorePacket("message"), 2, 0, 5)
	graphRange(t, g, message, 0, 5, 0)
	graphComplete(t, g, 0)
	common := g.owner(0).common
	commonBytes := g.owner(0).commonBytes
	// A later reply sees additional lifetimes and cannot add them to the old
	// message proof. Another reply lacks the old lifetime and cannot replace it.
	firstInfo := mailStorePacket("250 first")
	first := graphServerOriginal(t, g, firstInfo, 7, 100, 105)
	secondInfo := mailStorePacket("250 second")
	second := graphServerOriginal(t, g, secondInfo, 1, 105, 110)
	before := q.used
	q.limit = before + mailGraphRangeBytes + mailGraphEdgeBytes - 1
	value := smtpOwnedRange{begin: 100, end: 105, transaction: 0, kind: smtpOwnershipTransaction}
	require.Error(t, g.assignReplyRange(first, value))
	require.Equal(t, before, q.used)
	require.Equal(t, 1, g.owner(0).refs)
	require.Equal(t, int64(100), first.record.covered)
	q.limit++
	require.NoError(t, g.assignReplyRange(first, value))
	require.Equal(t, q.limit, q.used, "a reply charges only its range and edge")
	q.limit = 1 << 20
	require.NoError(t, g.assignReplyRange(second, smtpOwnedRange{begin: 105, end: 110, transaction: 0, kind: smtpOwnershipTransaction}))
	require.Same(t, common, g.owner(0).common)
	require.Equal(t, commonBytes, g.owner(0).commonBytes)
	require.EqualValues(t, 2, g.owner(0).common.(*mailGraphTestSnapshot).mask)
	require.Equal(t, 3, g.owner(0).refs)
	lease, err := g.acquireReady(true)
	require.NoError(t, err)
	require.Equal(t, message.id, lease.original.id)
	lease.release()
	require.NoError(t, g.closeOwnersThrough(0))
	require.Equal(t, 2, g.owner(0).refs, "native close preserves queued reply summaries")
	for _, ref := range []mailOriginalRef{first, second} {
		lease, err = g.acquireReady(true)
		require.NoError(t, err)
		require.Equal(t, ref.id, lease.original.id)
		packet, snapshot, ok := lease.packet()
		require.True(t, ok)
		require.Same(t, ref.record.info.Packet, packet.Packet)
		require.Same(t, ref.record.snapshot, snapshot)
		require.Same(t, common, lease.owners[0].Common)
		require.Equal(t, mailOwnerAccepted, lease.verdict)
		require.NotNil(t, g.owner(0), "leased reply retains its completed owner")
		lease.release()
	}
	require.Nil(t, g.owner(0))
	require.Equal(t, mailGraphBytes, q.used)
}

func TestMailOwnershipGraphNativeReplyRequiresOpenNativeAssociation(t *testing.T) {
	g, q := graphForTest(t)
	message := graphOriginal(t, g, mailStorePacket("message"), 2, 0, 5)
	graphRange(t, g, message, 0, 5, 0)
	reply := graphServerOriginal(t, g, mailStorePacket("reply"), 7, 100, 105)
	before := q.used
	for _, value := range []smtpOwnedRange{
		{begin: 100, end: 105, kind: smtpOwnershipControl},
		{begin: 100, end: 105, kind: smtpOwnershipUnavailable},
		{begin: 100, end: 105, kind: smtpOwnershipEncrypted},
		{begin: 100, end: 105, transaction: 99, kind: smtpOwnershipTransaction},
	} {
		require.Error(t, g.assignReplyRange(reply, value))
		require.Equal(t, before, q.used)
		require.Nil(t, reply.record.edges)
	}
	// Native proof can arrive before the parser completes. It must not
	// intersect the completed message common proof with later reply policy.
	common := g.owner(0).common
	require.NoError(t, g.assignReplyRange(reply, smtpOwnedRange{begin: 100, end: 102, transaction: 0, kind: smtpOwnershipTransaction}))
	require.Same(t, common, g.owner(0).common)
	lease, err := g.acquireReady(true)
	require.NoError(t, err)
	require.Nil(t, lease)
	// Even a known native association cannot change the owner's local rejection.
	require.NoError(t, g.resolveOwner(0, &types.EmailMetadata{Protocol: "SMTP"}, mailOwnerRejected))
	client := graphOriginal(t, g, mailStorePacket("client cannot supply reply association"), 7, 200, 205)
	before = q.used
	require.Error(t, g.assignReplyRange(client, smtpOwnedRange{begin: 200, end: 205, transaction: 0, kind: smtpOwnershipTransaction}))
	require.Equal(t, before, q.used)
	require.Nil(t, client.record.edges)
	require.NoError(t, g.assignRange(client, smtpOwnedRange{begin: 200, end: 205, kind: smtpOwnershipControl}))
	require.NoError(t, g.assignReplyRange(reply, smtpOwnedRange{begin: 102, end: 103, transaction: 0, kind: smtpOwnershipTransaction}))
	require.NoError(t, g.closeOwnersThrough(0))
	before = q.used
	require.Error(t, g.assignReplyRange(reply, smtpOwnedRange{begin: 103, end: 105, transaction: 0, kind: smtpOwnershipTransaction}), "native-closed owners reject even an existing reply edge")
	require.Equal(t, before, q.used)
	// A reference-only edge cannot turn later bytes into a novel contribution
	// after completion. Unavailable bytes can still finish the bounded record.
	require.Error(t, g.assignRange(reply, smtpOwnedRange{begin: 103, end: 105, transaction: 0, kind: smtpOwnershipTransaction}))
	require.NoError(t, g.assignRange(reply, smtpOwnedRange{begin: 103, end: 105, kind: smtpOwnershipUnavailable}))
	for _, ref := range []mailOriginalRef{message, reply} {
		lease, err := g.acquireReady(true)
		require.NoError(t, err)
		require.Equal(t, ref.id, lease.original.id)
		require.Equal(t, mailOwnerRejected, lease.verdict)
		lease.release()
	}
	require.Nil(t, g.owner(0))
	clientLease, err := g.acquireReady(false)
	require.NoError(t, err)
	require.NotNil(t, clientLease)
	require.Equal(t, client.id, clientLease.original.id)
	require.Equal(t, mailOwnerRejected, clientLease.verdict)
	clientLease.release()
	late := graphServerOriginal(t, g, mailStorePacket("retired reply"), 7, 105, 110)
	before = q.used
	require.Error(t, g.assignReplyRange(late, smtpOwnedRange{begin: 105, end: 110, transaction: 0, kind: smtpOwnershipTransaction}))
	require.Equal(t, before, q.used)
	require.Nil(t, g.owner(0), "reply reference cannot recreate retired ownership")
}

func TestMailOwnershipGraphIndependentBranchPreservesPendingCommon(t *testing.T) {
	g, _ := graphForTest(t)
	first := graphOriginal(t, g, mailStorePacket("first"), 3, 0, 10)
	graphRange(t, g, first, 0, 10, 0)
	denied, err := g.acquireReady(false, true)
	require.Error(t, err)
	require.Nil(t, denied)
	lease, err := g.acquireReady(true, true)
	require.NoError(t, err)
	require.NotNil(t, lease)
	require.Empty(t, lease.owners, "independent branch cannot borrow mutable pending common snapshots")
	previous := g.owner(0).common
	second := graphOriginal(t, g, mailStorePacket("second"), 1, 10, 20)
	graphRange(t, g, second, 10, 20, 0)
	require.NotSame(t, previous, g.owner(0).common)
	require.EqualValues(t, 1, g.owner(0).common.(*mailGraphTestSnapshot).mask, "earlier detached raw still constrained the completed owner")
	lease.release()
	other, err := g.acquireReady(true, true)
	require.NoError(t, err)
	require.NotNil(t, other)
	other.release()
	require.NoError(t, g.closeOwnersThrough(0))
	require.NotNil(t, g.owner(0), "native closure cannot retire the parser's unresolved completion identity")
	require.NoError(t, g.resolveOwner(0, &types.EmailMetadata{Subject: "complete"}, mailOwnerAccepted))
	require.Nil(t, g.owner(0), "resolved native-closed owner retires after all originals/leases settle")
}

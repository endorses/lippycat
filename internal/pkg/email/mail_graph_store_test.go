//go:build hunter || all

package email

import (
	"fmt"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func graphStoreForTest(t *testing.T, cfg MailBufferConfig) (*MailBufferStore, *MailBufferSession) {
	t.Helper()
	s := mailStore(t, cfg)
	require.NoError(t, s.SetSelectionProvider(&selectionTestProvider{snapshot: func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
		return &mailGraphTestSnapshot{mask: 7, size: 16}, nil
	}}))
	session := s.Open(MailSessionKey{Flow: "graph"}, time.Unix(10, 0))
	require.NotNil(t, session)
	return s, session
}
func TestMailGraphStoreBorrowsAndTransfersExactlyOneOriginal(t *testing.T) {
	s, session := graphStoreForTest(t, MailBufferConfig{})
	info := mailStorePacket("one retained original")
	require.True(t, s.Buffer(session, info, time.Unix(10, 0)))
	original := session.packets[0].Packet
	initial := s.Stats()
	require.NoError(t, s.enableGraph(session))
	mapping := func(capture.PacketInfo) (int, int64, int64, bool) { return 0, 0, 20, true }
	view := &smtpOwnershipSnapshot{ranges: [2][]smtpOwnedRange{{{begin: 0, end: 10, transaction: 0, kind: smtpOwnershipTransaction}, {begin: 10, end: 20, transaction: 10, kind: smtpOwnershipTransaction}}, nil}}
	require.NoError(t, s.syncGraphOwnership(session, mapping, view, true))
	charge := s.Stats().RetainedMetadataBytes
	require.NoError(t, s.syncGraphOwnership(session, mapping, view, true))
	require.Equal(t, charge, s.Stats().RetainedMetadataBytes)
	require.Same(t, original, session.graph.head.info.Packet)
	require.Equal(t, initial.RetainedBytes+charge-initial.RetainedMetadataBytes, s.Stats().RetainedBytes)
	require.NoError(t, s.resolveGraphOwner(session, 0, &types.EmailMetadata{Protocol: "SMTP"}, mailOwnerAccepted))
	lease, err := s.acquireGraphReady(session, true)
	require.NoError(t, err)
	require.Nil(t, lease)
	require.NoError(t, s.resolveGraphOwner(session, 10, &types.EmailMetadata{Protocol: "SMTP"}, mailOwnerAccepted))
	lease, err = s.acquireGraphReady(session, true)
	require.NoError(t, err)
	require.NotNil(t, lease)
	require.Len(t, lease.graph.owners, 2)
	require.True(t, lease.graph.transactionOnly)
	require.Same(t, original, lease.raw.Packets()[0].Packet)
	require.Equal(t, initial.TotalPackets, s.Stats().TotalPackets)
	require.EqualValues(t, 1, s.Stats().InFlightPackets)
	require.Empty(t, session.packets)
	s.End(session)
	s.closeGraph(session)
	require.Equal(t, 1, s.Stats().ActiveBuffers)
	require.Positive(t, s.Stats().RetainedMetadataBytes)
	lease.Release()
	lease.Release()
	require.Zero(t, s.Stats().ActiveBuffers)
	require.Zero(t, s.Stats().TotalPackets)
	require.Zero(t, s.Stats().RetainedBytes)
	require.Zero(t, s.Stats().RetainedMetadataBytes)
}
func TestMailGraphStoreQuotaRefusesWithoutCallbacks(t *testing.T) {
	for _, kind := range []string{"content", "session", "aggregate"} {
		t.Run(kind, func(t *testing.T) {
			cfg := MailBufferConfig{}
			switch kind {
			case "content":
				cfg.MaxContentBytes = mailGraphBytes + int(unsafe.Sizeof(mailGraphStoreQuota{}))
			case "session":
				cfg.MaxSessionBytes = uint64(mailGraphBytes+int(unsafe.Sizeof(mailGraphStoreQuota{}))) + mailSessionBytes(MailSessionKey{Flow: "graph"})
			case "aggregate":
				cfg.MaxBytes = uint64(mailGraphBytes+int(unsafe.Sizeof(mailGraphStoreQuota{}))) + mailSessionBytes(MailSessionKey{Flow: "graph"})
			}
			s, session := graphStoreForTest(t, cfg)
			called := false
			s.SetAbortHandler(session, func(string) { called = true })
			s.SetLossHandler(func(string, uint64) { called = true })
			require.NoError(t, s.enableGraph(session))
			before := s.Stats()
			q := session.graph.quota
			s.mu.Lock()
			accepted := q.Grow(1)
			s.mu.Unlock()
			require.False(t, accepted)
			require.Equal(t, before, s.Stats())
			require.False(t, called)
			s.End(session)
			s.closeGraph(session)
			require.Zero(t, s.Stats().RetainedBytes)
			require.Zero(t, s.Stats().ActiveBuffers)
		})
	}
}
func TestMailGraphStoreNormalEOFAllowsWorkerDrain(t *testing.T) {
	s, session := graphStoreForTest(t, MailBufferConfig{})
	require.NoError(t, s.enableGraph(session))
	require.True(t, s.WorkerStart(session))
	require.True(t, s.Buffer(session, mailStorePacket("reply"), time.Unix(10, 0)))
	s.End(session)
	require.NoError(t, s.syncGraphOwnership(session, func(capture.PacketInfo) (int, int64, int64, bool) { return 1, 0, 5, true }, &smtpOwnershipSnapshot{ranges: [2][]smtpOwnedRange{nil, {{begin: 0, end: 5, kind: smtpOwnershipControl}}}}, true))
	lease, err := s.acquireGraphReady(session, true)
	require.NoError(t, err)
	require.NotNil(t, lease)
	s.closeGraph(session)
	s.WorkerDone(session)
	require.Equal(t, 1, s.Stats().ActiveBuffers)
	lease.Release()
	require.Zero(t, s.Stats().ActiveBuffers)
	require.Zero(t, s.Stats().RetainedBytes)
}
func TestMailGraphStoreUnknownMappingFencesRegistration(t *testing.T) {
	s, session := graphStoreForTest(t, MailBufferConfig{})
	require.NoError(t, s.enableGraph(session))
	require.True(t, s.Buffer(session, mailStorePacket("first"), time.Unix(10, 0)))
	require.True(t, s.Buffer(session, mailStorePacket("second"), time.Unix(10, 0)))
	calls := 0
	require.NoError(t, s.registerGraphQueued(session, func(capture.PacketInfo) (int, int64, int64, bool) { calls++; return 0, 0, 0, false }))
	require.Equal(t, 1, calls)
	require.Nil(t, session.graph.head)
	s.closeGraph(session)
	s.End(session)
	require.Zero(t, s.Stats().RetainedBytes)
}

func TestMailGraphStoreLeasePinsAfterAbortAndClose(t *testing.T) {
	for _, mode := range []string{"abort", "close"} {
		t.Run(mode, func(t *testing.T) {
			s, session := graphStoreForTest(t, MailBufferConfig{})
			require.NoError(t, s.enableGraph(session))
			require.True(t, s.Buffer(session, mailStorePacket("control"), time.Unix(10, 0)))
			require.NoError(t, s.syncGraphOwnership(session, func(capture.PacketInfo) (int, int64, int64, bool) { return 0, 0, 7, true }, &smtpOwnershipSnapshot{ranges: [2][]smtpOwnedRange{{{begin: 0, end: 7, kind: smtpOwnershipControl}}, nil}}, false))
			lease, err := s.acquireGraphReady(session, false)
			require.NoError(t, err)
			require.NotNil(t, lease)
			require.Equal(t, mailOwnerRejected, lease.graph.verdict)
			original := lease.raw.Packets()[0].Packet
			if mode == "abort" {
				s.Abort(session, "test")
				s.End(session)
			} else {
				s.Close()
			}
			s.closeGraph(session)
			require.Same(t, original, lease.raw.Packets()[0].Packet)
			require.Equal(t, 1, s.Stats().ActiveBuffers)
			require.EqualValues(t, 1, s.Stats().InFlightPackets)
			require.Positive(t, s.Stats().RetainedBytes)
			require.Positive(t, s.Stats().RetainedMetadataBytes)
			lease.Release()
			require.Zero(t, s.Stats().RetainedBytes)
			require.Zero(t, s.Stats().RetainedMetadataBytes)
			require.Zero(t, s.Stats().ActiveBuffers)
		})
	}
}

func TestMailGraphStoreRetiredCoverageIsUnavailableWithoutOwnerGuess(t *testing.T) {
	s, session := graphStoreForTest(t, MailBufferConfig{})
	require.NoError(t, s.enableGraph(session))
	require.True(t, s.Buffer(session, mailStorePacket("old"), time.Unix(10, 0)))
	require.NoError(t, s.syncGraphOwnership(session, func(capture.PacketInfo) (int, int64, int64, bool) { return 0, 2, 5, true }, &smtpOwnershipSnapshot{retired: [2]int64{10, 0}}, true))
	require.Nil(t, session.graph.owners)
	lease, err := s.acquireGraphReady(session, true)
	require.NoError(t, err)
	require.NotNil(t, lease)
	require.False(t, lease.graph.transactionOnly)
	require.Empty(t, lease.graph.owners)
	require.Equal(t, mailOwnerAccepted, lease.graph.verdict)
	s.closeGraph(session)
	s.End(session)
	lease.Release()
	require.Zero(t, s.Stats().RetainedBytes)
}

func TestMailGraphStoreStaleClosureIsMonotonicNoop(t *testing.T) {
	s, session := graphStoreForTest(t, MailBufferConfig{})
	require.NoError(t, s.enableGraph(session))
	require.NoError(t, s.closeGraphOwnersThrough(session, 20))
	before := s.Stats()
	require.NoError(t, s.closeGraphOwnersThrough(session, 20))
	require.NoError(t, s.closeGraphOwnersThrough(session, 10))
	require.Equal(t, int64(20), session.graph.closedThrough)
	require.Equal(t, before, s.Stats())
	require.Error(t, s.closeGraphOwnersThrough(session, -1))
	s.closeGraph(session)
	s.End(session)
	require.Zero(t, s.Stats().RetainedBytes)
}

func (s *mailGraphTestSnapshot) IndependentSnapshotSize() int { return s.size }
func (s *mailGraphTestSnapshot) IndependentSnapshot(limit int) (MailSelectionSnapshot, error) {
	if s.size > limit {
		return nil, fmt.Errorf("independent snapshot exceeds bound")
	}
	return &mailGraphTestSnapshot{mask: s.mask, size: s.size}, nil
}
func TestMailGraphStoreIndependentCopyStaysChargedAcrossAbort(t *testing.T) {
	s, session := graphStoreForTest(t, MailBufferConfig{})
	require.True(t, s.Buffer(session, mailStorePacket("pending original"), time.Unix(10, 0)))
	require.NoError(t, s.enableGraph(session))
	require.NoError(t, s.syncGraphOwnership(session, func(capture.PacketInfo) (int, int64, int64, bool) { return 0, 0, 10, true }, &smtpOwnershipSnapshot{ranges: [2][]smtpOwnedRange{{{begin: 0, end: 10, kind: smtpOwnershipTransaction, transaction: 0}}, nil}}, true))
	original := session.graph.head.snapshot
	copy, err := s.copyGraphIndependentSnapshot(session)
	require.NoError(t, err)
	require.NotNil(t, copy)
	require.NotSame(t, original, copy.snapshot)
	entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() { close(entered); <-release; _ = copy.snapshot.Bytes(); copy.Release(); close(finished) }()
	<-entered
	s.Abort(session, "test integrity failure")
	s.End(session)
	snapshot := s.Stats()
	require.Zero(t, snapshot.TotalPackets)
	require.Zero(t, snapshot.RetainedSelectionBytes, "original selection charge ended on abort")
	expected := 16 + int(unsafe.Sizeof(mailGraphIndependentSnapshot{})) + int(unsafe.Sizeof(MailMetadataReservation{})) + len("test integrity failure")
	require.EqualValues(t, uint64(expected)+mailSessionBytes(session.Key()), snapshot.RetainedMetadataBytes, "independent input remains reserved while external selection is blocked")
	require.EqualValues(t, uint64(expected)+mailSessionBytes(session.Key()), snapshot.RetainedBytes)
	require.Equal(t, 1, snapshot.ActiveBuffers)
	close(release)
	<-finished
	require.Zero(t, s.Stats().RetainedBytes)
	require.Zero(t, s.Stats().ActiveBuffers)
	copy.Release()
}

func TestMailGraphStoreFailedPublicationCountsDetachedOriginalOnce(t *testing.T) {
	s, session := graphStoreForTest(t, MailBufferConfig{})
	var reported uint64
	s.SetLossHandler(func(_ string, n uint64) { reported += n })
	require.True(t, s.Buffer(session, mailStorePacket("detached"), time.Unix(10, 0)))
	require.NoError(t, s.enableGraph(session))
	require.NoError(t, s.syncGraphOwnership(session, func(capture.PacketInfo) (int, int64, int64, bool) { return 0, 0, 10, true }, &smtpOwnershipSnapshot{ranges: [2][]smtpOwnedRange{{{begin: 0, end: 10, kind: smtpOwnershipTransaction, transaction: 0}}, nil}}, true))
	require.NoError(t, s.resolveGraphOwner(session, 0, &types.EmailMetadata{Subject: "complete"}, mailOwnerAccepted))
	lease, err := s.acquireGraphReady(session, true)
	require.NoError(t, err)
	require.NotNil(t, lease)
	s.abortGraphPublication(lease, "selection_limit")
	s.abortGraphPublication(lease, "selection_limit")
	require.EqualValues(t, 1, s.Stats().LostPackets)
	require.EqualValues(t, 1, reported)
	require.Zero(t, s.Stats().DiscardedPackets)
	s.End(session)
	lease.Release()
	require.Zero(t, s.Stats().RetainedBytes)
	require.Zero(t, s.Stats().ActiveBuffers)
}

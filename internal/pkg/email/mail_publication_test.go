//go:build hunter || all

package email

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func publicationStore(t *testing.T) (*MailBufferStore, *EmailPacketProcessor) {
	t.Helper()
	s := mailStore(t, MailBufferConfig{})
	p := &EmailPacketProcessor{store: s, wake: make(chan struct{}, 1), handler: &EmailHunterHandler{}}
	s.publicationOwner = p
	return s, p
}
func TestMailPublicationPinsEndedLaterOriginalAndActiveTicket(t *testing.T) {
	s, p := publicationStore(t)
	a, b := s.Open(MailSessionKey{Flow: "earlier"}, time.Now()), s.Open(MailSessionKey{Flow: "later"}, time.Now())
	require.True(t, s.Buffer(a, mailStorePacket("earlier"), time.Now()))
	require.True(t, s.Buffer(b, mailStorePacket("later"), time.Now()))
	lease := s.Acquire(b, 0)
	require.NotNil(t, lease)
	info := lease.Packets()[0]
	entered, leave, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	selected := MailSelectedContribution{Forward: func(got capture.PacketInfo, _ *data.PacketMetadata, guard func() bool) error {
		require.Same(t, info.Packet, got.Packet)
		require.True(t, guard())
		// Reenter both accounting and notification while publication is active.
		require.Positive(t, s.Stats().RetainedMetadataBytes)
		p.requestPublication()
		close(entered)
		<-leave
		return nil
	}}
	require.True(t, s.parkPublication(b, info, nil, selected, func() bool { return true }, nil, lease.Release))
	s.End(b)
	p.drainPublication()
	select {
	case <-entered:
		t.Fatal("later original overtook earlier pending capture")
	default:
	}
	require.EqualValues(t, 2, s.Stats().TotalPackets)
	s.Discard(a)
	s.End(a)
	go func() { p.drainPublication(); close(done) }()
	<-entered
	require.Positive(t, s.Stats().RetainedBytes)
	require.Positive(t, s.Stats().RetainedMetadataBytes)
	require.EqualValues(t, 1, s.Stats().TotalPackets)
	close(leave)
	<-done
	require.Zero(t, s.Stats().RetainedBytes)
	require.Zero(t, s.Stats().TotalPackets)
	require.Zero(t, s.Stats().ActiveBuffers)
	require.Nil(t, s.publicationHead)
}
func TestMailPublicationEOFUnreadyAndRefusedAdmissionReleaseTickets(t *testing.T) {
	for _, refuse := range []bool{false, true} {
		t.Run(map[bool]string{false: "EOF", true: "limit"}[refuse], func(t *testing.T) {
			s, _ := publicationStore(t)
			session := s.Open(MailSessionKey{Flow: "one"}, time.Now())
			require.NotNil(t, session)
			info := mailStorePacket("pending")
			if refuse {
				metadata, ok := mailOriginalMetadataSize(info)
				require.True(t, ok)
				// Raw and ticket fit separately; their union exceeds the exact allowance.
				s.cfg.MaxSessionBytes = session.heldBytes + uint64(len(info.Packet.Data())) + metadata + uint64(mailPublicationBytes) - 1
				require.False(t, s.Buffer(session, info, time.Now()))
			} else {
				require.True(t, s.Buffer(session, info, time.Now()))
			}
			s.End(session)
			require.Nil(t, s.publicationHead)
			require.Zero(t, s.Stats().RetainedBytes)
			require.Zero(t, s.Stats().ActiveBuffers)
		})
	}
}
func TestMailPublicationSharedLegacyLeaseWaitsForAllTickets(t *testing.T) {
	s, p := publicationStore(t)
	session := s.Open(MailSessionKey{Flow: "legacy"}, time.Now())
	for _, v := range []string{"one", "two"} {
		require.True(t, s.Buffer(session, mailStorePacket(v), time.Now()))
	}
	lease := s.Acquire(session, 0)
	require.NotNil(t, lease)
	var got []string
	for _, info := range lease.Packets() {
		release := lease.retainPublication()
		selected := MailSelectedContribution{Forward: func(info capture.PacketInfo, _ *data.PacketMetadata, _ func() bool) error {
			got = append(got, string(info.Packet.Data()))
			return nil
		}}
		require.True(t, s.parkPublication(session, info, nil, selected, func() bool { return true }, nil, release))
	}
	lease.Release()
	s.End(session)
	require.EqualValues(t, 2, s.Stats().TotalPackets)
	p.drainPublication()
	require.Len(t, got, 2)
	require.Zero(t, s.Stats().RetainedBytes)
	require.Zero(t, s.Stats().ActiveBuffers)
}

func TestMailPublicationIndependentLeaseSurvivesLaterSemanticAbort(t *testing.T) {
	s, p := publicationStore(t)
	require.NoError(t, s.SetSelectionProvider(&selectionTestProvider{snapshot: func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
		return &mailGraphTestSnapshot{mask: 7, size: 16}, nil
	}}))
	a := s.Open(MailSessionKey{Flow: "earlier"}, time.Now())
	b := s.Open(MailSessionKey{Flow: "independent"}, time.Now())
	require.True(t, s.Buffer(a, mailStorePacket("pending"), time.Now()))
	require.True(t, s.Buffer(b, mailStorePacket("independent original"), time.Now()))
	s.mu.Lock()
	r := s.publicationTail
	r.independent, r.ready = true, true
	b.publicationUnready--
	r.info, r.snapshot = b.packets[0], b.selections[0]
	info := r.info
	var got []byte
	r.guard = func() bool { return true }
	r.selected = MailSelectedContribution{Forward: func(info capture.PacketInfo, _ *data.PacketMetadata, guard func() bool) error {
		require.True(t, guard())
		got = append([]byte(nil), info.Packet.Data()...)
		return nil
	}}
	s.mu.Unlock()
	s.Abort(b, "ownership_invalid")
	s.End(b)
	p.drainPublication()
	require.Empty(t, got, "earlier capture still owns the frontier")
	require.Positive(t, s.Stats().RetainedBytes)
	s.Discard(a)
	s.End(a)
	p.joinPublication()
	require.Equal(t, info.Packet.Data(), got, "later semantic failure cannot revoke captured independent raw authority")
	require.Zero(t, s.Stats().LostPackets)
	require.Zero(t, s.Stats().RetainedBytes)
	require.Zero(t, s.Stats().ActiveBuffers)
}

func TestMailPublicationPublishedIndependentIsNotLostOnParserAbort(t *testing.T) {
	s, p := publicationStore(t)
	session := s.Open(MailSessionKey{Flow: "raw"}, time.Now())
	require.True(t, s.Buffer(session, mailStorePacket("original"), time.Now()))
	s.mu.Lock()
	r := s.publicationHead
	r.independent, r.ready = true, true
	session.publicationUnready--
	r.info = session.packets[0]
	r.snapshot = session.selections[0]
	r.guard = func() bool { return true }
	called := 0
	r.selected = MailSelectedContribution{Forward: func(capture.PacketInfo, *data.PacketMetadata, func() bool) error { called++; return nil }}
	s.mu.Unlock()
	p.drainPublication()
	require.Equal(t, 1, called)
	require.Positive(t, s.Stats().RetainedBytes, "parser still owns raw integrity bytes")
	s.Abort(session, "integrity")
	s.End(session)
	require.Zero(t, s.Stats().LostPackets, "already independently admitted raw packet is not parser loss")
	require.Zero(t, s.Stats().RetainedBytes)
	require.Zero(t, s.Stats().TotalPackets)
	require.Zero(t, s.Stats().ActiveBuffers)
}
func TestMailPublicationDiscardCannotAliasPendingAdmission(t *testing.T) {
	s, p := publicationStore(t)
	session := s.Open(MailSessionKey{Flow: "same"}, time.Now())
	entered, resume, done := make(chan struct{}), make(chan struct{}), make(chan bool, 1)
	calls := 0
	require.NoError(t, s.SetSelectionProvider(&selectionTestProvider{snapshot: func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
		calls++
		if calls == 2 {
			close(entered)
			<-resume
		}
		return &mailGraphTestSnapshot{mask: 7, size: 16}, nil
	}}))
	require.True(t, s.Buffer(session, mailStorePacket("denied"), time.Now()))
	lease := s.Acquire(session, 0)
	require.NotNil(t, lease)
	lease.Discard(0)
	go func() { done <- s.Buffer(session, mailStorePacket("accepted"), time.Now()) }()
	<-entered
	lease.Release() // its cleared nil packet must not match the in-flight ticket
	close(resume)
	require.True(t, <-done)
	next := s.Acquire(session, 0)
	require.NotNil(t, next)
	info := next.Packets()[0]
	called := false
	require.True(t, s.parkPublication(session, info, nil, MailSelectedContribution{Forward: func(capture.PacketInfo, *data.PacketMetadata, func() bool) error { called = true; return nil }}, func() bool { return true }, nil, next.Release))
	s.End(session)
	p.joinPublication()
	require.True(t, called)
	require.Zero(t, s.Stats().RetainedBytes)
	require.Zero(t, s.Stats().ActiveBuffers)
}

type provisionalMailProvider struct {
	deferredNativeMailProvider
	entered, resume chan struct{}
}

func (p *provisionalMailProvider) SelectMailOriginalOwners(_ MailSelectionSnapshot, _ []MailOwnerSelection, _ int) (MailSelectedContribution, error) {
	close(p.entered)
	<-p.resume
	return MailSelectedContribution{Bytes: 32, Forward: func(capture.PacketInfo, *data.PacketMetadata, func() bool) error { return nil }, ForwardRetained: func(_ capture.PacketInfo, _ *data.PacketMetadata, _ func() bool, release func()) error {
		release()
		return nil
	}}, nil
}
func TestMailPublicationCloseDuringPrecommitProofReleasesAdmission(t *testing.T) {
	s, p := publicationStore(t)
	provider := &provisionalMailProvider{entered: make(chan struct{}), resume: make(chan struct{})}
	p.handler = newEmailHunterHandlerWithStore(provider, nil, s)
	session := s.Open(MailSessionKey{Flow: "provisional"}, time.Now())
	require.NotNil(t, session)
	done := make(chan bool, 1)
	go func() { done <- s.Buffer(session, mailStorePacket("original"), time.Now()) }()
	<-provider.entered
	require.Empty(t, session.packets, "incoming record is not exposed before independent proof finishes")
	s.Close()
	close(provider.resume)
	require.False(t, <-done)
	s.End(session)
	p.joinPublication()
	require.Nil(t, s.publicationHead)
	require.Zero(t, s.Stats().InFlightAdmissionPackets)
	require.Zero(t, s.Stats().RetainedBytes)
	require.Zero(t, s.Stats().ActiveBuffers)
}

func TestMailPublicationAbortWhileDetachedSelectionIsPending(t *testing.T) {
	for _, selectionFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "late selected proof", true: "late refused proof"}[selectionFails], func(t *testing.T) {
			s, p := publicationStore(t)
			session := s.Open(MailSessionKey{Flow: "selection pending"}, time.Now())
			require.True(t, s.Buffer(session, mailStorePacket("original"), time.Now()))
			lease := s.Acquire(session, 0)
			require.NotNil(t, lease)
			info := lease.Packets()[0]
			entered, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			published := 0
			go func() {
				defer close(done)
				// Selection runs after detach and outside the store lock, like the native
				// policy provider. Abort can fence this owner before its result returns.
				close(entered)
				<-resume
				if selectionFails {
					s.abortGraphPublication(&mailStoreGraphLease{raw: lease}, "selection_invalid")
					lease.Release()
					return
				}
				selected := MailSelectedContribution{Forward: func(capture.PacketInfo, *data.PacketMetadata, func() bool) error { published++; return nil }}
				require.True(t, s.parkPublication(session, info, nil, selected, func() bool { return true }, nil, lease.Release))
			}()
			<-entered
			s.Abort(session, "ownership_invalid")
			require.EqualValues(t, 1, s.Stats().LostPackets, "detached not-ready original is still unadmitted")
			s.End(session)
			close(resume)
			<-done
			p.joinPublication()
			require.Zero(t, published)
			require.EqualValues(t, 1, s.Stats().LostPackets, "late selection failure must not count the same original twice")
			require.Zero(t, s.Stats().RetainedBytes)
			require.Zero(t, s.Stats().ActiveBuffers)
		})
	}
}

//go:build hunter || all

package email

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/stretchr/testify/require"
)

func ownedSMTPSession(t *testing.T, cfg MailBufferConfig, limit int) (*smtpSession, *MailBufferStore, *MailBufferSession) {
	t.Helper()
	store := mailStore(t, cfg)
	owner := store.Open(MailSessionKey{Flow: "native-ownership"}, time.Unix(10, 0))
	require.NotNil(t, owner)
	quota := store.ReserveMetadata(owner, 0)
	require.NotNil(t, quota)
	s := newSMTPSession(limit)
	s.externalOwnership = true
	require.True(t, s.enableOwnership(quota))
	t.Cleanup(func() {
		s.releaseOwnership()
		store.End(owner)
		require.Zero(t, store.Stats().RetainedMetadataBytes)
		require.Zero(t, store.Stats().RetainedBytes)
		require.Zero(t, store.Stats().ActiveBuffers)
	})
	return s, store, owner
}

func ownershipObserve(t *testing.T, s *smtpSession, server bool, text string) {
	t.Helper()
	direction := server
	if s.clientDir == reassembly.TCPDirServerToClient {
		direction = !direction
	}
	require.True(t, s.observe(smtpStateSG{data: []byte(text), server: direction}))
}

func ownershipView(t *testing.T, s *smtpSession, begins, ends [2]int64) *smtpOwnershipSnapshot {
	t.Helper()
	v := s.snapshotOwnership(begins, ends)
	require.NotNil(t, v)
	t.Cleanup(v.Release)
	return v
}

func TestSMTPOwnershipClassifiesControlAndMessageBytesBeforeReaderDelivery(t *testing.T) {
	for _, reversed := range []bool{false, true} {
		t.Run(map[bool]string{false: "client-first", true: "server-first"}[reversed], func(t *testing.T) {
			s, _, _ := ownedSMTPSession(t, MailBufferConfig{}, 8192)
			if reversed {
				s.clientDir = reassembly.TCPDirServerToClient
			}
			mail, control, data := "MAIL FROM:<selected@example.test>\r\n", "NOOP private-control\r\n", "RCPT TO:<second@example.test>\r\nDATA\r\n"
			ownershipObserve(t, s, false, mail+control+data)
			reply1, replyControl, replyData := "250 sender\r\n", "250 private-control\r\n", "250 recipient\r\n354 continue\r\n"
			ownershipObserve(t, s, true, reply1+replyControl+replyData)
			commandEnd := int64(len(mail + control + data))
			require.True(t, s.waitData(context.Background(), commandEnd))
			body := "Subject: selected\r\n\r\n..transparent\r\n.\r\n"
			ownershipObserve(t, s, false, body)
			ends := [2]int64{commandEnd + int64(len(body)), int64(len(reply1 + replyControl + replyData))}
			view := ownershipView(t, s, [2]int64{}, ends)
			require.True(t, view.owns(0, 0, int64(len(mail)), 0), "zero is a real transaction identity")
			require.False(t, view.owns(0, int64(len(mail)), int64(len(mail+control)), 0))
			require.False(t, view.owns(0, 0, ends[0], 0), "control bytes cannot inherit their neighbors' message authority")
			require.True(t, view.touchesOwner(0, 0, ends[0], 0), "the indivisible raw span contains both transaction and control bytes")
			require.True(t, view.owns(0, commandEnd, ends[0], 0))
			require.False(t, view.owns(1, int64(len(reply1)), int64(len(reply1+replyControl)), 0))
			require.True(t, view.owns(1, int64(len(reply1+replyControl)), ends[1], 0))
			require.False(t, view.owns(0, commandEnd, ends[0], 1), "another transaction cannot reuse these ranges")
			require.False(t, view.owns(0, ends[0], ends[0]+1, 0))
		})
	}
}

func TestSMTPOwnershipFinalAcceptanceKeepsOriginAfterDecisionRetirement(t *testing.T) {
	s, _, _ := ownedSMTPSession(t, MailBufferConfig{}, 8192)
	commands, replies, body := "MAIL FROM:<one@example.test>\r\nDATA\r\n", "250 sender\r\n354 continue\r\n", "Subject: one\r\n\r\none\r\n.\r\n"
	ownershipObserve(t, s, false, commands)
	ownershipObserve(t, s, true, replies)
	ownershipObserve(t, s, false, body)
	s.finishData(int64(len(commands)))
	s.serverDone(0, int64(len(replies)))
	require.Empty(t, s.data, "the original DATA decision may retire before its final acceptance")
	secondBegin := int64(len(commands + body))
	ownershipObserve(t, s, false, commands)
	acceptance := "250 previous-transaction\r\n"
	ownershipObserve(t, s, true, acceptance+replies)
	ownershipObserve(t, s, false, body)
	ends := [2]int64{2 * int64(len(commands+body)), int64(len(replies + acceptance + replies))}
	view := ownershipView(t, s, [2]int64{}, ends)
	oldReplyBegin, oldReplyEnd := int64(len(replies)), int64(len(replies+acceptance))
	require.True(t, view.owns(1, oldReplyBegin, oldReplyEnd, 0))
	require.False(t, view.owns(1, oldReplyBegin, oldReplyEnd, secondBegin))
	require.True(t, view.owns(1, oldReplyEnd, ends[1], secondBegin))
	require.True(t, view.owns(0, secondBegin, ends[0], secondBegin))
	require.False(t, view.owns(0, 0, ends[0], secondBegin))
}

func TestSMTPOwnershipPartialReplyCannotBindToLaterCapturedCommand(t *testing.T) {
	s, _, _ := ownedSMTPSession(t, MailBufferConfig{}, 8192)
	prefix := "250 earlier "
	ownershipObserve(t, s, true, prefix)
	commands := "MAIL FROM:<one@example.test>\r\nDATA\r\n"
	ownershipObserve(t, s, false, commands)
	tail, replies := "banner\r\n", "250 sender\r\n354 continue\r\n"
	ownershipObserve(t, s, true, tail+replies)
	view := ownershipView(t, s, [2]int64{}, [2]int64{int64(len(commands)), int64(len(prefix + tail + replies))})
	require.False(t, view.owns(1, 0, int64(len(prefix+tail)), 0))
	require.True(t, view.owns(1, int64(len(prefix+tail)), int64(len(prefix+tail+replies)), 0))
}

func TestSMTPOwnershipUnavailablePartialAUTHAndEncryptedTails(t *testing.T) {
	for _, mode := range []string{"partial", "unknown", "auth", "starttls"} {
		t.Run(mode, func(t *testing.T) {
			s, _, _ := ownedSMTPSession(t, MailBufferConfig{}, 8192)
			switch mode {
			case "partial":
				ownershipObserve(t, s, false, "MAIL FROM:<unfinished")
				require.Empty(t, s.ownership.ranges[0])
			case "unknown":
				ownershipObserve(t, s, false, "not-an-smtp-command\r\n")
				require.Equal(t, smtpOwnershipUnavailable, s.ownership.ranges[0][0].kind)
			case "auth":
				ownershipObserve(t, s, false, "AUTH LOGIN\r\n")
				ownershipObserve(t, s, true, "334 challenge\r\n")
				ownershipObserve(t, s, false, "DATA\r\nMAIL FROM:<fake@example.test>\r\n")
				require.Empty(t, s.data)
				require.Equal(t, smtpOwnershipControl, s.ownership.ranges[0][0].kind)
			case "starttls":
				ownershipObserve(t, s, false, "STARTTLS\r\n")
				ownershipObserve(t, s, true, "220 ready\r\n250 forged\r\n")
				ownershipObserve(t, s, false, "MAIL FROM:<encrypted@example.test>\r\n")
				require.True(t, s.opaque())
				require.Equal(t, int64(len("220 ready\r\n")), s.cutoff[1])
				require.Equal(t, smtpOwnershipEncrypted, s.ownership.ranges[1][1].kind)
				require.Equal(t, smtpOwnershipEncrypted, s.ownership.ranges[0][1].kind)
			}
			view := ownershipView(t, s, [2]int64{}, s.next)
			for dir := range 2 {
				if s.next[dir] > 0 {
					require.False(t, view.owns(dir, 0, s.next[dir], 0))
					require.False(t, view.touchesOwner(dir, 0, s.next[dir], 0))
				}
			}
		})
	}
}

func TestSMTPOwnershipSnapshotsSurviveRetirementAndTerminalRelease(t *testing.T) {
	for _, terminal := range []string{"eof", "abort", "close"} {
		t.Run(terminal, func(t *testing.T) {
			s, store, owner := ownedSMTPSession(t, MailBufferConfig{}, 8192)
			ownershipObserve(t, s, false, "MAIL FROM:<one@example.test>\r\n")
			view := ownershipView(t, s, [2]int64{}, s.next)
			storeBefore := store.Stats().RetainedMetadataBytes
			s.retireOwnership(s.next)
			require.Empty(t, s.ownership.ranges[0])
			require.True(t, view.owns(0, 0, s.next[0], 0))
			require.Less(t, store.Stats().RetainedMetadataBytes, storeBefore)
			require.Nil(t, s.snapshotOwnership([2]int64{}, s.next), "retired history is unavailable")
			switch terminal {
			case "eof":
				s.end()
				store.End(owner)
			case "abort":
				store.Abort(owner, "integrity")
				store.End(owner)
			case "close":
				store.Close()
			}
			s.releaseOwnership()
			require.EqualValues(t, uint64(view.bytes)+mailSessionBytes(owner.Key()), store.Stats().RetainedMetadataBytes)
			require.Equal(t, 1, store.Stats().ActiveBuffers)
			require.True(t, view.owns(0, 0, s.next[0], 0))
			view.Release()
			view.Release()
			require.Zero(t, store.Stats().RetainedMetadataBytes)
			require.Zero(t, store.Stats().ActiveBuffers)
		})
	}
}

func TestSMTPOwnershipReservesBeforeGrowthAndSnapshotCopy(t *testing.T) {
	for _, bound := range []string{"content", "session", "aggregate"} {
		t.Run(bound, func(t *testing.T) {
			limit := smtpOwnershipLedgerBytes + smtpOwnedRangeBytes
			cfg := MailBufferConfig{}
			switch bound {
			case "content":
				cfg.MaxContentBytes = limit
			case "session":
				cfg.MaxSessionBytes = uint64(limit) + mailSessionBytes(MailSessionKey{Flow: "native-ownership"})
			case "aggregate":
				cfg.MaxBytes = uint64(limit) + mailSessionBytes(MailSessionKey{Flow: "native-ownership"})
			}
			s, store, _ := ownedSMTPSession(t, cfg, 8192)
			ownershipObserve(t, s, false, "MAIL FROM:<one@example.test>\r\n")
			require.EqualValues(t, uint64(limit)+mailSessionBytes(MailSessionKey{Flow: "native-ownership"}), store.Stats().RetainedMetadataBytes)
			require.Nil(t, s.snapshotOwnership([2]int64{}, s.next))
			require.False(t, s.observe(smtpStateSG{data: []byte("NOOP\r\n")}))
			require.Len(t, s.ownership.ranges[0], 1)
			require.EqualValues(t, uint64(limit)+mailSessionBytes(MailSessionKey{Flow: "native-ownership"}), store.Stats().RetainedMetadataBytes)
			require.Zero(t, store.Stats().AbortedSessions, "observer returns failure before the caller cancels outside its lock")
		})
	}
}

func TestSMTPOwnershipCoalescesBodyRangesAndBoundsControlEnvelope(t *testing.T) {
	s, store, _ := ownedSMTPSession(t, MailBufferConfig{}, 4096)
	ownershipObserve(t, s, false, "DATA\r\n")
	ownershipObserve(t, s, true, "354 continue\r\n")
	before := store.Stats().RetainedMetadataBytes
	for range 1000 {
		ownershipObserve(t, s, false, "body\r\n")
	}
	require.Len(t, s.ownership.ranges[0], 1)
	require.Equal(t, before, store.Stats().RetainedMetadataBytes, "body lines share their owner descriptor, not retained payload history")
	s2, _, _ := ownedSMTPSession(t, MailBufferConfig{}, 512)
	refused := false
	for range 100 {
		if !s2.observe(smtpStateSG{data: []byte("MAIL FROM:<a@b>\r\nNOOP\r\n")}) {
			refused = true
			break
		}
	}
	require.True(t, refused)
	require.LessOrEqual(t, s2.controlBytesLocked(), s2.limit)
}

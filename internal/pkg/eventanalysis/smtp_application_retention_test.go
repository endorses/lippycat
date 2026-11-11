package eventanalysis

import (
	"strings"
	"testing"
	"time"
	"unsafe"

	emailparser "github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestSMTPApplicationParserRefusalDoesNotConstructOwner(t *testing.T) {
	s := smtpRetentionStream(0)
	require.False(t, s.ensureSMTPParser())
	require.Nil(t, s.email)
	require.Equal(t, smtpApplicationRetention{}, s.smtpApplicationRetention)
	require.Zero(t, s.smtpRetentionBudget().snapshot().Used)
	require.Positive(t, s.smtpRetentionBudget().snapshot().MetadataRejected)
}

func TestSMTPApplicationMetadataDetachesTinyFieldsFromLargeLines(t *testing.T) {
	s := smtpRetentionStream(1 << 20)
	require.True(t, s.ensureSMTPParser())
	raw := "MAIL FROM:<a@b> " + strings.Repeat("x", 8192)
	parsed := types.EmailMetadata{}
	require.True(t, s.email.ParseLine(raw, &parsed, false))
	require.Equal(t, "a@b", parsed.MailFrom)
	require.True(t, s.setSMTPEnvelope(parsed.MailFrom, []string{"c@d"}))
	require.Equal(t, "a@b", s.emailMetadata.MailFrom)
	require.False(t, unsafe.StringData(parsed.MailFrom) == unsafe.StringData(s.emailMetadata.MailFrom), "persistent fields must not retain the raw line backing")
	require.Less(t, s.smtpApplicationRetention.metadataBytes, uint64(len(raw)))
	folded := "Subject: " + strings.Repeat(" ", 4096) + "tiny"
	require.True(t, s.setSMTPFolded(folded, false))
	require.True(t, s.flushSMTPHeader())
	require.Equal(t, "tiny", s.emailMetadata.Subject)
	require.False(t, unsafe.StringData(folded[len(folded)-4:]) == unsafe.StringData(s.emailMetadata.Subject))
	require.Zero(t, s.smtpApplicationRetention.foldedBytes)
	s.releaseSMTPApplication(true)
	require.Zero(t, s.smtpRetentionBudget().snapshot().Used)
}

func TestSMTPApplicationRecipientAndMetadataReplacementRefusalsPreserveOwner(t *testing.T) {
	s := smtpRetentionStream(1 << 20)
	require.True(t, s.setSMTPEnvelope("a@b", []string{"c@d"}))
	old := s.emailMetadata
	before := s.smtpRetentionBudget().snapshot().Used
	scratch := uint64(2 * unsafe.Sizeof(""))
	s.smtpRetentionBudget().stats.Limit = before + scratch - 1
	require.False(t, s.setSMTPEnvelope("a@b", []string{"e@f"}))
	require.Equal(t, old, s.emailMetadata)
	require.Equal(t, before, s.smtpRetentionBudget().snapshot().Used)
	require.Positive(t, s.smtpRetentionBudget().snapshot().WorkspaceRejected)
	candidate := types.EmailMetadata{MailFrom: "new@b", RcptTo: []string{"c@d", "e@f"}}
	cost, ok := emailparser.SMTPMetadataCost(&candidate)
	require.True(t, ok)
	s.smtpRetentionBudget().stats.Limit = before + uint64(cost) - 1
	require.False(t, s.replaceSMTPMetadata(&candidate))
	require.Equal(t, old, s.emailMetadata)
	require.Equal(t, before, s.smtpRetentionBudget().snapshot().Used)
	require.Positive(t, s.smtpRetentionBudget().snapshot().MetadataRejected)
	s.smtpRetentionBudget().stats.Limit = 1 << 20
	require.True(t, s.replaceSMTPMetadata(&candidate))
	require.Equal(t, len(candidate.RcptTo), cap(s.emailMetadata.RcptTo))
	s.releaseSMTPApplication(true)
	require.Zero(t, s.smtpRetentionBudget().snapshot().Used)
}

func TestSMTPApplicationFoldedAndPreviewReplacementCoexistence(t *testing.T) {
	s := smtpRetentionStream(1 << 20)
	require.True(t, s.setSMTPFolded("Subject: old", false))
	before := s.smtpRetentionBudget().snapshot().Used
	appended := "continued"
	size := len(s.smtpFoldedHeader) + 1 + len(appended)
	s.smtpRetentionBudget().stats.Limit = before + uint64(size) - 1
	require.False(t, s.setSMTPFolded(appended, true))
	require.Equal(t, "Subject: old", s.smtpFoldedHeader)
	require.Equal(t, before, s.smtpRetentionBudget().snapshot().Used)
	s.smtpRetentionBudget().stats.Limit = 1 << 20
	complete, ok := s.appendSMTPPreview("a", 100)
	require.True(t, complete)
	require.True(t, ok)
	before = s.smtpRetentionBudget().snapshot().Used
	s.smtpRetentionBudget().stats.Limit = before + 3
	_, ok = s.appendSMTPPreview("bc", 100)
	require.False(t, ok)
	require.Equal(t, "a", string(s.preview))
	require.Equal(t, before, s.smtpRetentionBudget().snapshot().Used)
	s.smtpRetentionBudget().stats.Limit = 1 << 20
	complete, ok = s.appendSMTPPreview("\xff\xfez", 5)
	require.True(t, complete)
	require.True(t, ok)
	require.Equal(t, "a\uFFFDz", string(s.preview))
	require.LessOrEqual(t, cap(s.preview), 5)
	s.releaseSMTPApplication(true)
	require.Zero(t, s.smtpRetentionBudget().snapshot().Used)
}

func TestSMTPApplicationLineWorkspaceRefusalPrecedesInterpretation(t *testing.T) {
	r, s, _ := smtpOwnershipRuntime(t)
	require.True(t, s.ensureSMTPParser())
	mark := smtpRetentionMark("owner", time.Unix(1, 0))
	smtpRetentionLine(s, "MAIL FROM:<alice@example.test>\r\n", 1001)
	s.marks = []reassemblyMark{{end: len(s.buffer), ctx: mark.ctx, ci: mark.ci}}
	cost, ok := emailparser.SMTPParseWorkspace(len(s.buffer))
	require.True(t, ok)
	before := r.ReassemblyRetentionStats()
	held := before.Limit - before.Used - uint64(cost+len(s.buffer)) + 1
	require.True(t, r.framingRetention().reserve(held, "workspace"))
	s.parseSMTP(false)
	require.True(t, s.integrityFailed)
	require.Zero(t, s.smtpOffset)
	require.Nil(t, s.email)
	require.Equal(t, smtpApplicationRetention{}, s.smtpApplicationRetention)
	require.Positive(t, r.ReassemblyRetentionStats().WorkspaceRejected)
	r.framingRetention().release(held)
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestSMTPApplicationProjectionRefusalPublishesNothing(t *testing.T) {
	r, s, _ := smtpOwnershipRuntime(t)
	require.True(t, s.setSMTPEnvelope("a@b", []string{"c@d"}))
	before := r.ReassemblyRetentionStats()
	held := before.Limit - before.Used
	require.True(t, r.framingRetention().reserve(held, "workspace"))
	emitted := r.Stats().Emitted
	require.False(t, s.emitSMTPMetadata(smtpRetentionMark("owner", time.Unix(1, 0)), true))
	require.Equal(t, emitted, r.Stats().Emitted)
	require.Equal(t, before.Used+held, r.ReassemblyRetentionStats().Used)
	r.framingRetention().release(held)
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestSMTPApplicationQueuedEventsRemainImmutableAcrossReset(t *testing.T) {
	r, send, snapshot := smtpSessionRuntime(t)
	for _, name := range []string{"first", "second"} {
		send(false, Source{}, "MAIL FROM:<"+name+"@example.test>\r\nRCPT TO:<"+name+"-recipient@example.test>\r\nDATA\r\n")
		send(true, Source{}, "250 sender\r\n250 recipient\r\n354 continue\r\n")
		send(false, Source{}, "Subject: "+name+"\r\nMessage-ID: <"+name+">\r\n\r\nbody\r\n.\r\n")
		send(true, Source{}, "250 accepted\r\n")
	}
	count := 0
	for _, event := range snapshot() {
		if event.Subject == "first" {
			count++
			require.Equal(t, "first@example.test", event.MailFrom)
			require.Equal(t, []string{"first-recipient@example.test"}, event.Recipients)
			require.Equal(t, "first", event.MessageID)
		}
	}
	require.Equal(t, 1, count)
	for _, s := range r.activeTCPFlows {
		require.Zero(t, s.smtpApplicationRetention.metadataBytes)
		require.Zero(t, s.smtpApplicationRetention.foldedBytes)
		require.Nil(t, s.preview)
	}
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

package email

import (
	"math"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

type smtpExactQuota struct{ limit, used, releases int }

func (q *smtpExactQuota) Grow(n int) bool {
	if n < 0 || n > q.limit-q.used {
		return false
	}
	q.used += n
	return true
}
func (q *smtpExactQuota) Shrink(n int) bool {
	if n < 0 || n > q.used {
		return false
	}
	q.used -= n
	return true
}
func (q *smtpExactQuota) Release() { q.used = 0; q.releases++ }

func TestSMTPParserStartupRefusalReleasesReservation(t *testing.T) {
	q := &smtpExactQuota{limit: smtpParserStartupBytes - 1}
	require.Nil(t, newSMTPParserRetention(q))
	require.Zero(t, q.used)
	require.Equal(t, 1, q.releases)
	require.Nil(t, newSMTPParserRetention(nil), "standalone legacy helpers retain their nil-owner contract")
}
func TestSMTPParserPreviewReplacementRequiresCoexistingBackings(t *testing.T) {
	q := &smtpExactQuota{limit: smtpParserStartupBytes + 11}
	r := newSMTPParserRetention(q)
	require.NotNil(t, r)
	defer r.close()
	complete, ok := r.appendPreview("abcd", 100)
	require.True(t, complete)
	require.True(t, ok)
	require.Equal(t, "abcd", string(r.body))
	require.Equal(t, 4, cap(r.body))
	complete, ok = r.appendPreview("e", 100)
	require.False(t, complete)
	require.False(t, ok)
	require.Equal(t, "abcd", string(r.body), "failed precharge must retain the original preview")
	require.Equal(t, smtpParserStartupBytes+4, q.used, "old bytes are not released to manufacture replacement headroom")
	require.Equal(t, math.MaxInt, smtpNextCapacity(math.MaxInt/2+1, math.MaxInt/2+2, math.MaxInt))
}
func TestSMTPParserFoldedAndMetadataReplacementDoNotRetirePriorBeforeAdmission(t *testing.T) {
	t.Run("folded", func(t *testing.T) {
		q := &smtpExactQuota{limit: smtpParserStartupBytes + 7}
		r := newSMTPParserRetention(q)
		require.NotNil(t, r)
		defer r.close()
		stream := &SMTPStream{retention: r}
		require.True(t, stream.setFolded("abc", false))
		require.False(t, stream.setFolded("x", true), "3 old +5 replacement cannot coexist")
		require.Equal(t, "abc", stream.foldedHeader)
		require.Equal(t, smtpParserStartupBytes+3, q.used)
	})
	t.Run("metadata", func(t *testing.T) {
		first := &types.EmailMetadata{MailFrom: "alice", RcptTo: []string{"bob"}}
		cost, ok := smtpMetadataCost(first)
		require.True(t, ok)
		q := &smtpExactQuota{limit: smtpParserStartupBytes + 2*cost - 1}
		r := newSMTPParserRetention(q)
		require.NotNil(t, r)
		defer r.close()
		stream := &SMTPStream{retention: r}
		owned, ok := stream.replaceMetadata(first, &r.envelope)
		require.True(t, ok)
		first.RcptTo[0] = "changed"
		require.Equal(t, "bob", owned.RcptTo[0], "snapshot descriptors and strings must be owned")
		_, ok = stream.replaceMetadata(owned, &r.envelope)
		require.False(t, ok)
		require.Equal(t, cost, r.envelope)
		require.Equal(t, smtpParserStartupBytes+cost, q.used)
	})
}
func TestSMTPParserOwnedPreviewMatchesLegacyUTF8AtEveryByteLimit(t *testing.T) {
	for _, text := range []string{"", "a\n\nb", "ümlaut and 世界", "\xff\xfea\xffb", "\xe2\x82", "\x00a\r\n"} {
		for limit := 0; limit <= len(text)*3+3; limit++ {
			q := &smtpExactQuota{limit: smtpParserStartupBytes + 4096}
			r := newSMTPParserRetention(q)
			require.NotNil(t, r)
			var legacy strings.Builder
			want := appendSMTPBodyPreview(&legacy, text, limit)
			complete, ok := r.appendPreview(text, limit)
			require.True(t, ok)
			require.Equal(t, want, complete)
			require.Equal(t, legacy.String(), string(r.body))
			require.LessOrEqual(t, cap(r.body), limit)
			r.close()
			require.Zero(t, q.used)
		}
	}
}
func TestSMTPParserLineRefusalReleasesTransientReplacement(t *testing.T) {
	q := &smtpExactQuota{limit: smtpParserStartupBytes + 7}
	r := newSMTPParserRetention(q)
	require.NotNil(t, r)
	defer r.close()
	reader := newSafeSMTPReader(strings.NewReader("abcd\n"), t.Context())
	defer reader.close()
	_, err := r.readLine(reader, 100)
	require.ErrorIs(t, err, errSMTPParserRetention, "line backing and immutable string coexist before conversion")
	require.Equal(t, smtpParserStartupBytes, q.used)
	require.Zero(t, r.line)
}

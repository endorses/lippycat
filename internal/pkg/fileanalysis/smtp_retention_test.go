package fileanalysis

import (
	"errors"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

type smtpTestBudget struct {
	limit, used, peak uint64
	refused           int
	denyKind          string
	denyAfter         int
	calls             map[string]int
}

func (b *smtpTestBudget) ReserveSMTPAttachment(n uint64, kind string) bool {
	if b.calls == nil {
		b.calls = make(map[string]int)
	}
	b.calls[kind]++
	if (kind == b.denyKind && b.calls[kind] == b.denyAfter) || n > b.limit-b.used {
		b.refused++
		return false
	}
	b.used += n
	b.peak = max(b.peak, b.used)
	return true
}
func (b *smtpTestBudget) ReleaseSMTPAttachment(n uint64) {
	if n > b.used {
		panic("SMTP test budget underflow")
	}
	b.used -= n
}
func smtpTestBody(boundary string) string {
	return "--" + boundary + "\r\nContent-Disposition: attachment; filename*=utf-8''hello%20world.txt\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhi=20there\r\n--" + boundary + "\r\nContent-Disposition: attachment; filename=second.txt\r\n\r\nsecond\r\n--" + boundary + "--\r\n"
}

func TestSMTPRetainedVisitorMatchesCollectingCompatibility(t *testing.T) {
	for _, maximum := range []int64{0, 3, 100, math.MaxInt64} {
		body := smtpTestBody("x")
		// Existing max+1 overflow at MaxInt64 belongs to the unchanged collecting
		// API; the new visitor uses checked input-bound arithmetic.
		if maximum != math.MaxInt64 {
			old, err := SMTPAttachments([]byte(body), "multipart/mixed; boundary=x", maximum)
			require.NoError(t, err)
			var actual []Observation
			b := &smtpTestBudget{limit: 64 << 20}
			require.NoError(t, VisitSMTPAttachments(body, "multipart/mixed; boundary=x", maximum, b, func(item Observation) error {
				require.Positive(t, b.used)
				item.Content = append([]byte(nil), item.Content...)
				actual = append(actual, item)
				return nil
			}))
			require.Len(t, actual, len(old))
			for i := range old {
				require.Equal(t, old[i].Filename, actual[i].Filename)
				require.Equal(t, string(old[i].Content), string(actual[i].Content))
				require.Equal(t, old[i].Truncated, actual[i].Truncated)
			}
			require.Zero(t, b.used)
		} else {
			require.NoError(t, VisitSMTPAttachments(body, "multipart/mixed; boundary=x", maximum, nil, func(item Observation) error { require.NotEmpty(t, item.Content); return nil }))
		}
	}
}

func TestSMTPRetainedMIMEBudgetRefusalAndCallbackFailureRelease(t *testing.T) {
	for _, tc := range []struct {
		kind string
		at   int
	}{{"decode", 1}, {"decode", 2}, {"buffer", 1}, {"buffer", 3}} {
		b := &smtpTestBudget{limit: 64 << 20, denyKind: tc.kind, denyAfter: tc.at}
		calls := 0
		err := VisitSMTPAttachments(smtpTestBody("x"), "multipart/mixed; boundary=x", 100, b, func(Observation) error { calls++; return nil })
		require.ErrorIs(t, err, ErrSMTPAttachmentRetention)
		require.Zero(t, b.used)
		require.Equal(t, 1, b.refused)
		if tc.kind == "decode" || tc.at == 1 {
			require.Zero(t, calls)
		}
	}
	sentinel := errors.New("visitor stopped")
	b := &smtpTestBudget{limit: 64 << 20}
	err := VisitSMTPAttachments(smtpTestBody("x"), "multipart/mixed; boundary=x", 100, b, func(Observation) error { return sentinel })
	require.ErrorIs(t, err, sentinel)
	require.Zero(t, b.used)
}

func TestSMTPRetainedMIMELateMalformedPartPublishesAndExtractsNothing(t *testing.T) {
	dir := t.TempDir()
	a, err := New(Config{Extract: true, Directory: dir})
	require.NoError(t, err)
	body := "--x\r\nContent-Disposition: attachment; filename=first.txt\r\n\r\nfirst\r\n--x\r\nmalformed header\r\n\r\nsecond\r\n--x--\r\n"
	b := &smtpTestBudget{limit: 64 << 20}
	callbacks := 0
	err = VisitSMTPAttachments(body, "multipart/mixed; boundary=x", 100, b, func(item Observation) error {
		callbacks++
		return a.VisitSMTPAnalysis(item, b, func(events.FileMetadataEvent, *events.FileContentEvent) error { return nil })
	})
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSMTPAttachmentRetention)
	require.Zero(t, callbacks)
	require.Zero(t, b.used)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestSMTPRetainedHeaderShapeIncludesBoundaryWhitespaceAndFoldedParameters(t *testing.T) {
	for _, boundary := range []string{"x", "x ", "x\t"} {
		headers := "Content-Disposition: attachment;\r\n filename*0*=utf-8''long%20;\r\n filename*1=filename.txt\r\nX-Folded: " + strings.Repeat("a", 8192) + "\r\n\r\n"
		body := "preamble\r\n--" + boundary + "bogus\r\nnot a header\r\n--" + boundary + " \t\r\n" + headers + "body\r\n--" + boundary + "--\r\n"
		h, lines, params, _ := smtpHeaderShape(body, boundary)
		require.GreaterOrEqual(t, h, uint64(len(headers)))
		require.EqualValues(t, 4, lines)
		require.EqualValues(t, 2, params)
		b := &smtpTestBudget{limit: 64 << 20}
		count := 0
		contentType := "multipart/mixed; boundary=\"" + boundary + "\""
		require.NoError(t, VisitSMTPAttachments(body, contentType, 100, b, func(item Observation) error {
			count++
			require.Equal(t, "long filename.txt", item.Filename)
			return nil
		}))
		require.Equal(t, 1, count)
		require.Zero(t, b.used)
	}
}

func TestSMTPRetainedTailDrainAndReadErrorsMatchCompatibility(t *testing.T) {
	for _, maximum := range []int64{2, 100} {
		for _, body := range []string{
			"--x\r\nContent-Disposition: attachment; filename=a\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhello\x01\r\n--x--\r\n",
			"--x\r\nContent-Disposition: attachment; filename=a\r\n\r\ntruncated",
			"--x\r\nContent-Disposition: inline\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhello\x01\r\n--x--\r\n",
		} {
			_, oldErr := SMTPAttachments([]byte(body), "multipart/mixed; boundary=x", maximum)
			b := &smtpTestBudget{limit: 64 << 20}
			err := VisitSMTPAttachments(body, "multipart/mixed; boundary=x", maximum, b, func(Observation) error { return nil })
			require.Equal(t, oldErr == nil, err == nil)
			require.Zero(t, b.used)
		}
	}
}

func TestSMTPRetainedAnalysisReservationAndEmptyContentCompatibility(t *testing.T) {
	a, err := New(Config{Extract: true, Directory: t.TempDir()})
	require.NoError(t, err)
	b := &smtpTestBudget{limit: 0}
	calls := 0
	err = a.VisitSMTPAnalysis(Observation{Source: "SMTP", Content: []byte("hello")}, b, func(events.FileMetadataEvent, *events.FileContentEvent) error { calls++; return nil })
	require.ErrorIs(t, err, ErrSMTPAttachmentRetention)
	require.Zero(t, calls)
	require.Zero(t, a.sequence.Load())
	require.Zero(t, b.used)
	b.limit = 64 << 20
	require.NoError(t, a.VisitSMTPAnalysis(Observation{Source: "SMTP"}, b, func(event events.FileMetadataEvent, content *events.FileContentEvent) error {
		require.Positive(t, b.used)
		require.NotNil(t, content)
		require.Nil(t, content.Content)
		require.Equal(t, "d41d8cd98f00b204e9800998ecf8427e", event.MD5)
		return nil
	}))
	require.Zero(t, b.used)
}

func TestSMTPRetainedInvalidCostCannotLeakSentinelReservation(t *testing.T) {
	b := &smtpTestBudget{limit: math.MaxUint64}
	cost := mediaTypeScratchShape(math.MaxUint64, math.MaxUint64)
	require.False(t, cost.valid)
	require.False(t, smtpReserve(b, cost, "decode"))
	require.Zero(t, b.used)
}

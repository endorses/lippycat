package eventanalysis

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func smtpPreviewForTest(s *applicationStream) string {
	if s.smtpRetentionBudget() == nil {
		return s.smtpBody.String()
	}
	return string(s.smtpApplicationRetention.preview)
}

func TestSMTPEventBodyPreviewOptInUTF8AndWireLineBounds(t *testing.T) {
	for _, tc := range []struct {
		name, body, want   string
		limit              int64
		capture, truncated bool
	}{
		{"disabled", "private\xffbody", "", 3, false, false},
		{"exact ASCII", "abc", "abc", 3, true, false},
		{"ASCII suffix excluded", "abcdef", "abc", 3, true, true},
		{"rune boundary", "aéz", "a", 2, true, true},
		{"rune exact", "aé", "aé", 3, true, false},
		{"replacement expands", "a\xffz", "a", 3, true, true},
		{"invalid run", "\xff\xfez", "\uFFFDz", 4, true, false},
		{"replacement cannot fit", "\xff", "", 1, true, true},
		{"leading empty lines", "\r\n\r\nbody", "\n\nbody", 6, true, false},
		{"leading newline fills limit", "\r\nbody", "\n", 1, true, true},
		{"empty lines exact", "\r\n\r\n", "\n\n", 2, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, send, snapshot := smtpSessionRuntime(t)
			r.cfg.IncludeEmailBodyPreview = tc.capture
			r.cfg.Files.MaxFileSize = tc.limit
			send(false, Source{}, "MAIL FROM:<private@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n")
			send(true, Source{}, "250 sender\r\n250 recipient\r\n354 continue\r\n")
			send(false, Source{}, "Subject: bounded-preview\r\n\r\n"+tc.body+"\r\n")
			require.Len(t, r.activeTCPFlows, 1)
			for _, stream := range r.activeTCPFlows {
				preview := smtpPreviewForTest(stream)
				require.Equal(t, tc.want, preview)
				require.True(t, utf8.ValidString(preview))
				require.LessOrEqual(t, int64(len(preview)), tc.limit)
				require.Equal(t, tc.truncated, stream.smtpBodyTruncated)
				require.Equal(t, len(strings.ReplaceAll(tc.body, "\r\n", "\n"))+1, stream.smtpBodySize)
				_, err := proto.Marshal(&data.EmailMetadata{BodyPreview: preview})
				require.NoError(t, err, "retained preview must be representable by event/metadata transport")
			}
			send(false, Source{}, ".\r\n")
			completed := 0
			for _, m := range snapshot() {
				if m.Subject == "bounded-preview" {
					completed++
				}
			}
			require.Equal(t, 1, completed)
			for _, stream := range r.activeTCPFlows {
				require.Empty(t, smtpPreviewForTest(stream))
				require.Zero(t, stream.smtpBodySize)
				require.False(t, stream.smtpBodyTruncated)
			}
		})
	}
}

func TestSMTPEventBodyPreviewResetsAfterTruncatedTransaction(t *testing.T) {
	r, send, snapshot := smtpSessionRuntime(t)
	r.cfg.Files.MaxFileSize = 3
	for i, body := range []string{"abcdef\r\n", "\r\nx\r\n"} {
		if i > 0 {
			send(true, Source{}, "250 accepted\r\n")
		}
		send(false, Source{}, "MAIL FROM:<private@example.test>\r\nDATA\r\n")
		send(true, Source{}, "250 sender\r\n354 continue\r\n")
		send(false, Source{}, "Subject: reset-preview\r\n\r\n"+body)
		for _, stream := range r.activeTCPFlows {
			if i == 0 {
				require.Equal(t, "abc", smtpPreviewForTest(stream))
				require.True(t, stream.smtpBodyTruncated)
			} else {
				require.Equal(t, "\nx", smtpPreviewForTest(stream))
				require.False(t, stream.smtpBodyTruncated)
			}
		}
		send(false, Source{}, ".\r\n")
	}
	completed := 0
	for _, m := range snapshot() {
		if m.Subject == "reset-preview" {
			completed++
		}
	}
	require.Equal(t, 2, completed)
}

func TestSMTPEventDedicatedPreviewLimitPreservesFileLimit(t *testing.T) {
	r, send, _ := smtpSessionRuntime(t)
	r.cfg.IncludeEmailBodyPreview = true
	r.cfg.Files.MaxFileSize = 100
	r.cfg.EmailBodyPreviewMaxBytes = 3
	send(false, Source{}, "MAIL FROM:<private@example.test>\r\nDATA\r\n")
	send(true, Source{}, "250 sender\r\n354 continue\r\n")
	send(false, Source{}, "Subject: limited\r\n\r\nabcdef\r\n")
	for _, stream := range r.activeTCPFlows {
		require.Equal(t, "abc", smtpPreviewForTest(stream))
		require.True(t, stream.smtpBodyTruncated)
	}
	require.EqualValues(t, 100, r.cfg.Files.MaxFileSize)
}

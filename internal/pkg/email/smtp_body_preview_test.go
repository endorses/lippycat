package email

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestSMTPBodyPreviewUTF8ByteLimitAtCompletedMessage(t *testing.T) {
	for _, tc := range []struct {
		name, body, want   string
		limit              int
		capture, truncated bool
	}{
		{"disabled", "private\xffbody", "", 3, false, false},
		{"exact ASCII", "abc", "abc", 3, true, false},
		{"ASCII truncated", "abcd", "abc", 3, true, true},
		{"valid rune boundary", "aéz", "a", 2, true, true},
		{"valid rune exact", "aé", "aé", 3, true, false},
		{"invalid expansion", "a\xffz", "a", 3, true, true},
		{"invalid exact", "\xff", "\uFFFD", 3, true, false},
		{"invalid cannot fit", "\xff", "", 1, true, true},
		{"invalid run", "\xff\xfez", "\uFFFDz", 4, true, false},
		{"literal replacement", "\uFFFDz", "\uFFFD", 3, true, true},
		{"newline bound", "a\r\nb", "a\n", 2, true, true},
		{"empty body line", "", "", 1, true, false},
		{"leading empty line", "\r\nbody", "\nbody", 5, true, false},
		{"leading empty lines", "\r\n\r\nbody", "\n\nbody", 6, true, false},
		{"leading newline fills bound", "\r\nbody", "\n", 1, true, true},
		{"only empty lines at bound", "\r\n\r\n", "\n\n", 2, true, false},
		{"only empty lines exceed bound", "\r\n\r\n", "\n", 1, true, true},
		{"trailing empty line at bound", "a\r\n", "a\n", 2, true, false},
		{"leading empty disabled", "\r\nbody", "", 1, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 32)}
			f := NewSMTPStreamFactory(context.Background(), h, SMTPStreamFactoryConfig{CaptureBody: tc.capture, MaxBodySize: tc.limit}).(*smtpStreamFactory)
			t.Cleanup(func() { require.NoError(t, f.Shutdown()) })
			a := capture.NewTCPAssembler(f)
			commands := "MAIL FROM:<private@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n"
			a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 100, true, commands), time.Unix(100, 0))
			a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(25, 12345, 900, false, "250 sender\r\n250 recipient\r\n354 continue\r\n"), time.Unix(100, 0))
			content := "Subject: private subject\r\n\r\n" + tc.body + "\r\n.\r\n"
			a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, uint32(101+len(commands)), false, content), time.Unix(100, 0))
			a.FlushAll()
			f.workers.drain()
			complete := 0
			for len(h.messages) > 0 {
				m := (<-h.messages).metadata
				if m.Command != "DATA_COMPLETE" {
					continue
				}
				complete++
				require.Equal(t, tc.want, m.BodyPreview)
				require.True(t, utf8.ValidString(m.BodyPreview))
				require.LessOrEqual(t, len(m.BodyPreview), tc.limit)
				require.Equal(t, tc.truncated, m.BodyTruncated)
				require.Equal(t, len(strings.ReplaceAll(tc.body, "\r\n", "\n"))+1, m.BodySize)
			}
			require.Equal(t, 1, complete)
		})
	}
}

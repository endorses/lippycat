package email

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestPOP3CompletedPreviewOptInEncodedBoundAndReset(t *testing.T) {
	for _, tc := range []struct {
		name, body, want   string
		limit              int
		capture, truncated bool
	}{
		{"disabled", "private\xffbody", "", 3, false, false},
		{"exact", "abc", "abc", 3, true, false},
		{"truncated", "abcd", "abc", 3, true, true},
		{"valid rune boundary", "aéz", "a", 2, true, true},
		{"invalid expansion", "a\xffz", "a", 3, true, true},
		{"invalid exact", "\xff", "\uFFFD", 3, true, false},
		{"invalid cannot fit", "\xff", "", 1, true, true},
		{"leading empty", "\r\nbody", "\nbody", 5, true, false},
		{"empty separation bound", "\r\nbody", "\n", 1, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 32)}
			f := NewPOP3StreamFactory(context.Background(), h, POP3StreamFactoryConfig{CaptureBody: tc.capture, MaxBodySize: tc.limit}).(*pop3StreamFactory)
			t.Cleanup(func() { require.NoError(t, f.Shutdown()) })
			a := capture.NewTCPAssembler(f)
			a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 110, 100, true, "RETR 1\r\nRETR 2\r\n"), time.Unix(100, 0))
			a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(110, 12345, 900, false, "+OK message\r\n"+tc.body+"\r\n.\r\n+OK next\r\n\r\n.\r\n"), time.Unix(100, 0))
			a.FlushAll()
			f.workers.drain()
			var complete []*types.EmailMetadata
			for len(h.messages) > 0 {
				m := <-h.messages
				if m.line == "" && m.metadata.IsServer && m.metadata.POP3Command == "RETR" {
					complete = append(complete, m.metadata)
				}
			}
			require.Len(t, complete, 2)
			require.Equal(t, tc.want, complete[0].BodyPreview)
			require.True(t, utf8.ValidString(complete[0].BodyPreview))
			require.LessOrEqual(t, len(complete[0].BodyPreview), tc.limit)
			require.Equal(t, tc.truncated, complete[0].BodyTruncated)
			require.Equal(t, len(strings.ReplaceAll(tc.body, "\r\n", "\n"))+1, complete[0].BodySize)
			require.Empty(t, complete[1].BodyPreview)
			require.False(t, complete[1].BodyTruncated)
			require.Equal(t, 1, complete[1].BodySize)
		})
	}
}

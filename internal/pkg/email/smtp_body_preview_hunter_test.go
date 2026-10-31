//go:build hunter || all

package email

import (
	"context"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

func TestNativeSMTPBodyPreviewByteLimit(t *testing.T) {
	for _, capture := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[capture], func(t *testing.T) {
			f := &processorMailForwarder{results: make(chan processorMailResult, 8)}
			clock := &processorMailClock{now: time.Unix(100, 0)}
			p, err := newEmailPacketProcessor(context.Background(), f, nil, SMTPStreamFactoryConfig{CaptureBody: capture, MaxBodySize: 3}, clock)
			require.NoError(t, err)
			t.Cleanup(p.Close)
			scope := mailScope(t, "preview")
			seq := processorMailStartData(t, p, scope, 100, "MAIL FROM:<private@example.test>\r\nDATA\r\n", clock.Now())
			body := "Subject: preview\r\n\r\na\xffz\r\n.\r\n"
			original := processorMailPacket(t, scope, seq, false, body, clock.Now())
			p.ProcessPacket(original)
			seenOriginal := false
			for range 3 {
				result := processorMailTake(t, f)
				require.True(t, utf8.ValidString(result.metadata.Email.BodyPreview))
				require.LessOrEqual(t, len(result.metadata.Email.BodyPreview), 3)
				if capture {
					require.Equal(t, "a", result.metadata.Email.BodyPreview)
				} else {
					require.Empty(t, result.metadata.Email.BodyPreview)
				}
				require.Equal(t, capture, result.metadata.Email.BodyTruncated)
				require.EqualValues(t, 4, result.metadata.Email.BodySize)
				if string(result.info.Packet.Data()) == string(original.Packet.Data()) {
					seenOriginal = true
				}
			}
			require.True(t, seenOriginal, "preview truncation must preserve original packet bytes")
			require.Empty(t, f.results)
		})
	}
}

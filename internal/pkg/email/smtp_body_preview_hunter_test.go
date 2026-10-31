//go:build hunter || all

package email

import (
	"bytes"
	"context"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

func TestNativeSMTPBodyPreviewByteLimit(t *testing.T) {
	for _, tc := range []struct {
		name, body, preview string
		limit, size         int
		capture, truncated  bool
	}{
		{"disabled", "a\xffz", "", 3, 4, false, false},
		{"invalid UTF-8", "a\xffz", "a", 3, 4, true, true},
		{"leading empty lines", "\r\n\r\nbody", "\n\nbody", 6, 7, true, false},
		{"leading newline limit", "\r\nbody", "\n", 1, 6, true, true},
		{"empty body line", "", "", 1, 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &processorMailForwarder{results: make(chan processorMailResult, 8)}
			clock := &processorMailClock{now: time.Unix(100, 0)}
			p, err := newEmailPacketProcessor(context.Background(), f, nil, SMTPStreamFactoryConfig{CaptureBody: tc.capture, MaxBodySize: tc.limit}, clock)
			require.NoError(t, err)
			t.Cleanup(p.Close)
			scope := mailScope(t, "preview")
			seq := processorMailStartData(t, p, scope, 100, "MAIL FROM:<private@example.test>\r\nDATA\r\n", clock.Now())
			body := "Subject: preview\r\n\r\n" + tc.body + "\r\n.\r\n"
			original := processorMailPacket(t, scope, seq, false, body, clock.Now())
			p.ProcessPacket(original)
			seenOriginal := false
			for range 3 {
				result := processorMailTake(t, f)
				require.True(t, utf8.ValidString(result.metadata.Email.BodyPreview))
				require.LessOrEqual(t, len(result.metadata.Email.BodyPreview), tc.limit)
				require.Equal(t, tc.preview, result.metadata.Email.BodyPreview)
				require.Equal(t, tc.truncated, result.metadata.Email.BodyTruncated)
				require.EqualValues(t, tc.size, result.metadata.Email.BodySize)
				if string(result.info.Packet.Data()) == string(original.Packet.Data()) {
					seenOriginal = true
				}
			}
			require.True(t, seenOriginal, "preview truncation must preserve original packet bytes")
			require.Empty(t, f.results)
		})
	}
}

func TestNativeSMTPBodyKeywordUsesRetainedPreview(t *testing.T) {
	for _, tc := range []struct {
		name, keyword     string
		capture, selected bool
	}{
		{"retained prefix", "keep", true, true},
		{"excluded suffix", "secret", true, false},
		{"disabled preview", "keep", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &processorMailForwarder{results: make(chan processorMailResult, 8)}
			clock := &processorMailClock{now: time.Unix(100, 0)}
			p, err := newEmailPacketProcessor(context.Background(), f, nil, SMTPStreamFactoryConfig{CaptureBody: tc.capture, MaxBodySize: 5}, clock)
			require.NoError(t, err)
			t.Cleanup(p.Close)
			p.UpdateContentFilter(NewContentFilter(ContentFilterConfig{Keywords: []string{tc.keyword}}))
			scope := mailScope(t, "preview-keyword")
			seq := processorMailStartData(t, p, scope, 100, "MAIL FROM:<private@example.test>\r\nDATA\r\n", clock.Now())
			body := "Subject: ordinary\r\n\r\n\r\nkeep secret\r\n.\r\n"
			original := processorMailPacket(t, scope, seq, false, body, clock.Now())
			p.ProcessPacket(original)
			if !tc.selected {
				require.Eventually(t, func() bool { return p.GetBufferStats().DiscardedPackets == 3 }, time.Second, time.Millisecond)
				require.Empty(t, f.results)
				return
			}
			seenOriginal := false
			for range 3 {
				result := processorMailTake(t, f)
				require.Equal(t, "\nkeep", result.metadata.Email.BodyPreview)
				require.True(t, result.metadata.Email.BodyTruncated)
				require.EqualValues(t, len("\nkeep secret\n"), result.metadata.Email.BodySize)
				if bytes.Equal(result.info.Packet.Data(), original.Packet.Data()) {
					seenOriginal = true
				}
			}
			require.True(t, seenOriginal)
			require.Empty(t, f.results)
		})
	}
}

func TestNativeSMTPBodyPreviewResetsBetweenTransactions(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 8)}
	clock := &processorMailClock{now: time.Unix(100, 0)}
	p, err := newEmailPacketProcessor(context.Background(), f, nil, SMTPStreamFactoryConfig{CaptureBody: true, MaxBodySize: 3}, clock)
	require.NoError(t, err)
	t.Cleanup(p.Close)
	scope := mailScope(t, "preview-reset")
	commands := "MAIL FROM:<private@example.test>\r\nDATA\r\n"
	client := processorMailStartData(t, p, scope, 100, commands, clock.Now())
	replies := "250 OK\r\n354 continue\r\n"
	server := uint32(40100 + len(replies))
	for i, tc := range []struct {
		body, preview string
		size          int
		truncated     bool
	}{
		{"abcdef\r\n", "abc", 7, true},
		{"", "", 0, false}, // Terminator immediately after headers: no body lines.
		{"\r\nx\r\n", "\nx", 3, false},
	} {
		if i > 0 {
			acceptance := "250 accepted\r\n"
			p.ProcessPacket(processorMailDirectionalPacket(t, scope, server, false, true, acceptance, clock.Now()))
			server += uint32(len(acceptance))
			p.ProcessPacket(processorMailPacket(t, scope, client, false, commands, clock.Now()))
			client += uint32(len(commands))
			p.ProcessPacket(processorMailDirectionalPacket(t, scope, server, false, true, replies, clock.Now()))
			server += uint32(len(replies))
		}
		content := "Subject: reset\r\n\r\n" + tc.body + ".\r\n"
		original := processorMailPacket(t, scope, client, false, content, clock.Now())
		p.ProcessPacket(original)
		client += uint32(len(content))
		seenOriginal := false
		for range 3 {
			result := processorMailTake(t, f)
			require.Equal(t, tc.preview, result.metadata.Email.BodyPreview, "transaction %d", i)
			require.EqualValues(t, tc.size, result.metadata.Email.BodySize, "transaction %d", i)
			require.Equal(t, tc.truncated, result.metadata.Email.BodyTruncated, "transaction %d", i)
			seenOriginal = seenOriginal || bytes.Equal(result.info.Packet.Data(), original.Packet.Data())
		}
		require.True(t, seenOriginal)
		require.Empty(t, f.results)
	}
}

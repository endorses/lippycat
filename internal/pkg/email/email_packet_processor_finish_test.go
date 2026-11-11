//go:build hunter || all

package email

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMailFinishCaptureDrainsRealEOFWithoutFutureTime(t *testing.T) {
	for _, complete := range []bool{false, true} {
		t.Run(map[bool]string{false: "incomplete DATA", true: "complete DATA"}[complete], func(t *testing.T) {
			f := &processorMailForwarder{results: make(chan processorMailResult, 32)}
			p, clock := processorMail(t, MailBufferConfig{}, true, f)
			scope := mailScope(t, "finite-eof")
			at := clock.Now()
			commands := "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n"
			seq := processorMailStartData(t, p, scope, 100, commands, at)
			body := "Subject: selected\r\n\r\nbody\r\n"
			if complete {
				body += ".\r\n"
			}
			p.ProcessPacket(processorMailPacket(t, scope, seq, false, body, at))
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			require.NoError(t, p.FinishCapture(ctx))
			require.Equal(t, at, clock.Now())
			require.Zero(t, p.GetBufferStats().ActiveBuffers)
			if complete {
				require.NotEmpty(t, f.results)
				for len(f.results) > 0 {
					r := <-f.results
					require.Equal(t, at, r.info.Packet.Metadata().Timestamp)
					require.Equal(t, "selected", r.metadata.Email.Subject)
				}
			} else {
				require.Empty(t, f.results, "EOF cannot manufacture a DATA terminator")
			}
			before := p.GetBufferStats()
			p.ProcessPacket(processorMailPacket(t, scope, seq+uint32(len(body)), false, ".\r\n", at))
			require.Equal(t, before, p.GetBufferStats(), "finished input cannot admit or reject another original through the store")
			require.Empty(t, f.results)
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedMetadataBytes)
		})
	}
}
func TestMailFinishCaptureCancellationRetainsBlockedCallbackOwnership(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 32), entered: make(chan struct{}), release: make(chan struct{})}
	p, clock := processorMail(t, MailBufferConfig{}, true, f)
	release := false
	defer func() {
		if !release {
			close(f.release)
		}
	}()
	scope := mailScope(t, "cancel-finish")
	seq := processorMailStartData(t, p, scope, 100, "MAIL FROM:<a@example.test>\r\nDATA\r\n", clock.Now())
	p.ProcessPacket(processorMailPacket(t, scope, seq, false, "Subject: selected\r\n\r\nbody\r\n.\r\n", clock.Now()))
	select {
	case <-f.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("forward callback did not start")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, p.FinishCapture(ctx), context.Canceled)
	require.ErrorIs(t, p.ctx.Err(), context.Canceled)
	require.Positive(t, p.GetBufferStats().RetainedMetadataBytes, "caller cancellation cannot reclaim callback-held metadata")
	select {
	case <-p.finishDone:
		t.Fatal("finish joined a still-blocked callback")
	default:
	}
	close(f.release)
	release = true
	joined, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	require.NoError(t, p.FinishCapture(joined))
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedMetadataBytes)
	require.Zero(t, p.GetBufferStats().ActiveBuffers)
}

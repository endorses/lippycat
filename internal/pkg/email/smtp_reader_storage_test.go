//go:build hunter || all

package email

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestNativeSMTPReaderStorageRefusalPublishesLossBeforeWorkersRetire(t *testing.T) {
	provider := &smtpBudgetNativeProvider{processorMailForwarder: processorMailForwarder{results: make(chan processorMailResult, 32)}, loss: make(chan string, 32)}
	clock := &processorMailClock{now: time.Unix(100, 0)}
	p, err := newEmailPacketProcessor(context.Background(), provider, nil, SMTPStreamFactoryConfig{HunterBuffer: MailBufferConfig{MaxContentBytes: 96 << 10}}, clock)
	require.NoError(t, err)
	t.Cleanup(p.Close)
	scope := mailScope(t, "queued-reader")
	var ordinal uint64
	process := func(info capture.PacketInfo) {
		info.SourceSequence = ordinal
		ordinal++
		p.ProcessPacket(info)
	}
	process(processorMailPacket(t, scope, 100, true, "", clock.Now()))
	p.generationsMu.Lock()
	var generation *hunterMailGeneration
	for _, g := range p.generations {
		generation = g
	}
	p.generationsMu.Unlock()
	require.NotNil(t, generation)
	generation.publication.Lock()
	locked := true
	defer func() {
		if locked {
			generation.publication.Unlock()
		}
	}()
	commands := "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n"
	process(processorMailPacket(t, scope, 101, false, commands, clock.Now()))
	process(processorMailDirectionalPacket(t, scope, 40100, false, true, "250 sender\r\n250 recipient\r\n354 continue\r\n", clock.Now()))
	// The first command handoff is deliberately blocked. Short body lines fit
	// native framing, while their queued reader copies share one content budget.
	seq := uint32(101 + len(commands))
	for range 4 {
		body := strings.Repeat("bounded queued input\r\n", 1000)
		process(processorMailPacket(t, scope, seq, false, body, clock.Now()))
		seq += uint32(len(body))
		if p.GetBufferStats().AbortedSessions != 0 {
			break
		}
	}
	require.EqualValues(t, 1, p.GetBufferStats().AbortedSessions)
	require.NotNil(t, generation.TCPStreamConnection)
	select {
	case reason := <-provider.loss:
		require.Equal(t, "metadata_limit", reason)
	case <-time.After(time.Second):
		t.Fatal("reader storage refusal did not report its owning session")
	}
	generation.publication.Unlock()
	locked = false
	p.Close()
	require.Empty(t, provider.results)
	require.Empty(t, provider.loss, "one aborted owner reports its first loss once")
	stats := p.GetBufferStats()
	require.Zero(t, stats.RetainedBytes)
	require.Zero(t, stats.RetainedMetadataBytes)
	require.Zero(t, stats.ActiveBuffers)
}

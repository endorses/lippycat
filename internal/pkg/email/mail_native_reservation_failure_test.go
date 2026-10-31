//go:build hunter || all

package email

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The provider's first proof bound is unfulfillable under one real configured
// store envelope. Selection construction must never run for that detached raw
// original. Later sessions use the ordinary bounded fixture provider.
type nativeProofRefusalProvider struct {
	parserOutcomeNativeProvider
	store      *MailBufferStore
	bound      int
	budgets    atomic.Int32
	selections atomic.Int32
	requested  chan EmailTCPBufferStats
}

func (p *nativeProofRefusalProvider) MailOriginalOwnersBudget(snapshot MailSelectionSnapshot, owners int) (int, error) {
	if p.budgets.Add(1) == 1 {
		p.requested <- p.store.Stats()
		return p.bound, nil
	}
	return p.deferredNativeMailProvider.MailOriginalOwnersBudget(snapshot, owners)
}
func (p *nativeProofRefusalProvider) SelectMailOriginalOwners(snapshot MailSelectionSnapshot, owners []MailOwnerSelection, limit int) (MailSelectedContribution, error) {
	p.selections.Add(1)
	return p.deferredNativeMailProvider.SelectMailOriginalOwners(snapshot, owners, limit)
}

func TestNativeMailProofReservationRefusalCountsDetachedOriginalOnce(t *testing.T) {
	const envelope = 64 << 10
	for _, kind := range []string{"content", "session", "aggregate"} {
		t.Run(kind, func(t *testing.T) {
			limits := MailBufferConfig{MaxContentBytes: 1 << 20, MaxSessionBytes: 1 << 20, MaxBytes: 4 << 20}
			switch kind {
			case "content":
				limits.MaxContentBytes = envelope
			case "session":
				limits.MaxSessionBytes = envelope
			case "aggregate":
				limits.MaxBytes = envelope
			}
			provider := &nativeProofRefusalProvider{
				parserOutcomeNativeProvider: parserOutcomeNativeProvider{deferredNativeMailProvider: deferredNativeMailProvider{
					processorMailForwarder: processorMailForwarder{results: make(chan processorMailResult, 32)}, owners: make(chan []string, 32),
				}},
				bound: envelope + 1, requested: make(chan EmailTCPBufferStats, 1),
			}
			clock := &processorMailClock{now: time.Unix(100, 0)}
			p, err := newEmailPacketProcessor(context.Background(), provider, NewContentFilter(ContentFilterConfig{SubjectPatterns: []string{"selected-*"}}), SMTPStreamFactoryConfig{HunterBuffer: limits}, clock)
			require.NoError(t, err)
			provider.store = p.store
			t.Cleanup(p.Close)
			scope := mailScope(t, "proof-refused")
			const command = "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n"
			const approval = "250 sender\r\n250 recipient\r\n354 continue\r\n"
			const firstBody = "Subject: selected-first\r\n\r\nbody\r\n.\r\n"
			const secondBody = "Subject: selected-second\r\n\r\nbody\r\n.\r\n"
			type part struct {
				server, fin bool
				text        string
			}
			parts := []part{{text: command}, {server: true, text: approval}, {text: firstBody + command}, {server: true, text: "250 accepted\r\n" + approval}, {text: secondBody}, {server: true, text: "250 accepted\r\n"}, {fin: true}, {server: true, fin: true}}
			p.ProcessPacket(processorMailPacket(t, scope, 100, true, "", clock.Now()))
			p.generationsMu.Lock()
			var generation *hunterMailGeneration
			for _, g := range p.generations {
				generation = g
			}
			p.generationsMu.Unlock()
			require.NotNil(t, generation)
			require.True(t, generation.sharedOriginals)
			// Queue both transactions before callbacks can resolve either owner.
			// The first proof refusal must include all later originals once.
			generation.publication.Lock()
			blocked := true
			defer func() {
				if blocked {
					generation.publication.Unlock()
				}
			}()
			seq := [2]uint32{101, 40100}
			for _, part := range parts {
				dir := 0
				if part.server {
					dir = 1
				}
				info := processorMailDirectionalPacket(t, scope, seq[dir], false, part.server, part.text, clock.Now())
				if part.fin {
					info = parserOutcomeFIN(t, info)
				}
				p.ProcessPacket(info)
				seq[dir] += uint32(len(part.text))
			}
			held := p.GetBufferStats()
			require.Equal(t, 1+len(parts), held.TotalPackets)
			require.Zero(t, held.AbortedSessions)
			generation.publication.Unlock()
			blocked = false
			require.Eventually(t, func() bool { return p.GetBufferStats().AbortedSessions == 1 && p.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
			require.Len(t, provider.requested, 1, "the configured envelope must refuse at detached proof reservation")
			request := <-provider.requested
			require.Equal(t, 1, request.InFlightPackets, "the original was detached before provider proof reservation")
			require.Positive(t, request.InFlightBytes)
			require.Positive(t, request.InFlightSelectionBytes)
			require.Positive(t, request.RetainedMetadataBytes)
			require.EqualValues(t, 1, provider.budgets.Load())
			require.Zero(t, provider.selections.Load(), "refuse before allocating the grouped selection proof")
			require.Empty(t, provider.results)
			fault := p.GetBufferStats()
			require.Equal(t, uint64(request.TotalPackets), fault.LostPackets, "count the detached observation and every queued successor exactly once")
			require.Equal(t, request.DiscardedPackets, fault.DiscardedPackets)
			require.Equal(t, uint64(held.TotalPackets), fault.LostPackets+fault.DiscardedPackets)
			provider.lossMu.Lock()
			reasons := append([]string(nil), provider.lossReasons...)
			counts := append([]uint64(nil), provider.lossCounts...)
			provider.lossMu.Unlock()
			require.Equal(t, []string{"selection_limit"}, reasons)
			require.Equal(t, []uint64{fault.LostPackets}, counts)
			require.Zero(t, fault.RetainedBytes)
			require.Zero(t, fault.RetainedMetadataBytes)
			require.Zero(t, fault.InFlightPackets)
			require.Zero(t, fault.InFlightSelectionBytes)
			// The same tuple in another capture scope must still complete normally.
			healthy := mailScope(t, "proof-healthy")
			p.ProcessPacket(processorMailPacket(t, healthy, 100, true, "", clock.Now()))
			p.ProcessPacket(processorMailPacket(t, healthy, 101, false, command, clock.Now()))
			p.ProcessPacket(processorMailDirectionalPacket(t, healthy, 40100, false, true, approval, clock.Now()))
			p.ProcessPacket(processorMailPacket(t, healthy, 101+uint32(len(command)), false, firstBody, clock.Now()))
			p.ProcessPacket(processorMailDirectionalPacket(t, healthy, 40100+uint32(len(approval)), false, true, "250 accepted\r\n", clock.Now()))
			p.ProcessPacket(parserOutcomeFIN(t, processorMailPacket(t, healthy, 101+uint32(len(command)+len(firstBody)), false, "", clock.Now())))
			p.ProcessPacket(parserOutcomeFIN(t, processorMailDirectionalPacket(t, healthy, 40100+uint32(len(approval)+len("250 accepted\r\n")), false, true, "", clock.Now())))
			require.Eventually(t, func() bool { return p.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
			require.Len(t, provider.results, 4)
			for len(provider.results) > 0 {
				result := <-provider.results
				require.Equal(t, healthy, result.info.ObservationScope)
				require.NotNil(t, result.metadata)
				require.Equal(t, "selected-first", result.metadata.Email.Subject)
			}
			p.Close()
			final := p.GetBufferStats()
			require.EqualValues(t, 1, final.AbortedSessions)
			require.Equal(t, fault.LostPackets, final.LostPackets)
			require.Zero(t, final.RetainedBytes)
			require.Zero(t, final.RetainedMetadataBytes)
			require.Zero(t, final.RetainedSelectionBytes)
			require.Zero(t, final.TotalPackets)
		})
	}
}

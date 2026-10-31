//go:build hunter || all

package email

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type parserOutcomeNativeProvider struct {
	deferredNativeMailProvider
	lossMu      sync.Mutex
	lossReasons []string
	lossCounts  []uint64
}

func (p *parserOutcomeNativeProvider) RecordEmailLoss(reason string, n uint64) {
	p.losses.Add(n)
	p.lossMu.Lock()
	defer p.lossMu.Unlock()
	p.lossReasons = append(p.lossReasons, reason)
	p.lossCounts = append(p.lossCounts, n)
}

func parserOutcomeFIN(t *testing.T, info capture.PacketInfo) capture.PacketInfo {
	t.Helper()
	ip := *info.Packet.NetworkLayer().(*layers.IPv4)
	tcp := *info.Packet.TransportLayer().(*layers.TCP)
	tcp.FIN = true
	require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
	wire := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &ip, &tcp))
	ci := info.Packet.Metadata().CaptureInfo
	info.Packet = gopacket.NewPacket(wire.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	info.Packet.Metadata().CaptureInfo = ci
	return info
}

func TestNativeSMTPParserFailureIsIndependentOfFINArrival(t *testing.T) {
	for _, finsBeforeFault := range []bool{false, true} {
		t.Run(map[bool]string{false: "parser fault before FIN", true: "FIN queued before parser fault"}[finsBeforeFault], func(t *testing.T) {
			provider := &parserOutcomeNativeProvider{deferredNativeMailProvider: deferredNativeMailProvider{processorMailForwarder: processorMailForwarder{results: make(chan processorMailResult, 16)}, owners: make(chan []string, 16)}}
			clock := &processorMailClock{now: time.Unix(100, 0)}
			const pendingLimit = 4096
			p, err := newEmailPacketProcessor(context.Background(), provider, NewContentFilter(ContentFilterConfig{SubjectPatterns: []string{"selected-*"}}), SMTPStreamFactoryConfig{MaxPendingBytes: pendingLimit}, clock)
			require.NoError(t, err)
			t.Cleanup(p.Close)
			scope := mailScope(t, "parser-outcome")
			command := "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n"
			approval := "250 sender\r\n250 recipient\r\n354 continue\r\n"
			// The observer only retains each short native framing line and coalesced
			// ownership ranges. The parser retains cumulative transaction input, so the
			// body exceeds its pending budget without overflowing the native observer.
			body := "Subject: selected-body\r\n\r\n" + strings.Repeat("short body line\r\n", 400) + ".\r\n"
			originals := []capture.PacketInfo{
				processorMailPacket(t, scope, 100, true, "", clock.Now()),
				processorMailPacket(t, scope, 101, false, command, clock.Now().Add(time.Millisecond)),
				processorMailDirectionalPacket(t, scope, 40100, false, true, approval, clock.Now().Add(2*time.Millisecond)),
				processorMailPacket(t, scope, 101+uint32(len(command)), false, body, clock.Now().Add(3*time.Millisecond)),
				parserOutcomeFIN(t, processorMailPacket(t, scope, 101+uint32(len(command)+len(body)), false, "", clock.Now().Add(4*time.Millisecond))),
				parserOutcomeFIN(t, processorMailDirectionalPacket(t, scope, 40100+uint32(len(approval)), false, true, "", clock.Now().Add(5*time.Millisecond))),
			}
			for i := range originals {
				originals[i].SourceSequence = uint64(i)
			}
			p.ProcessPacket(originals[0])
			p.generationsMu.Lock()
			require.Len(t, p.generations, 1)
			var generation *hunterMailGeneration
			for _, g := range p.generations {
				generation = g
			}
			p.generationsMu.Unlock()
			require.True(t, generation.sharedOriginals)
			generation.publication.Lock()
			blocked := true
			defer func() {
				if blocked {
					generation.publication.Unlock()
				}
			}()
			for _, info := range originals[1:4] {
				p.ProcessPacket(info)
			}
			generation.smtp.mu.Lock()
			nativeBytes := generation.smtp.controlBytesLocked()
			nativeEnd := generation.smtp.next[0]
			protocolFailed := generation.smtp.protocolFailed
			generation.smtp.mu.Unlock()
			require.False(t, protocolFailed)
			require.LessOrEqual(t, nativeBytes, pendingLimit)
			require.Greater(t, nativeEnd, int64(pendingLimit))
			require.Zero(t, p.GetBufferStats().AbortedSessions, "native observer accepted complete framed bytes before parser reads them")
			if finsBeforeFault {
				for _, info := range originals[4:] {
					p.ProcessPacket(info)
				}
			}
			held := p.GetBufferStats()
			require.Empty(t, provider.results)
			require.Positive(t, held.RetainedBytes)
			generation.publication.Unlock()
			blocked = false
			if finsBeforeFault {
				require.Eventually(t, func() bool { return p.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
			} else {
				require.Eventually(t, func() bool { generation.mu.Lock(); defer generation.mu.Unlock(); return generation.parserWorkers < 2 }, time.Second, time.Millisecond, "over-limit client parser exited while native halves remain open")
			}
			fault := p.GetBufferStats()
			require.EqualValues(t, 1, fault.AbortedSessions, "parser budget failure must be explicit even when native FIN already arrived")
			require.Empty(t, provider.results, "incomplete over-limit input cannot acquire completed message authority")
			// A SYN or other control original may have been discarded by the initial
			// MAIL callback; all remaining retained observations must be charged as loss
			// by this one fault, with no timing-dependent silent discard.
			require.Equal(t, uint64(held.TotalPackets), fault.LostPackets+fault.DiscardedPackets)
			require.GreaterOrEqual(t, fault.LostPackets, uint64(3), "command, captured approval and over-limit body are failed message observations")
			provider.lossMu.Lock()
			reasons := append([]string(nil), provider.lossReasons...)
			counts := append([]uint64(nil), provider.lossCounts...)
			provider.lossMu.Unlock()
			require.Equal(t, []string{"parser_end"}, reasons)
			require.Equal(t, []uint64{fault.LostPackets}, counts)
			if !finsBeforeFault {
				for _, info := range originals[4:] {
					p.ProcessPacket(info)
				}
			}
			p.Close()
			final := p.GetBufferStats()
			require.EqualValues(t, 1, final.AbortedSessions)
			require.Empty(t, provider.results)
			require.Zero(t, final.ActiveBuffers)
			require.Zero(t, final.TotalPackets)
			require.Zero(t, final.RetainedBytes)
			require.Zero(t, final.RetainedMetadataBytes)
			require.Zero(t, final.RetainedSelectionBytes)
			require.Zero(t, final.InFlightContentBytes)
		})
	}
}

//go:build processor || tap || all

package processor

import (
	"bytes"
	"context"
	"math"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestVirtualHunterSeparatesCaptureLaneLossFromShutdown(t *testing.T) {
	oversized := bytes.Repeat([]byte("x"), 1024)
	for _, tc := range []struct {
		name                   string
		port                   layers.UDPPort
		payload                []byte
		regular, sip, shutdown uint64
	}{
		{name: "selected product abandoned at shutdown", port: 12345, payload: []byte("one"), shutdown: 1},
		{name: "regular capture lane refusal", port: 12345, payload: oversized, regular: 1},
		{name: "SIP capture lane refusal", port: 5060, payload: append([]byte("INVITE sip:callee@example.test SIP/2.0\r\n"), oversized...), sip: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "one.pcap")
			writeTestPCAP(t, path, semanticUDPPacket(t, net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2), 45000, tc.port, tc.payload))
			cfg := source.DefaultLocalSourceConfig()
			cfg.CapturePayloadBytes, cfg.BatchSize, cfg.BatchBuffer = 512, 1, 1
			// A file-backed capture interface makes live admission deterministic. Clean
			// reader EOF keeps the source and its unconsumed output alive until cancel.
			cfg.CaptureInterfaces = func() []pcaptypes.PcapInterface {
				return []pcaptypes.PcapInterface{pcaptypes.CreateOfflinePathInterface(path)}
			}
			local := source.NewLocalSource(cfg)
			local.SetPacketDemand(func() bool { return true })
			p := &Processor{packetSource: local, config: Config{ProcessorID: "tap"}, sessionOutputManager: newSessionOutputManager(nil, nil), forwardingCounters: processorcount.NewForwardingCounters()}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- local.Start(ctx) }()
			stop := sync.OnceFunc(func() {
				cancel()
				select {
				case err := <-done:
					require.NoError(t, err)
				case <-time.After(5 * time.Second):
					t.Error("capture did not stop")
				}
			})
			defer stop()
			require.Eventually(t, func() bool {
				s := local.Stats()
				return s.CaptureBufferRegularDrops == tc.regular && s.CaptureBufferSIPDrops == tc.sip && uint64(len(local.Batches())) == tc.shutdown
			}, 5*time.Second, time.Millisecond)
			stop()

			laneLoss := tc.regular + tc.sip
			got := p.SynthesizeVirtualHunter().GetStats()
			require.Equal(t, tc.shutdown, got.GetShutdownDiscardedPacketProducts())
			require.Equal(t, tc.shutdown, got.GetRetirementDiscards())
			require.EqualValues(t, 1, got.GetPacketsDropped())
			require.Equal(t, laneLoss, got.GetCaptureLosses())
			require.Zero(t, got.GetBatchChannelDrops())
			require.False(t, got.GetCountersSaturated())
			p.forwardingCounters.RecordEventLoss(eventsv1.LossKind_LOSS_KIND_CAPTURE, 3)
			after := p.SynthesizeVirtualHunter().GetStats()
			require.Equal(t, laneLoss+3, after.GetCaptureLosses())
			require.Equal(t, got.CounterEpoch, after.CounterEpoch)
			require.Equal(t, got.GetPacketsDropped(), after.GetPacketsDropped())
			if laneLoss != 0 {
				p.forwardingCounters.RecordEventLoss(eventsv1.LossKind_LOSS_KIND_CAPTURE, math.MaxUint64-3)
				require.False(t, p.forwardingSnapshot().CaptureEventLossSaturated)
				saturated := p.SynthesizeVirtualHunter().GetStats()
				require.Equal(t, uint64(math.MaxUint64), saturated.GetCaptureLosses())
				require.True(t, saturated.GetCountersSaturated())
			}
		})
	}
}

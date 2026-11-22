//go:build all

package hunter

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/stretchr/testify/require"
)

func TestNativeHTTPActualReconnectPreservesSegmentedRequest(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{false: "same capture", true: "new capture"}[restart], func(t *testing.T) {
			var calls atomic.Uint32
			var owner *httpcapture.HTTPPacketProcessor
			config := Config{SupportedFilterTypes: []string{"bpf", "ip_address", "http_host", "http_url"}, HTTPPacketProcessorFactory: func(ctx context.Context, h *Hunter) (*httpcapture.HTTPPacketProcessor, error) {
				calls.Add(1)
				var err error
				owner, err = concreteHTTPFactory(ctx, h)
				return owner, err
			}}
			f := startNativeReconnect(t, config, []*management.Filter{{Id: "host", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "example.test", Enabled: true}}, nil)
			initial := owner
			first := httpIngressOriginal(t, 100, "GET /carried HTTP/1.1\r\nHo")
			second := httpIngressOriginal(t, 100+uint32(len(first.Packet.TransportLayer().LayerPayload())), "st: example.test\r\n\r\n")
			originals := reconnectRetime([]capture.PacketInfo{first, second}, time.Now())
			f.send(originals[0])
			require.Eventually(t, func() bool {
				stats := owner.GetBufferStats()
				return stats.ProcessedPackets == 1 && stats.RetainedPackets > 0 && stats.ActiveSessions > 0
			}, 5*time.Second, time.Millisecond, "the actual HTTP owner must retain the incomplete prefix before transport retirement")
			f.reconnect()
			require.Same(t, initial, owner)
			require.EqualValues(t, 1, calls.Load())
			want := originals
			if restart {
				boundary := f.restartCapture()
				oldSuffix := reconnectRetime(originals[1:], time.Now())
				require.True(t, oldSuffix[0].Packet.Metadata().Timestamp.After(boundary))
				f.send(oldSuffix...)
				want = reconnectFreshFlow(t, originals, 80, time.Now())
				// Keep synthetic observations within the elapsed live capture
				// interval rather than spacing them into the future.
				for i := range want {
					want[i].Packet.Metadata().Timestamp = time.Now()
				}
				f.send(want...)
			} else {
				f.send(originals[1])
			}
			wantProcessed := uint64(2)
			if restart {
				wantProcessed = 4
			}
			require.Eventually(t, func() bool { return owner.GetBufferStats().ProcessedPackets == wantProcessed },
				5*time.Second, time.Millisecond, "all submitted originals must reach the native owner before EOF")
			// Join native EOF before checking ordered publication: the rejected
			// old-epoch fragment must settle before later originals can advance.
			reconnectSettleNative(t, f, func(context.Context) error { owner.FinishCapture(); return nil }, 2)
			reconnectAssertOriginals(t, f.receive(2), want, []int{0, 1}, "host")
			require.EqualValues(t, 2, f.h.statsCollector.ToProto(0).PacketsForwarded,
				"the prior epoch's incomplete prefix and new-epoch suffix cannot form another selected request")
			require.Zero(t, owner.GetBufferStats().RetainedPackets)
			require.EqualValues(t, 1, calls.Load())
			f.stop()
		})
	}
}

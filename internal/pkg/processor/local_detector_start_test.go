//go:build processor || tap || all

package processor

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestProcessorJoinsLocalSourceConfigurationStartupRefusal(t *testing.T) {
	for _, key := range []string{"detector.max_flows", "ipv4_defrag.max_datagrams", "ipv6_defrag.max_datagrams"} {
		t.Run(key, func(t *testing.T) {
			previous := *viper.GetViper()
			t.Cleanup(func() { *viper.GetViper() = previous })
			viper.Reset()
			p, err := newTestProcessor(t, Config{ProcessorID: "tap-detector-start", ListenAddr: "127.0.0.1:0"})
			require.NoError(t, err)
			var captureCalled atomic.Bool
			local := source.NewLocalSource(source.LocalSourceConfig{BufferSize: 8, BatchBuffer: 1, CaptureInterfaces: func() []pcaptypes.PcapInterface { captureCalled.Store(true); return nil }})
			p.SetPacketSource(local)
			// The processor has accepted its configuration; the directly owned source
			// must still refuse a later invalid configuration and complete its channel.
			viper.Set(key, 0)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- p.Start(ctx) }()
			select {
			case err := <-done:
				require.ErrorContains(t, err, key)
			case <-time.After(5 * time.Second):
				t.Fatal("processor did not join the failed source's batch consumer")
			}
			require.False(t, captureCalled.Load())
			select {
			case _, open := <-local.Batches():
				require.False(t, open)
			default:
				t.Fatal("failed source did not close Batches")
			}
			require.ErrorContains(t, local.Start(t.Context()), "local capture source is closed")
		})
	}
}

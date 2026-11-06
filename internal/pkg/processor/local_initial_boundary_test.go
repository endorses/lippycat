//go:build tap || all

package processor

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
)

func TestTapInitialApplicationPublicationPrecedesFirstSourceOpen(t *testing.T) {
	for _, reject := range []bool{false, true} {
		t.Run(map[bool]string{false: "published_before_open", true: "prepare_rejected"}[reject], func(t *testing.T) {
			p, err := newTestProcessor(t, Config{ProcessorID: "initial-boundary-tap", ListenAddr: "127.0.0.1:0"})
			require.NoError(t, err)
			app, err := hunter.NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(app.Close)
			app.SetNoFilterPolicy(hunter.NoFilterPolicyAllow)
			probe := &localPreparedPolicyProbe{ApplicationFilter: app}
			if reject {
				probe.fail = errors.New("initial candidate preparation rejected")
			}
			var opens atomic.Int32
			initializedAtOpen := make(chan bool, 1)
			file, err := os.Open(processorFinitePCAP(t, false))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, file.Close()) })
			config := source.DefaultLocalSourceConfig()
			config.ProcessorID = p.config.ProcessorID
			config.BufferSize = 8
			config.BatchBuffer = 1
			config.CaptureInterfaces = func() []pcaptypes.PcapInterface {
				opens.Add(1)
				initializedAtOpen <- app.IsPolicyInitialized()
				return []pcaptypes.PcapInterface{pcaptypes.CreateOfflineInterface(file)}
			}
			local := source.NewLocalSource(config)
			require.NoError(t, app.SetSourceID(local.SourceID()))
			local.SetApplicationFilter(probe)
			target := filtering.NewLocalTarget(filtering.LocalTargetConfig{SourceID: local.SourceID()})
			target.SetApplicationFilter(probe)
			target.SetBPFUpdater(local)
			p.SetPacketSource(local)
			p.SetFilterTarget(target)
			require.False(t, app.IsPolicyInitialized())
			require.False(t, local.IsStarted())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- p.Start(ctx) }()
			if reject {
				select {
				case err := <-done:
					require.ErrorContains(t, err, "startup filter reconciliation failed")
				case <-time.After(5 * time.Second):
					t.Fatal("rejected initial policy did not finish startup")
				}
				require.Zero(t, opens.Load())
				require.False(t, app.IsPolicyInitialized())
				require.False(t, target.IsPolicyInitialized())
				require.False(t, local.IsStarted())
				return
			}
			select {
			case initialized := <-initializedAtOpen:
				require.True(t, initialized, "a source cannot open before complete initial application publication")
			case err := <-done:
				t.Fatalf("startup failed before capture open: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("initial capture source did not open")
			}
			require.True(t, target.IsPolicyInitialized())
			require.EqualValues(t, 1, opens.Load())
			require.Eventually(t, func() bool { return local.Stats().PacketsCaptured > 0 }, 5*time.Second, time.Millisecond, "source must pass its startup barrier before shutdown")
			cancel()
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("tap did not join initial capture")
			}
		})
	}
}

package source

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

func TestLocalBatchingPreservesObservationScope(t *testing.T) {
	for _, lane := range []string{"capture", "injected", "packet-only"} {
		t.Run(lane, func(t *testing.T) {
			cfg := DefaultLocalSourceConfig()
			cfg.BatchSize = 1
			s := NewLocalSource(cfg)
			ctx, cancel := context.WithCancel(context.Background())
			s.ctx = ctx
			input := make(chan capture.PacketInfo, 1)
			injected := make(chan InjectedPacket, 1)
			s.SetTCPInjectionChannel(injected)
			scope, err := observationscope.New(observationscope.Facts{
				NodeID: "tap", CaptureEpoch: "capture", ObservationDomainKnown: true,
				InputFile: "local-input", FileArgumentIndexKnown: true,
				FileSectionID: 2, FileSectionIDKnown: true, FileInterfaceIDKnown: true,
			})
			require.NoError(t, err)
			info := buildTCPPacket(t, 1)
			info.ObservationScope, info.SourcePath, info.SourceIndex = scope, "local-input", 4
			info.SourceSequence = 7
			if lane == "packet-only" {
				capture.StampObservationScope(info.Packet, scope)
				info.ObservationScope = observationscope.Scope{}
			}
			if lane == "injected" {
				injected <- InjectedPacket{PacketInfo: info}
			} else {
				input <- info
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.batchingWorker(input)
			}()
			t.Cleanup(func() {
				cancel()
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Error("batching worker did not stop")
				}
			})
			select {
			case batch := <-s.Batches():
				require.Len(t, batch.Envelopes, 1)
				p := batch.Envelopes[0].Source
				require.Equal(t, scope, p.ObservationScope)
				require.Equal(t, info.SourcePath, p.InputFile)
				require.Equal(t, info.SourceIndex, p.ArgumentIndex)
				require.Equal(t, info.SourceSequence, p.LogicalSequence)
				batch.RunAfterProcess()
			case <-time.After(time.Second):
				t.Fatal("timed out waiting for local packet batch")
			}
		})
	}
}

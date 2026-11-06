//go:build processor || tap || all

package processor

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
)

func TestSharedAcceptanceAllowsProcessorDrainBarrierWithoutStateLockReentry(t *testing.T) {
	for _, startup := range []string{"local", "wait"} {
		t.Run(startup, func(t *testing.T) {
			cfg, signer := policyfixture.Config(t)
			cfg.Startup = startup
			state, err := filterpolicy.Open(cfg)
			require.NoError(t, err)
			defer func() { require.NoError(t, state.Close()) }()
			first, err := state.Verifier().Sign(signer, 1, []*management.Filter{{Id: "shared/capture/bpf", Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: "udp"}})
			require.NoError(t, err)
			require.NoError(t, state.Accept(first, nil))
			p := &Processor{sharedPolicy: &processorPolicy{state: state, config: cfg}}
			require.True(t, p.sharedPolicyAdmissionReady())
			next, err := state.Verifier().Sign(signer, 2, []*management.Filter{{Id: "shared/capture/bpf", Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: "tcp"}})
			require.NoError(t, err)
			consumerJoined := make(chan struct{})
			// Match the local source's real processor drain marker. Its AfterProcess
			// callback must execute while Accept still owns signed-state ordering.
			processed := make(chan struct{})
			batch := &source.PacketBatch{SourceID: "local", AfterProcess: []func(){func() { close(processed) }}}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err = state.Accept(next, func(*management.PolicySnapshot) error {
				go func() { defer close(consumerJoined); p.processBatch(batch) }()
				select {
				case <-processed:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			})
			// On regression, callback cancellation releases State ordering before we
			// join the consumer, so even the failing test cleans up its goroutine.
			<-consumerJoined
			require.NoError(t, err, "processing the drain marker must not wait for Accept to unlock")
			require.True(t, p.sharedPolicyAdmissionReady())
			require.Equal(t, uint64(0), p.packetsReceived.Load(), "blocked drain marker cannot enter packet analysis")
			require.Equal(t, uint64(2), state.Revision())
		})
	}
}

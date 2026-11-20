//go:build all

package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/stretchr/testify/require"
)

type cancelPacketStartupCatalogProcessor struct {
	protocolPassTestProcessor
	cancel context.CancelFunc
	calls  int
}

func (p *cancelPacketStartupCatalogProcessor) SupportedCaptureFilterTypes() []string {
	p.calls++
	p.cancel()
	return []string{"bpf", "ip_address"}
}

func TestPacketStartupCanceledDuringCapabilityValidationDoesNotPublishProduction(t *testing.T) {
	config, _, _ := rawDestinationStartupConfig(t, destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}, time.Hour)
	h, err := New(config)
	require.NoError(t, err)
	run, cancelRun := context.WithCancel(t.Context())
	setup, cancelSetup := context.WithCancel(run)
	h.ctx, h.cancel = run, cancelRun
	filter, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	filter.SetSourceID(h.config.HunterID)
	h.applicationFilter = filter
	h.packetProductionReady = make(chan struct{})
	t.Cleanup(func() {
		cancelSetup()
		cancelRun()
		require.NoError(t, h.Close())
		filter.Close()
	})

	processor := &cancelPacketStartupCatalogProcessor{cancel: cancelSetup}
	factories, starts, closes := 0, 0, 0
	var nativeContext context.Context
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(ctx context.Context, got *Hunter) (CaptureProtocolPass, error) {
		require.Same(t, h, got)
		factories++
		nativeContext = ctx
		return CaptureProtocolPass{
			Processor: processor,
			Start: func() {
				require.Same(t, filter, processor.filter)
				starts++
			},
			Close: func() error { closes++; return nil },
		}, nil
	}))
	require.Zero(t, factories, "blocked custody must defer native construction")
	// Start snapshots the dormant native catalog before registration. Reproduce
	// that boundary without starting a connection or capture source.
	h.config.SupportedFilterTypes = concreteCaptureFilterCatalog(h.requestedFilterTypes, false, false, true, false)
	h.packetStartupFilterTypes = append([]string(nil), h.config.SupportedFilterTypes...)
	state := h.packetSpool.Status()
	require.NoError(t, h.packetSpool.EnableDestinationAfterAuthentication(state.Identity, state.DestinationAccess))
	require.True(t, h.packetDestinationProductionAllowed())

	err = h.preparePacketProduction(setup)
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, setup.Err(), context.Canceled)
	require.NoError(t, run.Err(), "retired setup must not cancel the Hunter run")
	require.Equal(t, 1, factories)
	require.Equal(t, 1, starts)
	require.Equal(t, 1, processor.calls, "cancel at the concrete capability validation boundary")
	require.Zero(t, closes, "the activated native owner remains owned by the run")
	require.NoError(t, nativeContext.Err(), "successful native activation outlives its setup operation")
	require.Nil(t, h.reliablePacketProducer(), "canceled setup must not install a producer")
	require.False(t, h.packetProductionPrepared.Load())
	select {
	case <-h.packetProductionReady:
		t.Fatal("canceled setup published production readiness")
	default:
	}
	require.NoError(t, h.terminalError(), "setup cancellation is not a terminal local failure")
}

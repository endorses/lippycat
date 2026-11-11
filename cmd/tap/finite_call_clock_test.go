//go:build tap || all

package tap

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/endorses/lippycat/internal/pkg/voip"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/stretchr/testify/require"
)

type finiteCallClockRouting struct {
	*tapVoIPRouting
	before []voipprocessor.CallInfo
}

func (r *finiteCallClockRouting) FinishCapture(ctx context.Context) error {
	if err := r.DrainCapture(ctx); err != nil {
		return err
	}
	r.before = r.adapter.ActiveCalls()
	return r.tapVoIPRouting.FinishCapture(ctx)
}

func TestTapFiniteCallClockFollowsNativeDrainAndExcludedTail(t *testing.T) {
	path := finiteSMSClockFile(t, false, true, false)
	local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "finite-call-clock", OfflineFiles: []string{path}, BPFFilter: "tcp", ProtocolMode: "voip", BatchSize: 100, BatchTimeout: time.Hour, BufferSize: 4, BatchBuffer: 2})
	cfg := voipprocessor.DefaultConfig()
	cfg.ApplicationFilter = tapAdmissionFilter{}
	cfg.ObservationClock = local.ProtocolObservationClock()
	cfg.CallTimeout = 5 * time.Second
	routing, err := newTapVoIPRouting(cfg, *voip.DefaultConfig(), 1, nil, time.Millisecond, []string{"capture"})
	require.NoError(t, err)
	t.Cleanup(routing.Close)
	require.NoError(t, local.SetSIPRetention(routing.retention))
	require.NoError(t, local.SetSMSConfig(smsflow.Config{Keywords: []string{"hello"}}))
	owner := &finiteCallClockRouting{tapVoIPRouting: routing}
	local.SetApplicationFilter(finiteSourceTapFilter{})
	local.SetVoIPProcessor(routing.adapter)
	local.SetTCPAssembler(owner)
	local.SetTCPInjectionChannel(routing.injection)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	routing.Start(ctx)
	done := make(chan error, 1)
	go func() { done <- local.Start(ctx) }()
	count := 0
	for batch := range local.Batches() {
		count += len(batch.Envelopes)
		batch.RunAfterProcess()
		batch.ReleaseForwardingPayloads()
	}
	require.NoError(t, <-done)
	require.Equal(t, 2, count, "EOF-recovered multipart SMS must complete before final call expiry")
	require.NotEmpty(t, owner.before, "accepted SIP call state must survive paused replay until native finalization")
	require.True(t, owner.before[0].Created.IsZero(), "physical Go-zero call time must survive retention-clock integration")
	require.Empty(t, routing.adapter.ActiveCalls(), "excluded source tail exceeds both call timeout and completion grace")
	require.True(t, local.ProtocolObservationClock().Now().Equal(time.Time{}.Add(time.Hour)))
}

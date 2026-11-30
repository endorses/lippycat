//go:build tap || all

package processor

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/stretchr/testify/require"
)

func TestVirtualHunterPublishesNativeSelectionRevalidationRefusal(t *testing.T) {
	local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "selection-local", OfflineFiles: []string{queuedSMSFile(t)}, ProtocolMode: "voip", BatchSize: 1, BatchBuffer: 2})
	t.Cleanup(local.Stop)
	require.NoError(t, local.SetSIPRetention(sipretention.New(0, 0)))
	require.NoError(t, local.SetSMSConfig(smsflow.Config{Keywords: []string{"hello"}}))
	filter, err := hunter.NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(filter.Close)
	require.NoError(t, filter.SetSourceID(local.SourceID()))
	require.NoError(t, filter.UpdateFiltersChecked([]*management.Filter{{Id: "original", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}}))
	local.SetApplicationFilter(filter)
	p := &Processor{packetSource: local, config: Config{ProcessorID: "selection"}, sessionOutputManager: newSessionOutputManager(nil, nil)}
	initial := p.SynthesizeVirtualHunter().Stats
	require.NotNil(t, initial.SelectionRevalidationRejectedPacketProducts)
	require.Zero(t, initial.GetSelectionRevalidationRejectedPacketProducts())
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, local.Start(ctx))
	var batch *source.PacketBatch
	select {
	case batch = <-local.Batches():
	case <-ctx.Done():
		t.Fatal("native selected batch did not arrive")
	}
	require.NotNil(t, batch)
	require.Len(t, batch.Envelopes, 1)
	require.Zero(t, batch.Stats.GetSelectionRevalidationRejectedPacketProducts())
	require.NoError(t, filter.UpdateFiltersChecked(nil))
	batch.RunBeforeProcess()
	batch.RunBeforeProcess()
	require.Empty(t, batch.Envelopes)
	batch.RunAfterProcess()
	batch.RunAfterProcess()
	stats := p.SynthesizeVirtualHunter().Stats
	require.Equal(t, initial.CounterEpoch, stats.CounterEpoch)
	require.EqualValues(t, 1, stats.GetSelectionRevalidationRejectedPacketProducts())
	require.EqualValues(t, 1, stats.BatchChannelDrops)
	require.EqualValues(t, 1, stats.PacketsDropped)
	require.Zero(t, stats.GetBatchQueueRefusedPacketProducts())
	require.NotNil(t, stats.ShutdownDiscardedPacketProducts)
	require.Zero(t, stats.GetShutdownDiscardedPacketProducts())
	require.Nil(t, stats.ManagerRetirementDiscardedPacketProducts)
	require.Zero(t, stats.GetRetirementDiscards())
	*stats.SelectionRevalidationRejectedPacketProducts = 999
	require.EqualValues(t, 1, p.SynthesizeVirtualHunter().Stats.GetSelectionRevalidationRejectedPacketProducts())
	require.Zero(t, batch.Stats.GetSelectionRevalidationRejectedPacketProducts(), "publication remains a historical snapshot")
}

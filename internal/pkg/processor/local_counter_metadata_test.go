//go:build processor || tap || all

package processor

import (
	"math"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
)

func TestVirtualHunterUsesNativeCounterLifetimeAndOptionalSaturation(t *testing.T) {
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{filepath.Join(t.TempDir(), "unopened.pcap")}})
	// Exercise the normal early-failure cleanup without ever opening a device.
	t.Cleanup(func() { require.Error(t, local.Start(t.Context())) })
	p := &Processor{packetSource: local, config: Config{ProcessorID: "tap"}, sessionOutputManager: newSessionOutputManager(nil, nil)}
	hunter := p.SynthesizeVirtualHunter()
	require.NotEmpty(t, hunter.Stats.CounterEpoch)
	require.Equal(t, local.Stats().CounterEpoch, hunter.Stats.CounterEpoch)
	require.NotNil(t, hunter.Stats.CountersSaturated)
	require.False(t, hunter.Stats.GetCountersSaturated())
	*hunter.Stats.CountersSaturated = true
	require.False(t, p.SynthesizeVirtualHunter().Stats.GetCountersSaturated(), "projection cannot mutate source metadata")
	p.finalEventStats = eventanalysis.Stats{Invalid: math.MaxUint64, Dropped: 1}
	saturated := p.SynthesizeVirtualHunter().Stats
	require.Equal(t, uint64(math.MaxUint64), saturated.AnalysisLosses)
	require.True(t, saturated.GetCountersSaturated())
	require.True(t, local.Stats().CountersSaturated)
	p.finalEventStats = eventanalysis.Stats{}
	require.True(t, p.SynthesizeVirtualHunter().Stats.GetCountersSaturated(), "source marker remains sticky across later smaller scoped observations")
	p.packetSource = source.NewGRPCSource(source.GRPCSourceConfig{})
	require.Nil(t, p.SynthesizeVirtualHunter(), "foreign receipt ownership must not acquire a fabricated virtual native epoch")
	require.Empty(t, p.packetSource.Stats().CounterEpoch)
	require.False(t, p.packetSource.Stats().CountersSaturatedKnown)
}

func TestVirtualHunterRetainsAnalysisOverflowWithoutManufacturingLoss(t *testing.T) {
	for name, initial := range map[string]eventanalysis.Stats{
		"direct":      {OwnedCountersSaturated: true},
		"retention":   {RetentionCountersSaturated: true},
		"association": {AssociationCountersSaturated: true},
	} {
		t.Run(name, func(t *testing.T) {
			local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{filepath.Join(t.TempDir(), "unopened.pcap")}})
			t.Cleanup(func() { require.Error(t, local.Start(t.Context())) })
			p := &Processor{packetSource: local, config: Config{ProcessorID: "tap"}, sessionOutputManager: newSessionOutputManager(nil, nil)}
			epoch := local.Stats().CounterEpoch
			p.finalEventStats = initial
			p.finalEventStats.CounterEpoch = "retired-analysis"
			p.finalEventStats.Observed = math.MaxUint64
			stats := p.SynthesizeVirtualHunter().Stats
			require.True(t, stats.GetCountersSaturated())
			require.Equal(t, epoch, stats.CounterEpoch, "analysis overflow does not replace the capture collector's identity")
			require.Zero(t, stats.AnalysisLosses, "overflow in observed opportunities does not manufacture analysis loss")
			require.Zero(t, stats.PacketsDropped)
			require.True(t, local.Stats().CountersSaturated)
			p.finalEventStats = eventanalysis.Stats{CounterEpoch: "replacement-analysis"}
			require.True(t, p.SynthesizeVirtualHunter().Stats.GetCountersSaturated(), "replacing an analysis owner cannot clear observed source overflow")
		})
	}
}

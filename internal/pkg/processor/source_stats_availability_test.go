//go:build processor || tap || all

package processor

import (
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestVirtualHunterExplicitlyReportsLocalSnapshotAvailability(t *testing.T) {
	p := &Processor{packetSource: source.NewLocalSource(source.DefaultLocalSourceConfig()), config: Config{ProcessorID: "tap"}, sessionOutputManager: newSessionOutputManager(nil, nil)}
	hunter := p.SynthesizeVirtualHunter()
	require.NotNil(t, hunter)
	require.NotNil(t, hunter.SourceStatsReported)
	require.True(t, *hunter.SourceStatsReported)
	require.NotNil(t, hunter.Stats)
	require.Zero(t, hunter.Stats.PacketsCaptured, "an actual empty local snapshot is reported")
}

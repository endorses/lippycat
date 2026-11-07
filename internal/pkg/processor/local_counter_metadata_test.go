//go:build processor || tap || all

package processor

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
)

func TestVirtualHunterDoesNotInventUnsupportedCounterMetadata(t *testing.T) {
	p := &Processor{packetSource: source.NewLocalSource(source.DefaultLocalSourceConfig()), config: Config{ProcessorID: "tap"}, sessionOutputManager: newSessionOutputManager(nil, nil)}
	hunter := p.SynthesizeVirtualHunter()
	require.NotNil(t, hunter.Stats)
	require.Empty(t, hunter.Stats.CounterEpoch)
	require.Nil(t, hunter.Stats.CountersSaturated, "an available local snapshot does not imply saturation was measured")
}

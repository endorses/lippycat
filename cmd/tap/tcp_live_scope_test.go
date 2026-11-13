//go:build tap || all

package tap

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestTapLiveTCPPhysicalInterfacesNeverShareBytes(t *testing.T) {
	factory := &tapFileNamespaceFactory{streams: make(map[string]*tapFileNamespaceStream)}
	engine := pipeline.NewReassemblyEngine(factory, pipeline.ReassemblyConfig{ShardCount: 1})
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	assembler := NewTapTCPAssembler(engine)
	for _, suffix := range []bool{false, true} {
		for i, name := range []string{"eth0", "eth1"} {
			seq, data := uint32(100), []byte{byte('a' + i), '-'}
			if suffix {
				seq, data = 102, []byte{'z'}
			}
			info := tapTCPPacket(t, name, seq, data, time.Unix(100, 0))
			info.SourcePath, info.Provenance = "", nil
			var err error
			info.ObservationScope, err = observationscope.New(observationscope.Facts{NodeID: "tap", CaptureEpoch: "live", InterfaceName: name, ObservationDomainKnown: true})
			require.NoError(t, err)
			original := info.ObservationScope
			require.True(t, assembler.AssemblePacket(info))
			require.Equal(t, original, info.ObservationScope)
		}
	}
	require.Len(t, factory.streams, 2)
	contents := make([]string, 0, 2)
	for _, stream := range factory.streams {
		contents = append(contents, string(stream.bytes))
	}
	require.ElementsMatch(t, []string{"a-z", "b-z"}, contents)
}

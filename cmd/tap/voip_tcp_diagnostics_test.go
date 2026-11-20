//go:build tap || all

package tap

import (
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/voip"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestTapTCPDiagnosticsSharedAcrossDomainsShardsAndPolicyRebuild(t *testing.T) {
	for _, shards := range []int{1, 4} {
		t.Run(fmt.Sprintf("shards_%d", shards), func(t *testing.T) {
			local := source.NewLocalSource(source.DefaultLocalSourceConfig())
			stream := voip.WithSIPRetention(*voip.DefaultConfig())
			config := voipprocessor.DefaultConfig()
			policy := tapVoIPSourcePolicy{InterfaceDomains: map[string]mediaadmission.DomainID{"left": 1, "right": 2}}
			// Actual pass installation creates the source-owned lifetime before any
			// domain or shard factory. A second joined pass must retain it.
			for range 2 {
				pass, err := newTapVoIPCapturePass(t.Context(), local, config, stream, shards, nil, time.Second, []string{"left", "right"}, policy)
				require.NoError(t, err)
				pass.Start()
				require.NoError(t, pass.Close())
			}
			before := local.Stats()
			require.NotNil(t, before.TCPCounters)
			require.Zero(t, before.TCPOrphanControls)
			stream.TCPDiagnostics = local.EnsureTCPDiagnostics()
			routing, err := newTapVoIPRouting(config, stream, shards, nil, time.Second, []string{"left", "right"}, policy)
			require.NoError(t, err)
			defer routing.Close()
			routing.Start(t.Context())
			for round := 0; round < 2; round++ {
				for _, iface := range []string{"left", "right"} {
					packet := tapTCPPacket(t, iface, 10, nil, time.Unix(100+int64(round), 0))
					packet.LinkType = layers.LinkTypeRaw
					require.True(t, routing.AssemblePacket(packet))
				}
				current := local.Stats()
				require.EqualValues(t, 2*(round+1), current.TCPOrphanControls)
				require.Equal(t, before.TCPCounters.CounterEpoch, current.TCPCounters.CounterEpoch)
				require.False(t, current.TCPCounters.CountersSaturated)
				require.False(t, current.CountersSaturated)
				require.Zero(t, current.PacketsDropped)
				if round == 0 {
					require.NoError(t, routing.QuiescePolicy(t.Context()))
					require.NoError(t, routing.ResumePolicy(t.Context()))
				}
			}
			voip.ResetTCPStreamMetrics()
			require.EqualValues(t, 4, local.Stats().TCPOrphanControls)
			independent := source.NewLocalSource(source.DefaultLocalSourceConfig())
			require.NotEqual(t, before.TCPCounters.CounterEpoch, independent.EnsureTCPDiagnostics().Snapshot().CounterEpoch)
			require.Zero(t, independent.Stats().TCPOrphanControls)
		})
	}
}

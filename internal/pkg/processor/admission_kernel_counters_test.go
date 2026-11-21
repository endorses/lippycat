//go:build all

package processor

import (
	"encoding/json"
	"math"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type kernelCounterProjectionProvider struct{ snapshot mediaadmission.Snapshot }

func (p *kernelCounterProjectionProvider) Status() mediaadmission.Snapshot { return p.snapshot }

func TestAdmissionKernelMetadataActualHeartbeatRPCAndNativeProjection(t *testing.T) {
	p, client, ctx := heartbeatRPCClient(t)
	registration, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	require.True(t, registration.Accepted)
	stream, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, stream.CloseSend()) })
	// Typed publication values are independent of the actual kernel increment
	// and maintenance fixtures. This provider does not load a BPF program.
	provider := &kernelCounterProjectionProvider{snapshot: mediaadmission.Snapshot{Enabled: true,
		Evidence: mediaadmission.EvidenceStats{KernelCounterEpoch: "map-set", CounterEpoch: "reader", ClockCounterEpoch: "clock"},
		Scopes:   []mediaadmission.ScopeTelemetry{{ScopeStatus: mediaadmission.ScopeStatus{Domain: 0, CounterEpoch: "controller", DesiredGeneration: 7}, DecisionCounterEpoch: "map-set"}},
	}}
	collector := hunterstats.New()
	collector.SetMediaAdmissionProvider(provider)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{filepath.Join(t.TempDir(), "unopened.pcap")}, AdmissionStatus: provider})
	t.Cleanup(func() { require.Error(t, local.Start(t.Context())) })
	native := &Processor{packetSource: local, config: Config{ProcessorID: "native"}, sessionOutputManager: newSessionOutputManager(nil, nil)}
	check := func(want *management.MediaAdmissionStatus) {
		t.Helper()
		response, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
		require.NoError(t, err)
		topology, err := client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, response.Hunters, 1)
		require.Len(t, topology.Processor.Hunters, 1)
		for _, h := range []*management.ConnectedHunter{response.Hunters[0], topology.Processor.Hunters[0], native.SynthesizeVirtualHunter()} {
			require.True(t, proto.Equal(want, h.Stats.RtpEbpf), "kernel diagnostics retain their own observation without modifying source counters")
			require.False(t, h.Stats.GetCountersSaturated())
			body, err := statusclient.HunterToJSON(h, false)
			require.NoError(t, err)
			var decoded struct {
				Stats struct {
					Admission *management.MediaAdmissionStatus `json:"rtp_ebpf"`
				} `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(body, &decoded))
			require.True(t, proto.Equal(want, decoded.Stats.Admission))
			if h.Stats.RtpEbpf.KernelLossCounters != nil {
				h.Stats.RtpEbpf.KernelLossCounters.CounterEpoch = "consumer-mutated"
			}
			if h.Stats.RtpEbpf.Scopes[0].KernelCounters != nil {
				h.Stats.RtpEbpf.Scopes[0].KernelCounters.CounterEpoch = "consumer-mutated"
			}
		}
		require.True(t, proto.Equal(want, p.hunterManager.AdmissionStatus("edge")))
	}
	send := func() {
		t.Helper()
		stats := collector.ToProto(0)
		require.NoError(t, stream.Send(&management.HunterHeartbeat{HunterId: "edge", HeartbeatGeneration: registration.HeartbeatGeneration, Status: management.HunterStatus_STATUS_STOPPING, Stats: stats}))
		_, err := stream.Recv()
		require.NoError(t, err)
		check(stats.RtpEbpf)
	}
	send() // Qualified zero and false saturation.
	provider.snapshot.Evidence.KernelLost = math.MaxUint64
	provider.snapshot.Scopes[0].Counters[11] = math.MaxUint64
	send() // Exact maximum still has false markers.
	provider.snapshot.Scopes[0].DecisionCountersSaturated = true
	send() // A decision-family overflow does not mark aggregate kernel loss.
	provider.snapshot.Evidence.KernelCountersSaturated = true
	send()
	send() // Repeated observation does not add a count.
	provider.snapshot.Evidence.KernelCounterEpoch = ""
	provider.snapshot.Scopes[0].DecisionCounterEpoch = ""
	send() // Explicit unavailable replacement clears metadata.
	provider.snapshot.Evidence.KernelCounterEpoch = "replacement-map-set"
	provider.snapshot.Evidence.KernelCountersSaturated = false
	provider.snapshot.Evidence.KernelLost = 0
	provider.snapshot.Scopes[0].DecisionCounterEpoch = "replacement-map-set"
	provider.snapshot.Scopes[0].DecisionCountersSaturated = false
	provider.snapshot.Scopes[0].Counters[11] = 0
	send()
}

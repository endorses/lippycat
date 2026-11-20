//go:build all

package processor

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/fragmenttelemetry"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestFragmentProducerHeartbeatReachesRegistrationStatusTopologyAndJSON(t *testing.T) {
	p, client, ctx := heartbeatRPCClient(t)
	register := func() *management.RegistrationResponse {
		t.Helper()
		registration, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
		require.NoError(t, err)
		require.True(t, registration.Accepted)
		return registration
	}
	registration := register()
	stream, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	defer func() { require.NoError(t, stream.CloseSend()) }()
	send := func(stats *management.HunterStats) {
		t.Helper()
		require.NoError(t, stream.Send(&management.HunterHeartbeat{HunterId: "edge", HeartbeatGeneration: registration.HeartbeatGeneration, Status: management.HunterStatus_STATUS_STOPPING, Stats: stats}))
		_, err := stream.Recv()
		require.NoError(t, err)
	}
	check := func(want *management.FragmentTelemetry, counterEpoch string) {
		t.Helper()
		response, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
		require.NoError(t, err)
		topology, err := client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, response.Hunters, 1)
		require.Len(t, topology.Processor.Hunters, 1)
		for _, h := range []*management.ConnectedHunter{response.Hunters[0], topology.Processor.Hunters[0]} {
			require.True(t, proto.Equal(want, h.Stats.Fragments), "fragment snapshots are replacement values, not repeated deltas")
			require.Equal(t, counterEpoch, h.Stats.CounterEpoch)
			data, err := statusclient.HunterToJSON(h, false)
			require.NoError(t, err)
			var output struct {
				Stats map[string]json.RawMessage `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(data, &output))
			if want == nil {
				require.NotContains(t, output.Stats, "fragments")
			} else {
				require.Contains(t, output.Stats, "fragments")
				var decoded management.FragmentTelemetry
				require.NoError(t, json.Unmarshal(output.Stats["fragments"], &decoded))
				require.True(t, proto.Equal(want, &decoded))
				// Mutating any RPC response must not mutate receiver-owned nested state.
				h.Stats.Fragments.CaptureEpoch = "mutated"
				h.Stats.Fragments.Ipv4.RejectionReasons.Malformed = 999
				h.Stats.Fragments.Ipv6.RejectionReasons.Saturated = false
			}
		}
	}
	check(nil, "")
	collector := hunterstats.New()
	var current *management.FragmentTelemetry
	collector.SetFragmentProvider(func() *management.FragmentTelemetry { return current })
	first := collector.ToProto(0)
	require.NotEmpty(t, first.CounterEpoch)
	counterEpoch := first.CounterEpoch
	send(first)
	check(nil, counterEpoch)
	// Measured zero has explicit families/reasons and differs from legacy absence.
	current = fragmenttelemetry.ToProto("capture-a", "live", capture.OfflineFragmentDiagnostics{})
	require.NotNil(t, current)
	zero := proto.Clone(current).(*management.FragmentTelemetry)
	send(collector.ToProto(0))
	check(zero, counterEpoch)
	diagnostics := capture.OfflineFragmentDiagnostics{
		IPv4: capture.IPv4DefragSnapshot{ObservedFragments: 17, CompletedDatagrams: 3, RejectedFragments: 4, ExpiredDatagrams: 2, InFlightDatagrams: 1, InFlightFragments: 2, InFlightPayloadBytes: 16, Rejections: capture.FragmentRejectionCounts{OverlapConflict: 1, PayloadLimit: 3, Saturated: true}},
		IPv6: capture.IPv6DefragSnapshot{ObservedFragments: 12, CompletedDatagrams: 2, AtomicDatagrams: 1, RejectedFragments: 3, ExpiredDatagrams: 1, RetainedDatagrams: 2, InFlightFragments: 2, InFlightPayloadBytes: 24, PoisonedDatagrams: 1, Rejections: capture.FragmentRejectionCounts{Malformed: 1, Invalidated: 2, Saturated: true}},
	}
	current = fragmenttelemetry.ToProto("capture-a", "live", diagnostics)
	require.NotNil(t, current)
	expected := proto.Clone(current).(*management.FragmentTelemetry)
	report := collector.ToProto(0)
	current.Ipv4.RejectionReasons.OverlapConflict = 777
	current.Ipv6.RejectionReasons.Saturated = false
	require.True(t, proto.Equal(expected, report.Fragments), "producer protobuf must own the provider snapshot")
	send(report)
	check(expected, counterEpoch)
	send(report)
	check(expected, counterEpoch)
	check(expected, counterEpoch)
	// A physical capture pass changes independently of collector lifetime.
	current = fragmenttelemetry.ToProto("capture-b", "offline_final", capture.OfflineFragmentDiagnostics{IPv4: capture.IPv4DefragSnapshot{ObservedFragments: 2, CompletedDatagrams: 1}})
	require.NotNil(t, current)
	expected = proto.Clone(current).(*management.FragmentTelemetry)
	send(collector.ToProto(0))
	check(expected, counterEpoch)
	// Health-only updates retain the last measurement; explicit legacy stats do not.
	send(nil)
	check(expected, counterEpoch)
	current = nil
	send(collector.ToProto(0))
	check(nil, counterEpoch)
	// Restore a nonzero snapshot before registration ownership replacement.
	current = expected
	send(collector.ToProto(0))
	check(expected, counterEpoch)
	oldGeneration := append([]byte(nil), registration.HeartbeatGeneration...)
	registration = register()
	check(nil, "")
	require.NoError(t, stream.Send(&management.HunterHeartbeat{HunterId: "edge", HeartbeatGeneration: oldGeneration, Stats: report}))
	_, err = stream.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	check(nil, "")
	fresh, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	defer func() { require.NoError(t, fresh.CloseSend()) }()
	require.NoError(t, fresh.Send(&management.HunterHeartbeat{HunterId: "edge", HeartbeatGeneration: registration.HeartbeatGeneration, Stats: collector.ToProto(0)}))
	_, err = fresh.Recv()
	require.NoError(t, err)
	check(expected, counterEpoch)
	// The direct manager snapshot is detached too, independent of RPC serialization.
	direct, err := p.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
	require.NoError(t, err)
	direct.Hunters[0].Stats.Fragments.Ipv4.RejectionReasons.PayloadLimit = 888
	check(expected, counterEpoch)
}

func TestFragmentVirtualHunterProjectsActualCompletedLocalCapture(t *testing.T) {
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{processorFinitePCAP(t, false)}, ProcessorID: "tap-fragments", BatchSize: 100, BatchTimeout: time.Hour, BufferSize: 8, BatchBuffer: 1})
	p, err := newTestProcessor(t, Config{ProcessorID: "tap-fragments", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	p.SetPacketSource(local)
	require.Nil(t, p.SynthesizeVirtualHunter().Stats.Fragments, "constructing a local source is not a measured physical activation")
	done := make(chan error, 1)
	go func() { done <- p.Start(t.Context()) }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("finite capture did not drain and join")
	}
	expected := local.Stats().Fragments
	require.NotNil(t, expected)
	require.Equal(t, fragmenttelemetry.ModeOfflineFinal, expected.Mode)
	require.NotEmpty(t, expected.CaptureEpoch)
	require.True(t, fragmenttelemetry.Valid(expected))
	require.Zero(t, expected.Ipv4.ObservedFragments, "actual fragment-free capture reports measured zero")
	require.Zero(t, expected.Ipv6.ObservedFragments)
	actual := p.SynthesizeVirtualHunter().Stats.Fragments
	require.True(t, proto.Equal(expected, actual))
	actual.Ipv4.RejectionReasons.Malformed = 999
	expected.CaptureEpoch = "mutated"
	require.NotEqual(t, "mutated", local.Stats().Fragments.CaptureEpoch)
	require.Zero(t, p.SynthesizeVirtualHunter().Stats.Fragments.Ipv4.RejectionReasons.Malformed)
	require.EqualValues(t, 3, local.Stats().PacketsCaptured)
}

package types

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestProtocolDiagnosticCloneOwnsIndependentFutureMetadata(t *testing.T) {
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 100, protowire.VarintType), 7)
	value := ProtocolDiagnostics{
		SIPRetry: &management.SIPRetryTelemetry{Counters: &management.DiagnosticCounterMetadata{Version: 99, CounterEpoch: "retry"}, RetriesSeen: 7},
		PCAPWriter: &management.PcapWriterTelemetry{
			WriterCounters:    &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "writer", CountersSaturated: true},
			LifecycleCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "lifecycle"},
			ActiveWriters:     3,
		},
	}
	value.SIPRetry.Counters.ProtoReflect().SetUnknown(unknown)
	value.PCAPWriter.ProtoReflect().SetUnknown(unknown)
	got := value.Clone()
	require.True(t, proto.Equal(value.SIPRetry, got.SIPRetry))
	require.True(t, proto.Equal(value.PCAPWriter, got.PCAPWriter))
	value.SIPRetry.Counters.CounterEpoch = "changed"
	value.PCAPWriter.WriterCounters.CountersSaturated = false
	value.PCAPWriter.LifecycleCounters.CounterEpoch = "changed"
	value.PCAPWriter.ProtoReflect().SetUnknown(nil)
	require.Equal(t, "retry", got.SIPRetry.Counters.CounterEpoch)
	require.True(t, got.PCAPWriter.WriterCounters.CountersSaturated)
	require.Equal(t, "lifecycle", got.PCAPWriter.LifecycleCounters.CounterEpoch)
	require.Equal(t, unknown, []byte(got.PCAPWriter.ProtoReflect().GetUnknown()))
	require.Equal(t, ProtocolDiagnostics{}, (ProtocolDiagnostics{}).Clone())
	list := CloneHunterTelemetrySnapshots([]HunterInfo{{PCAPWriter: got.PCAPWriter}})
	got.PCAPWriter.ActiveWriters = 99
	require.EqualValues(t, 3, list[0].PCAPWriter.ActiveWriters)
}

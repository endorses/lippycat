//go:build processor || tap || all

package processor

import (
	"encoding/json"
	"math"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestCallDiagnosticsActualStatusTopologyNativeAndJSON(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "call-diagnostics", ListenAddr: "127.0.0.1:0", PcapWriterConfig: &PcapWriterConfig{Enabled: true, OutputDir: t.TempDir(), FilePattern: "{callid}.pcap"}})
	require.NoError(t, err)
	check := func() (*management.SIPRetryTelemetry, *management.PcapWriterTelemetry) {
		t.Helper()
		response, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
		require.NoError(t, err)
		retry, pcap := response.ProcessorStats.SipRetry, response.ProcessorStats.PcapWriter
		require.True(t, processorcount.ValidMetadata(retry.Counters))
		require.True(t, processorcount.ValidMetadata(pcap.WriterCounters))
		require.True(t, processorcount.ValidMetadata(pcap.LifecycleCounters))
		require.NotEqual(t, retry.Counters.CounterEpoch, pcap.WriterCounters.CounterEpoch)
		require.NotEqual(t, pcap.WriterCounters.CounterEpoch, pcap.LifecycleCounters.CounterEpoch)
		topology, err := p.GetTopology(t.Context(), &management.TopologyRequest{})
		require.NoError(t, err)
		require.True(t, proto.Equal(retry, topology.Processor.SipRetry))
		require.True(t, proto.Equal(pcap, topology.Processor.PcapWriter))
		statusJSON, err := statusclient.StatusResponseToJSON(response, false)
		require.NoError(t, err)
		topologyJSON, err := statusclient.TopologyToJSON(topology, false)
		require.NoError(t, err)
		for _, encoded := range [][]byte{statusJSON, topologyJSON} {
			var decoded struct {
				Retry *management.SIPRetryTelemetry   `json:"sip_retry"`
				Pcap  *management.PcapWriterTelemetry `json:"pcap_writer"`
			}
			require.NoError(t, json.Unmarshal(encoded, &decoded))
			require.True(t, proto.Equal(retry, decoded.Retry))
			require.True(t, proto.Equal(pcap, decoded.Pcap))
		}
		require.Zero(t, response.ProcessorStats.TotalPacketsReceived)
		return retry, pcap
	}
	firstRetry, firstPcap := check()
	p.callAggregator.RecordRetryExpiry()
	writer := p.sessionOutputManager.writer
	writer.protocolFinalizations.Store(math.MaxUint64)
	exactRetry, exactPcap := check()
	require.EqualValues(t, 1, exactRetry.WindowExpiries)
	require.False(t, exactRetry.Counters.CountersSaturated)
	require.False(t, exactPcap.WriterCounters.CountersSaturated)
	writer.addCounter(&writer.protocolFinalizations, 1)
	_, overflow := check()
	require.True(t, overflow.WriterCounters.CountersSaturated)
	require.False(t, overflow.LifecycleCounters.CountersSaturated)
	require.Zero(t, overflow.ActiveWriters)
	require.Zero(t, overflow.Tombstones)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{filepath.Join(t.TempDir(), "unopened.pcap")}})
	t.Cleanup(func() { require.Error(t, local.Start(t.Context())) })
	p.SetPacketSource(local)
	native := p.SynthesizeVirtualHunter()
	require.True(t, proto.Equal(overflow, native.Stats.PcapWriter))
	require.False(t, native.Stats.GetCountersSaturated(), "writer overflow is not capture overflow")
	require.NotEqual(t, native.Stats.CounterEpoch, overflow.WriterCounters.CounterEpoch)
	require.Zero(t, firstRetry.WindowExpiries)
	require.Zero(t, firstPcap.ProtocolFinalizations)
	firstPcap.WriterCounters.CounterEpoch = "mutated"
	require.Equal(t, exactPcap.WriterCounters.CounterEpoch, p.pcapWriterTelemetryProto().WriterCounters.CounterEpoch)
	legacy := pcapTelemetryProto(PcapWriterTelemetry{})
	require.Nil(t, legacy.WriterCounters)
	require.Nil(t, legacy.LifecycleCounters)
	require.Nil(t, diagnosticMetadata("", true))
}

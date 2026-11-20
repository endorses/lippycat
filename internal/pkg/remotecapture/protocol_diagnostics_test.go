package remotecapture

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

type protocolDiagnosticHandler struct {
	types.NoopEventHandler
	got  types.ProtocolDiagnostics
	addr string
}

func (h *protocolDiagnosticHandler) OnProtocolDiagnostics(value types.ProtocolDiagnostics, addr string) {
	h.got, h.addr = value, addr
}

func TestRemoteProtocolDiagnosticCallbackOwnsMetadataAndClearsNil(t *testing.T) {
	h := &protocolDiagnosticHandler{}
	c := &Client{addr: "receiver", handler: h}
	value := types.ProtocolDiagnostics{
		SIPRetry:   &management.SIPRetryTelemetry{Counters: &management.DiagnosticCounterMetadata{Version: 99, CounterEpoch: "retry"}},
		PCAPWriter: &management.PcapWriterTelemetry{WriterCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "writer"}},
	}
	c.deliverProtocolDiagnostics(value)
	value.SIPRetry.Counters.CounterEpoch = "mutated"
	value.PCAPWriter.WriterCounters.CounterEpoch = "mutated"
	require.EqualValues(t, 99, h.got.SIPRetry.Counters.Version)
	require.Equal(t, "retry", h.got.SIPRetry.Counters.CounterEpoch)
	require.Equal(t, "writer", h.got.PCAPWriter.WriterCounters.CounterEpoch)
	require.Equal(t, "receiver", h.addr)
	c.deliverProtocolDiagnostics(types.ProtocolDiagnostics{})
	require.Equal(t, types.ProtocolDiagnostics{}, h.got)
	c.handler = &types.NoopEventHandler{}
	c.deliverProtocolDiagnostics(value)
}

func TestRemoteHunterPCAPAliasOwnsMetadata(t *testing.T) {
	value := &management.PcapWriterTelemetry{WriterCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "writer"}}
	h := (&Client{}).convertToHunterInfo(&management.ConnectedHunter{Stats: &management.HunterStats{PcapWriter: value}})
	value.WriterCounters.CounterEpoch = "changed"
	require.Equal(t, "writer", h.PCAPWriter.WriterCounters.CounterEpoch)
}

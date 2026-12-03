package voip

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

const diagnosticCaller = "private-caller-selector"
const diagnosticCallee = "private-callee-selector"

func requirePrivateSIPPartyLogs(t *testing.T, logs *sdpDiagnosticLogs, messages ...string) {
	t.Helper()
	logs.mu.Lock()
	output := logs.Buffer.String()
	logs.mu.Unlock()
	for _, message := range messages {
		require.Contains(t, output, message)
	}
	require.NotContains(t, output, diagnosticCaller)
	require.NotContains(t, output, diagnosticCallee)
}

func TestCallAggregatorSIPPartyDiagnostics(t *testing.T) {
	from, to := "sip:"+diagnosticCaller+"@example.invalid", "sip:"+diagnosticCallee+"@example.invalid"
	for _, initial := range []string{"from missing", "to missing", "both present"} {
		t.Run(initial, func(t *testing.T) {
			logs := sdpDiagnosticsCapture(t)
			aggregator := NewCallAggregator()
			process := func(from, to string) {
				sip := &data.SIPMetadata{CallId: "party-diagnostic", Method: "INVITE", FromUri: from, ToUri: to}
				if from != "" {
					sip.FromUser = diagnosticCaller
				}
				if to != "" {
					sip.ToUser = diagnosticCallee
				}
				aggregator.ProcessPacket(&data.CapturedPacket{Metadata: &data.PacketMetadata{Sip: sip}}, "edge")
			}
			var messages []string
			switch initial {
			case "from missing":
				process("", to)
				messages = []string{"New call created with empty From/To", "Updated call From from SIP packet", `"from_missing":true`, `"to_missing":false`}
			case "to missing":
				process(from, "")
				messages = []string{"New call created with empty From/To", "Updated call To from SIP packet", `"from_missing":false`, `"to_missing":true`}
			case "both present":
				messages = []string{"New call detected"}
			}
			process(from, to)
			calls := aggregator.GetCalls()
			require.Len(t, calls, 1)
			require.Equal(t, from, calls[0].From)
			require.Equal(t, to, calls[0].To)
			requirePrivateSIPPartyLogs(t, logs, messages...)
		})
	}
}

func TestBufferFlushSIPPartyDiagnostics(t *testing.T) {
	logs := sdpDiagnosticsCapture(t)
	buffers := NewBufferManager(time.Minute, 10)
	t.Cleanup(buffers.Close)
	packet := createTestUDPPacket(t, 5060, 5061, []byte("INVITE"))
	metadata := &CallMetadata{CallID: "buffer-diagnostic", From: diagnosticCaller, To: diagnosticCallee}
	buffers.AddSIPPacket(metadata.CallID, packet, metadata, "test0", layers.LinkTypeEthernet)
	matched, packets := buffers.CheckFilter(metadata.CallID, func(candidate *CallMetadata) bool {
		return candidate.From == diagnosticCaller && candidate.To == diagnosticCallee
	})
	require.True(t, matched)
	require.Len(t, packets, 1)
	require.Same(t, packet, packets[0])
	requirePrivateSIPPartyLogs(t, logs, "Call matched filter, flushing buffer")
}

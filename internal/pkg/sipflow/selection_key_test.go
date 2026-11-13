package sipflow

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestPrivateSelectionKeyIsolatesIdenticalRawDialogs(t *testing.T) {
	selections := newMemorySelections()
	flow := newStarted(t, Config{SelectionStore: selections, SelectionKey: func(result pipeline.SIPResult) (string, error) {
		return result.Packet.Source.InputFile + "/" + result.CallID, nil
	}})
	analyze := func(file string, direct bool) ProcessResult {
		return flow.Analyze(Message{Payload: []byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: original\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"), Envelope: &pipeline.PacketEnvelope{Source: pipeline.SourceProvenance{InputFile: file}}, FilterConfigured: true, DirectMatch: direct})
	}
	accepted := analyze("a", true)
	defer accepted.Discard()
	require.Equal(t, pipeline.OutcomeAccepted, accepted.Stage.Outcome)
	require.Equal(t, "original", accepted.SIP.CallID)
	sibling := analyze("b", false)
	defer sibling.Discard()
	require.Equal(t, pipeline.OutcomeFiltered, sibling.Stage.Outcome)
	inherited := analyze("a", false)
	defer inherited.Discard()
	require.Equal(t, pipeline.OutcomeAccepted, inherited.Stage.Outcome)
	require.True(t, selections.Selected("a/original"))
	require.False(t, selections.Selected("original"))
}

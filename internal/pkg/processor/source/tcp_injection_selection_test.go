package source

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/stretchr/testify/require"
)

func TestTCPInjectionKeepsOriginalDirectSIPSelection(t *testing.T) {
	for _, boundary := range []string{"injection", "seal", "consumer"} {
		for _, branch := range []string{"re-added ID", "partial direct", "remote survives", "SIP all"} {
			t.Run(boundary+"/"+branch, func(t *testing.T) {
				s := NewLocalSource(LocalSourceConfig{ProtocolMode: "voip", BatchSize: 10, BatchBuffer: 1})
				s.ctx = t.Context()
				t.Cleanup(s.radiusProcessor.Close)
				f := &queuedSelectionFilter{direct: true, active: capturepolicy.FilterSelectionProof{"first": {1}, "second": {2}}}
				s.SetApplicationFilter(f)
				remote := &sourcePolicyResolver{active: true, proof: capturepolicy.RemoteCallAssociation{CallID: "policy", InheritedFilterIDs: []string{"dialog"}}}
				sig := capturepolicy.SignallingMatched
				if branch == "SIP all" {
					sig = capturepolicy.SignallingAll
				}
				require.NoError(t, s.SetCapturePolicies(capturepolicy.CapturePolicies{Signalling: sig, Media: capturepolicy.MediaProcessor}, remote))
				info := retentionTCPInjectionPacket(t)
				info.Interface = "media"
				_, _, original := f.MatchPacketWithSelectionProof(info.Packet)
				release := func() {
					f.active = capturepolicy.FilterSelectionProof{"first": {7}, "second": {8}}
					if branch == "partial direct" {
						f.active["second"] = [32]byte{2}
					}
					remote.active = branch == "remote survives"
				}
				if boundary == "injection" {
					release()
				}
				completions := 0
				s.processTCPInjection(InjectedPacket{PacketInfo: info, DirectSignallingProof: original, RemoteSignallingEvaluated: true, RemoteSignalling: &remote.proof, AfterProcess: func() { completions++ }})
				if boundary == "seal" {
					release()
				}
				s.sendBatch()
				if branch == "re-added ID" && boundary != "consumer" {
					require.Empty(t, s.batches)
				} else {
					require.Len(t, s.batches, 1)
					batch := <-s.batches
					if boundary == "consumer" {
						release()
					}
					batch.RunBeforeProcess()
					if branch == "re-added ID" {
						require.Empty(t, batch.Envelopes)
					} else {
						require.Len(t, batch.Envelopes, 1)
						packet := batch.Envelopes[0]
						switch branch {
						case "remote survives":
							require.Empty(t, packet.DirectMatchedFilterIDs)
							require.Equal(t, []string{"dialog"}, packet.InheritedMatchedFilterIDs)
							require.Equal(t, packet.InheritedMatchedFilterIDs, packet.MatchedFilterIDs)
						case "partial direct":
							require.Equal(t, []string{"second"}, packet.DirectMatchedFilterIDs)
							require.Empty(t, packet.InheritedMatchedFilterIDs)
							require.Equal(t, packet.DirectMatchedFilterIDs, packet.MatchedFilterIDs)
						case "SIP all":
							require.Empty(t, packet.MatchedFilterIDs)
						}
					}
					batch.RunAfterProcess()
				}
				require.Equal(t, 1, completions)
				require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
			})
		}
	}
}

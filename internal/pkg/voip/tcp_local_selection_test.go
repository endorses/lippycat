//go:build tap || all

package voip

import (
	"fmt"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/endorses/lippycat/internal/pkg/voip/sipusers"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type localTCPMatcher struct {
	proof capturepolicy.FilterSelectionProof
}

func (*localTCPMatcher) MatchPacket(gopacket.Packet) bool { return true }

func (m *localTCPMatcher) MatchPacketWithSelectionProof(gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	var ids []string
	for id := range m.proof {
		ids = append(ids, id)
	}
	return true, ids, m.proof
}

func (m *localTCPMatcher) CurrentSelection(proof capturepolicy.FilterSelectionProof) (bool, []string) {
	var ids []string
	for id, fingerprint := range proof {
		if current, ok := m.proof[id]; ok && current == fingerprint {
			ids = append(ids, id)
		}
	}
	return len(ids) > 0, ids
}

func (m *localTCPMatcher) MatchPacketWithIDs(packet gopacket.Packet) (bool, []string) {
	matched, ids, _ := m.MatchPacketWithSelectionProof(packet)
	return matched, ids
}

type localTCPObserver struct{ validated, selected int }

func (o *localTCPObserver) ObserveValidated(pipeline.SIPResult) error { o.validated++; return nil }
func (o *localTCPObserver) Selected(pipeline.SIPResult) error         { o.selected++; return nil }
func TestTapLocalStatelessDirectDoesNotMutateTCPStickyProofOrCompleteSibling(t *testing.T) {
	selector, err := sipusers.NewSelector([]string{"alice"})
	require.NoError(t, err)
	matcher := &localTCPMatcher{proof: capturepolicy.FilterSelectionProof{"managed": {1}}}
	proc := voipprocessor.New(voipprocessor.Config{LocalSIPSelector: selector, ApplicationFilter: matcher})
	defer proc.Close()
	ch := make(chan source.InjectedPacket, 2)
	h := NewTapTCPHandler(ch)
	defer h.Close()
	h.SetApplicationFilter(matcher)
	h.SetCallRegistry(proc)
	require.NoError(t, h.SetLocalSIPSelector(selector))
	observer := &localTCPObserver{}
	h.SetMetadataObserver(observer)
	send := func(from, to string, terminal bool) {
		start, cseq := "INVITE sip:peer@example.test SIP/2.0", "1 INVITE"
		if terminal {
			start, cseq = "SIP/2.0 200 OK", "2 BYE"
		}
		msg := []byte(fmt.Sprintf("%s\r\nFrom: <sip:alice@example.test>;tag=%s\r\nTo: <sip:peer@example.test>;tag=%s\r\nCall-ID: shared\r\nCSeq: %s\r\nContent-Length: 0\r\n\r\n", start, from, to, cseq))
		require.True(t, h.HandleSIPMessage(msg, "shared", "10.0.0.1:5060", "10.0.0.2:5060", testNetFlow(t, "10.0.0.1", "10.0.0.2"), testTransportFlow(t, 5060, 5060)))
		packet := <-ch
		require.True(t, packet.LocalSIPSelected)
		packet.AfterProcess()
	}
	send("origin", "remote", false)
	before, ok := proc.Call("shared")
	require.True(t, ok)
	require.Equal(t, 1, observer.selected)
	require.True(t, proc.SIPSelectionStore().Selected("shared"))
	matcher.proof = capturepolicy.FilterSelectionProof{"different": {2}}
	send("other", "unrelated", true)
	after, ok := proc.Call("shared")
	require.True(t, ok)
	require.Equal(t, before.Lifetime, after.Lifetime)
	require.Equal(t, 1, observer.selected)
	require.Equal(t, 1, observer.validated)
	require.False(t, proc.SIPSelectionStore().Selected("shared"), "the stateless packet did not renew the retired selection proof")
	require.Nil(t, h.selections, "native registry is the sole sticky selection owner")
}

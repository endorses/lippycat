//go:build linux && all

package test

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestVoIPEBPFCommandLinkedViaChain(t *testing.T) {
	if os.Getenv("LIPPYCAT_EBPF_TEST") != "1" {
		t.Skip("not exercised: run make test-ebpf for privileged command tests")
	}
	binary := os.Getenv("LIPPYCAT_EBPF_BINARY")
	require.NotEmpty(t, binary)
	f := newAdmissionCommandFixture(t, binary, "tap", "enforce", "tap:\n  voip:\n    rtp_ebpf:\n      failure_policy: closed\n")
	initial := f.snapshot()
	require.NotNil(t, initial)

	const callID = "via-chain-selected-call"
	upstreamOffer := admissionNegotiationSIP(callID, false, 1, "upstream", "", "192.0.2.2", "m=audio 42002 RTP/AVP 0\r\n")
	upstreamAnswer := admissionNegotiationSIP(callID, true, 1, "upstream", "receiver", "192.0.2.1", "m=audio 43000 RTP/AVP 0\r\n")
	upstreamEarlyAnswer := bytes.Replace(upstreamAnswer, []byte("SIP/2.0 200 OK"), []byte("SIP/2.0 183 Session Progress"), 1)
	ringing := func(tag string) []byte {
		packet := admissionNegotiationSIP(callID, true, 1, "upstream", tag, "", "")
		return bytes.Replace(packet, []byte("SIP/2.0 200 OK"), []byte("SIP/2.0 180 Ringing"), 1)
	}
	upstreamVia := []byte("Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-upstream\r\n")
	withProxyVia := func(packet []byte) []byte {
		t.Helper()
		require.Contains(t, string(packet), string(upstreamVia))
		proxyVia := append([]byte("Via: SIP/2.0/UDP 192.0.2.1:5062;branch=z9hG4bK-proxy\r\n"), upstreamVia...)
		return bytes.Replace(packet, upstreamVia, proxyVia, 1)
	}
	// The veth fixture uses fixed IPs, so model the two signaling hops with
	// different UDP tuples and reverse the ports on their replies.
	for _, hop := range []struct {
		name     string
		src, dst uint16
		packet   []byte
		want     uint64
	}{
		{"upstream INVITE", 5060, 5061, upstreamOffer, 2},
		{"proxied INVITE", 5062, 5060, withProxyVia(upstreamOffer), 2},
		{"untagged ringing", 5061, 5060, ringing(""), 2},
		{"tagged ringing", 5060, 5062, withProxyVia(ringing("receiver")), 2},
		{"upstream early SDP", 5061, 5060, upstreamEarlyAnswer, 4},
		{"proxied response", 5060, 5062, withProxyVia(upstreamAnswer), 4},
		{"upstream response", 5061, 5060, upstreamAnswer, 4},
	} {
		require.Eventually(t, func() bool {
			require.NoError(t, f.sender(hop.src, hop.dst, hop.packet))
			status := f.snapshot()
			return status != nil && status.State == "enforcing" && status.Owners == 1 &&
				status.InstalledEndpoints == hop.want && status.PendingUpdates == 0 && status.InstalledGeneration == status.DesiredGeneration &&
				bytes.Contains(readAdmissionPCAPs(t, f.out), hop.packet)
		}, 20*time.Second, 100*time.Millisecond, hop.name)
		require.Equal(t, initial.GetRecoveries(), f.snapshot().GetRecoveries(), "%s must not require recovery", hop.name)
	}

	before := f.snapshot()
	require.NotNil(t, before)
	require.Len(t, before.DecisionCounters, 16)
	offerMedia := admissionNegotiationRTP("LINKED-VIA-OFFER-MEDIA")
	answerMedia := admissionNegotiationRTP("LINKED-VIA-ANSWER-MEDIA")
	unselected := admissionNegotiationRTP("LINKED-VIA-UNSELECTED-MEDIA")
	require.NoError(t, f.sender(41000, 42002, offerMedia))
	require.NoError(t, f.sender(43000, 45002, answerMedia))
	require.NoError(t, f.sender(46000, 46002, unselected))
	require.Eventually(t, func() bool {
		s := f.snapshot()
		return s != nil && s.State == "enforcing" && len(s.DecisionCounters) == 16 &&
			s.DecisionCounters[1] >= before.DecisionCounters[1]+2 && s.DecisionCounters[0] > before.DecisionCounters[0]
	}, 20*time.Second, 100*time.Millisecond, "kernel selects the two negotiated endpoints and rejects unrelated media")
	require.Eventually(t, func() bool {
		captured := readAdmissionPCAPs(t, f.out)
		return bytes.Contains(captured, offerMedia) && bytes.Contains(captured, answerMedia)
	}, 15*time.Second, 100*time.Millisecond, "both sides reach per-call PCAP")
	f.stop()
	captured := readAdmissionPCAPs(t, f.out)
	require.Equal(t, 1, bytes.Count(captured, offerMedia))
	require.Equal(t, 1, bytes.Count(captured, answerMedia))
	require.Zero(t, bytes.Count(captured, unselected))
}

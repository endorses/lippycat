package admission

import (
	"fmt"
	"net"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

const (
	viaChainCall  = "via-chain@example.test"
	viaChainBase  = "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-caller"
	viaChainProxy = "v: SIP/2.0/UDP 192.0.2.2:5060;branch=z9hG4bK-proxy"
)

type viaChainObservation struct {
	from, to string
	via      string
}

func (o viaChainObservation) message(t *testing.T, status int, sdp []byte) pipeline.SIPResult {
	t.Helper()
	return o.messageWithToTag(t, status, "callee", sdp)
}

func (o viaChainObservation) messageWithToTag(t *testing.T, status int, peer string, sdp []byte) pipeline.SIPResult {
	t.Helper()
	return o.transaction(t, "INVITE", status, peer, sdp)
}

func (o viaChainObservation) transaction(t *testing.T, method string, status int, peer string, sdp []byte) pipeline.SIPResult {
	t.Helper()
	start := method + " sip:peer@example.test SIP/2.0"
	src, dst := o.from, o.to
	toTag := ""
	if status != 0 {
		start = fmt.Sprintf("SIP/2.0 %d Synthetic", status)
		src, dst = dst, src
		if peer != "" {
			toTag = ";tag=" + peer
		}
	}
	wire := fmt.Appendf(nil, "%s\r\n%s\r\nFrom: <sip:caller@example.test>;tag=caller\r\nTo: <sip:peer@example.test>%s\r\nCall-ID: %s\r\nCSeq: 1 %s\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
		start, o.via, toTag, viaChainCall, method, len(sdp), sdp)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst)}
	udp := &layers.UDP{SrcPort: 5060, DstPort: 5060}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload(wire)))
	packet := &pipeline.PacketEnvelope{Data: buffer.Bytes(), LinkType: layers.LinkTypeRaw, Source: pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, InterfaceName: "eth0"}}
	event, err := sip.Parse(packet.Packet().TransportLayer().LayerPayload(), sip.ParseOptions{
		SourceIP: src, DestinationIP: dst, SourcePort: 5060, DestinationPort: 5060,
	})
	require.NoError(t, err)
	return pipeline.SIPResultFromEvent(event, packet)
}

func TestLinkedViaChainKeepsRTPAdmissionEnforcing(t *testing.T) {
	for _, reverseRequestOrder := range []bool{false, true} {
		t.Run(fmt.Sprintf("reverse-request-order=%t", reverseRequestOrder), func(t *testing.T) {
			const policy = mediaadmission.FailureClosed
			bridge, registry, controller := retirementFixture(t, mediaadmission.ModeEnforce, policy)
			upstream := viaChainObservation{from: "192.0.2.1", to: "192.0.2.2", via: viaChainBase + ";rport"}
			downstream := viaChainObservation{from: "192.0.2.2", to: "192.0.2.3", via: viaChainProxy + ";rport\r\n" + upstream.via}
			callerSDP := derivationSDP("192.0.2.1", 10000, false)
			calleeSDP := derivationSDP("192.0.2.3", 20000, false)
			requests := [2]viaChainObservation{upstream, downstream}
			if reverseRequestOrder {
				requests[0], requests[1] = requests[1], requests[0]
			}
			for _, observation := range requests {
				require.NoError(t, submitDerivation(t, bridge, registry, observation.message(t, 0, callerSDP)))
				assertDerivationState(t, bridge, controller, policy, false)
			}

			downstream.via = viaChainProxy + ";received=192.0.2.2;rport=5060\r\n" + upstream.via
			upstream.via = viaChainBase + ";received=192.0.2.1;rport=5060"
			for _, observation := range []viaChainObservation{downstream, upstream} {
				require.NoError(t, submitDerivation(t, bridge, registry, observation.message(t, 200, calleeSDP)))
				assertDerivationState(t, bridge, controller, policy, false)
			}
			assertDerivationMedia(t, bridge, viaChainCall, "192.0.2.1:10000", "192.0.2.1:10001", "192.0.2.3:20000", "192.0.2.3:20001")
			retirementOwns(t, registry, viaChainCall, "192.0.2.1:10000", "192.0.2.3:20000")
		})
	}
}

func TestLinkedViaChainRetainsFinalBeforeSecondHopIsObserved(t *testing.T) {
	const policy = mediaadmission.FailureClosed
	bridge, registry, controller := retirementFixture(t, mediaadmission.ModeEnforce, policy)
	upstream := viaChainObservation{from: "192.0.2.1", to: "192.0.2.2", via: viaChainBase}
	downstream := viaChainObservation{from: "192.0.2.2", to: "192.0.2.3", via: viaChainProxy + "\r\n" + viaChainBase}
	offer := derivationSDP("192.0.2.1", 10000, false)
	answer := derivationSDP("192.0.2.3", 20000, false)
	for _, message := range []pipeline.SIPResult{
		upstream.message(t, 0, offer), upstream.message(t, 200, answer),
		downstream.message(t, 0, offer), downstream.message(t, 200, answer),
	} {
		require.NoError(t, submitDerivation(t, bridge, registry, message))
		assertDerivationState(t, bridge, controller, policy, false)
	}
	bridge.mu.Lock()
	defer bridge.mu.Unlock()
	state := bridge.selected[viaChainCall].derivations[derivationSide{"caller", "callee", "caller", false}]
	require.Len(t, state.inviteHops, 2)
	require.Equal(t, uint16(200), state.inviteHops[0].final)
	require.Equal(t, uint16(200), state.inviteHops[1].final)
}

func TestViaChainWithUnprovenMediaUsesConfiguredFallback(t *testing.T) {
	callerSDP := derivationSDP("192.0.2.1", 10000, false)
	for _, test := range []struct {
		name          string
		first, second viaChainObservation
		secondSDP     []byte
	}{
		{
			name:      "missing upstream Via",
			first:     viaChainObservation{from: "192.0.2.1", to: "192.0.2.2", via: viaChainBase},
			second:    viaChainObservation{from: "192.0.2.2", to: "192.0.2.3", via: viaChainProxy},
			secondSDP: callerSDP,
		},
		{
			name:      "sibling branches with common upstream Via",
			first:     viaChainObservation{from: "192.0.2.2", to: "192.0.2.3", via: viaChainProxy + "\r\n" + viaChainBase},
			second:    viaChainObservation{from: "192.0.2.2", to: "192.0.2.4", via: viaChainProxy + "-sibling\r\n" + viaChainBase},
			secondSDP: callerSDP,
		},
		{
			name:      "linked branches with changed SDP",
			first:     viaChainObservation{from: "192.0.2.1", to: "192.0.2.2", via: viaChainBase},
			second:    viaChainObservation{from: "192.0.2.2", to: "192.0.2.3", via: viaChainProxy + "\r\n" + viaChainBase},
			secondSDP: derivationSDP("192.0.2.1", 30000, false),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, policy := range []mediaadmission.FailurePolicy{mediaadmission.FailureOpen, mediaadmission.FailureClosed} {
				t.Run(string(policy), func(t *testing.T) {
					bridge, registry, controller := retirementFixture(t, mediaadmission.ModeEnforce, policy)
					require.NoError(t, submitDerivation(t, bridge, registry, test.first.message(t, 0, callerSDP)))
					assertDerivationState(t, bridge, controller, policy, false)
					_ = submitDerivation(t, bridge, registry, test.second.message(t, 0, test.secondSDP))
					assertDerivationState(t, bridge, controller, policy, true)
				})
			}
		})
	}
}

func TestObservedUpstreamViaCannotJoinSiblingForks(t *testing.T) {
	const policy = mediaadmission.FailureClosed
	bridge, registry, controller := retirementFixture(t, mediaadmission.ModeEnforce, policy)
	offer := derivationSDP("192.0.2.1", 10000, false)
	upstream := viaChainObservation{from: "192.0.2.1", to: "192.0.2.2", via: viaChainBase}
	firstFork := viaChainObservation{from: "192.0.2.2", to: "192.0.2.3", via: viaChainProxy + "\r\n" + viaChainBase}
	// Observing the common ancestor after a child must retain the child's
	// chain, so a later sibling cannot be accepted by way of the ancestor.
	for _, observation := range []viaChainObservation{firstFork, upstream} {
		require.NoError(t, submitDerivation(t, bridge, registry, observation.message(t, 0, offer)))
		assertDerivationState(t, bridge, controller, policy, false)
	}
	secondFork := viaChainObservation{from: "192.0.2.2", to: "192.0.2.4", via: viaChainProxy + "-sibling\r\n" + viaChainBase}
	_ = submitDerivation(t, bridge, registry, secondFork.message(t, 0, offer))
	assertDerivationState(t, bridge, controller, policy, true)
}

func TestViaChainDoesNotConferAdmissionOnUnprovenAnswers(t *testing.T) {
	upstream := viaChainObservation{from: "192.0.2.1", to: "192.0.2.2", via: viaChainBase}
	downstream := viaChainObservation{from: "192.0.2.2", to: "192.0.2.3", via: viaChainProxy + "\r\n" + viaChainBase}
	answer := derivationSDP("192.0.2.3", 20000, false)
	for _, test := range []struct {
		name        string
		observation viaChainObservation
		sdp         []byte
	}{
		{
			name:        "linked answer with changed SDP",
			observation: upstream,
			sdp:         derivationSDP("192.0.2.3", 30000, false),
		},
		{
			name:        "unobserved sibling answer with identical SDP",
			observation: viaChainObservation{from: "192.0.2.2", to: "192.0.2.4", via: viaChainProxy + "-sibling\r\n" + viaChainBase},
			sdp:         answer,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			const policy = mediaadmission.FailureClosed
			bridge, registry, controller := retirementFixture(t, mediaadmission.ModeEnforce, policy)
			for _, observation := range []viaChainObservation{upstream, downstream} {
				require.NoError(t, submitDerivation(t, bridge, registry, observation.message(t, 0, derivationSDP("192.0.2.1", 10000, false))))
			}
			require.NoError(t, submitDerivation(t, bridge, registry, downstream.message(t, 200, answer)))
			assertDerivationState(t, bridge, controller, policy, false)
			_ = submitDerivation(t, bridge, registry, test.observation.message(t, 200, test.sdp))
			assertDerivationState(t, bridge, controller, policy, true)
		})
	}
}

func TestLinkedViaChainRetainsIndependentBranchOutcomes(t *testing.T) {
	const policy = mediaadmission.FailureClosed
	bridge, registry, controller := retirementFixture(t, mediaadmission.ModeEnforce, policy)
	upstream := viaChainObservation{from: "192.0.2.1", to: "192.0.2.2", via: viaChainBase}
	downstream := viaChainObservation{from: "192.0.2.2", to: "192.0.2.3", via: viaChainProxy + "\r\n" + viaChainBase}
	offer := derivationSDP("192.0.2.1", 10000, false)
	for _, observation := range []viaChainObservation{upstream, downstream} {
		require.NoError(t, submitDerivation(t, bridge, registry, observation.message(t, 0, offer)))
	}
	failed := downstream.message(t, 487, nil)
	require.NoError(t, submitDerivation(t, bridge, registry, failed))
	assertDerivationState(t, bridge, controller, policy, false)
	accepted := upstream.message(t, 200, derivationSDP("192.0.2.3", 20000, false))
	require.NoError(t, submitDerivation(t, bridge, registry, accepted))
	assertDerivationState(t, bridge, controller, policy, false)

	bridge.mu.Lock()
	defer bridge.mu.Unlock()
	selected := bridge.selected[viaChainCall]
	require.NotNil(t, selected)
	state := selected.derivations[derivationSide{sender: "caller", peer: "callee", initiator: "caller"}]
	require.NotNil(t, state)
	finalStatuses := make(map[string]uint16, len(state.inviteHops))
	for _, hop := range state.inviteHops {
		finalStatuses[hop.branch] = hop.final
	}
	require.Equal(t, map[string]uint16{failed.ViaBranch: 487, accepted.ViaBranch: 200}, finalStatuses)
}

func TestLinkedViaChainCarriesOrdinaryEarlyDialogToFinalAnswer(t *testing.T) {
	const policy = mediaadmission.FailureClosed
	upstream := viaChainObservation{from: "192.0.2.1", to: "192.0.2.2", via: viaChainBase}
	downstream := viaChainObservation{from: "192.0.2.2", to: "192.0.2.3", via: viaChainProxy + "\r\n" + viaChainBase}
	offer := derivationSDP("192.0.2.1", 10000, false)
	answer := derivationSDP("192.0.2.3", 20000, false)
	for _, tc := range []struct {
		name     string
		progress []pipeline.SIPResult
	}{
		{"tagged ringing", []pipeline.SIPResult{upstream.message(t, 180, nil), downstream.message(t, 180, nil)}},
		{"untagged ringing", []pipeline.SIPResult{upstream.messageWithToTag(t, 180, "", nil), downstream.messageWithToTag(t, 180, "", nil)}},
		{"early SDP", []pipeline.SIPResult{upstream.message(t, 183, answer), downstream.message(t, 183, answer), upstream.messageWithToTag(t, 180, "", nil)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bridge, registry, controller := retirementFixture(t, mediaadmission.ModeEnforce, policy)
			send := func(message pipeline.SIPResult) {
				t.Helper()
				require.NoError(t, submitDerivation(t, bridge, registry, message))
				assertDerivationState(t, bridge, controller, policy, false)
			}
			send(upstream.message(t, 0, offer))
			send(downstream.message(t, 0, offer))
			for _, progress := range tc.progress {
				send(progress)
			}
			send(downstream.message(t, 200, answer))
			send(upstream.message(t, 200, answer))
			assertDerivationMedia(t, bridge, viaChainCall, "192.0.2.1:10000", "192.0.2.1:10001", "192.0.2.3:20000", "192.0.2.3:20001")
		})
	}
}

func TestLinkedViaChainChangedEarlySDPUsesConfiguredFallback(t *testing.T) {
	const policy = mediaadmission.FailureClosed
	bridge, registry, controller := retirementFixture(t, mediaadmission.ModeEnforce, policy)
	upstream := viaChainObservation{from: "192.0.2.1", to: "192.0.2.2", via: viaChainBase}
	downstream := viaChainObservation{from: "192.0.2.2", to: "192.0.2.3", via: viaChainProxy + "\r\n" + viaChainBase}
	offer := derivationSDP("192.0.2.1", 10000, false)
	for _, msg := range []pipeline.SIPResult{
		upstream.message(t, 0, offer), downstream.message(t, 0, offer), upstream.message(t, 183, derivationSDP("192.0.2.3", 20000, false)),
	} {
		require.NoError(t, submitDerivation(t, bridge, registry, msg))
		assertDerivationState(t, bridge, controller, policy, false)
	}
	changed := downstream.message(t, 200, derivationSDP("192.0.2.3", 30000, false))
	_ = submitDerivation(t, bridge, registry, changed)
	assertDerivationState(t, bridge, controller, policy, true)
}

func TestLinkedViaChainForwardsThroughACanceledHop(t *testing.T) {
	const policy = mediaadmission.FailureClosed
	bridge, registry, controller := retirementFixture(t, mediaadmission.ModeEnforce, policy)
	upstream := viaChainObservation{from: "192.0.2.1", to: "192.0.2.2", via: viaChainBase}
	canceled := viaChainObservation{from: "192.0.2.2", to: "192.0.2.3", via: viaChainProxy + "\r\n" + viaChainBase}
	forwarded := viaChainObservation{from: "192.0.2.2", to: "192.0.2.4", via: viaChainProxy + "-forwarded\r\n" + viaChainBase}
	offer := derivationSDP("192.0.2.1", 10000, false)
	early := derivationSDP("192.0.2.3", 20000, false)
	answer := derivationSDP("192.0.2.4", 30000, false)
	send := func(msg pipeline.SIPResult) {
		t.Helper()
		require.NoError(t, submitDerivation(t, bridge, registry, msg), "%s %d %s", msg.CSeqMethod, msg.ResponseCode, msg.ViaBranch)
		assertDerivationState(t, bridge, controller, policy, false)
	}
	send(upstream.message(t, 0, offer))
	send(canceled.message(t, 0, offer))
	send(canceled.message(t, 183, early))
	send(canceled.transaction(t, "CANCEL", 0, "", nil))
	send(canceled.transaction(t, "CANCEL", 200, "callee", nil))
	retirementOwns(t, registry, viaChainCall, "192.0.2.1:10000", "192.0.2.3:20000")
	send(canceled.message(t, 487, nil))
	snapshot, ok := registry.EndpointSnapshot(viaChainCall)
	require.True(t, ok)
	require.ElementsMatch(t, []string{"192.0.2.1:10000", "192.0.2.1:10001"}, snapshot.Endpoints)
	for _, msg := range []pipeline.SIPResult{
		forwarded.message(t, 0, offer), forwarded.messageWithToTag(t, 180, "forwarded", nil),
		forwarded.messageWithToTag(t, 200, "forwarded", answer), upstream.messageWithToTag(t, 200, "forwarded", answer),
	} {
		send(msg)
	}
	assertDerivationMedia(t, bridge, viaChainCall, "192.0.2.1:10000", "192.0.2.1:10001", "192.0.2.4:30000", "192.0.2.4:30001")
	late := canceled.messageWithToTag(t, 200, "different", derivationSDP("192.0.2.3", 40000, false))
	_ = submitDerivation(t, bridge, registry, late)
	assertDerivationState(t, bridge, controller, policy, true)
	assertDerivationMedia(t, bridge, viaChainCall, "192.0.2.1:10000", "192.0.2.1:10001", "192.0.2.4:30000", "192.0.2.4:30001")
	bridge.mu.Lock()
	defer bridge.mu.Unlock()
	state := bridge.selected[viaChainCall].derivations[derivationSide{sender: "caller", peer: "forwarded", initiator: "caller"}]
	require.NotNil(t, state)
	require.Len(t, state.inviteHops, 3)
	require.True(t, state.inviteHops[2].retired)
	require.Equal(t, uint16(487), state.inviteHops[2].final)
}

func TestLinkedViaChainCancellationRetainsMediaSharedWithPendingOffer(t *testing.T) {
	const policy = mediaadmission.FailureClosed
	bridge, registry, controller := retirementFixture(t, mediaadmission.ModeEnforce, policy)
	upstream := viaChainObservation{from: "192.0.2.1", to: "192.0.2.2", via: viaChainBase}
	canceled := viaChainObservation{from: "192.0.2.2", to: "192.0.2.3", via: viaChainProxy + "\r\n" + viaChainBase}
	shared := derivationSDP("192.0.2.1", 10000, false)
	for _, msg := range []pipeline.SIPResult{
		upstream.message(t, 0, shared), canceled.message(t, 0, shared), canceled.message(t, 183, shared), canceled.message(t, 487, nil),
	} {
		require.NoError(t, submitDerivation(t, bridge, registry, msg))
		assertDerivationState(t, bridge, controller, policy, false)
	}
	retirementOwns(t, registry, viaChainCall, "192.0.2.1:10000", "192.0.2.1:10001")
}

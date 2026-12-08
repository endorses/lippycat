package processor

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type nativeDialogTestFilter struct{ direct bool }

func (f *nativeDialogTestFilter) MatchPacket(gopacket.Packet) bool { return f.direct }

func (f *nativeDialogTestFilter) MatchPacketWithIDs(gopacket.Packet) (bool, []string) {
	return f.direct, nil
}

func sendNativeDialogSIP(t *testing.T, p *Processor, start, fromTag, toTag, branch, cseq, sdp string) callregistry.Lifetime {
	t.Helper()
	result := p.Process(nativeDialogSIPPacket(t, start, fromTag, toTag, branch, cseq, sdp))
	require.NotNil(t, result)
	defer result.Release()
	return result.CallLifetime
}

func nativeDialogSIPPacket(t *testing.T, start, fromTag, toTag, branch, cseq, sdp string, headers ...string) gopacket.Packet {
	t.Helper()
	to := "<sip:peer@example.test>"
	if toTag != "" {
		to += ";tag=" + toTag
	}
	var contentType string
	if sdp != "" {
		contentType = "Content-Type: application/sdp\r\n"
	}
	payload := fmt.Sprintf("%s\r\nVia: SIP/2.0/UDP example.test;branch=z9hG4bK-%s\r\nFrom: <sip:caller@example.test>;tag=%s\r\nTo: %s\r\nCall-ID: native-dialog\r\nCSeq: %s\r\n%s%sContent-Length: %d\r\n\r\n%s", start, branch, fromTag, to, cseq, strings.Join(headers, ""), contentType, len(sdp), sdp)
	return createUDPPacket(t, []byte(payload), 5060, 5060)
}

func TestNativeUDPPRACKAssociatesAnswerForKnownProvisionalFork(t *testing.T) {
	clock := observationclock.NewReplay()
	clock.Advance(time.Unix(100, 0))
	p := New(Config{ObservationClock: clock})
	t.Cleanup(p.Close)
	send := func(start, to, branch, cseq, sdp, headers string) callregistry.Lifetime {
		t.Helper()
		result := p.Process(nativeDialogSIPPacket(t, start, "origin", to, branch, cseq, sdp, headers))
		require.NotNil(t, result)
		defer result.Release()
		return result.CallLifetime
	}
	lifetime := send("INVITE sip:peer@example.test SIP/2.0", "", "invite", "1 INVITE", "", "Supported: 100rel\r\n")
	require.NotZero(t, lifetime)
	const provisional = "SIP/2.0 183 Session Progress"
	const offer = "v=0\r\nc=IN IP4 192.0.2.2\r\nm=audio 23000 RTP/AVP 0\r\n"
	require.Equal(t, lifetime, send(provisional, "first-peer", "invite", "1 INVITE", offer, "Require: 100rel\r\nRSeq: 91\r\n"))
	require.Equal(t, lifetime, send(provisional, "second-peer", "invite", "1 INVITE", offer, "Require: 100rel\r\nRSeq: 92\r\n"))
	const prack = "PRACK sip:peer@example.test SIP/2.0"
	const answer = "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 24000 RTP/AVP 0\r\n"
	require.Empty(t, p.CallIDsForEndpoint("192.0.2.1:24000"))
	require.Equal(t, lifetime, send(prack, "first-peer", "answer", "2 PRACK", answer, "RAck: 91 1 INVITE\r\n"))
	require.Equal(t, []string{"native-dialog"}, p.CallIDsForEndpoint("192.0.2.1:24000"))
}

func TestNativeUDPSourceDefersCompletionAndMarksRetiredOrigin(t *testing.T) {
	clock := observationclock.NewReplay()
	clock.Advance(time.Unix(100, 0))
	p := New(Config{ObservationClock: clock})
	t.Cleanup(p.Close)
	adapter := NewSourceAdapter(p)
	const invite = "INVITE sip:peer@example.test SIP/2.0"
	first := capture.PacketInfo{Packet: nativeDialogSIPPacket(t, invite, "origin", "", "invite", "1 INVITE", "")}
	result := adapter.ProcessPacketInfoForOutput(first)
	require.NotNil(t, result)
	lifetime := result.GetCallLifetime()
	require.NotZero(t, lifetime)
	result.Release()
	busy := capture.PacketInfo{Packet: nativeDialogSIPPacket(t, "SIP/2.0 486 Busy Here", "origin", "peer", "invite", "1 INVITE", "")}
	result = adapter.ProcessPacketInfoForOutput(busy)
	require.NotNil(t, result)
	require.Equal(t, lifetime, result.GetCallLifetime())
	finish := result.TakeAfterProcess()
	require.NotNil(t, finish)
	result.Release()
	_, active := p.Call("native-dialog")
	require.True(t, active)
	finish()
	_, active = p.Call("native-dialog")
	require.False(t, active)
	result = adapter.ProcessPacketInfoForOutput(first)
	require.NotNil(t, result)
	t.Cleanup(result.Release)
	require.Zero(t, result.GetCallLifetime())
	rejected, retired := result.CallLifecycleVerdict()
	require.True(t, rejected)
	require.True(t, retired)
}

func TestNativeUDPCallContinuationAndDialogCompletion(t *testing.T) {
	base := time.Unix(100, 0)
	clock := observationclock.NewReplay()
	clock.Advance(base)
	grace := 3 * time.Second
	owner := sipretention.New(1<<20, 1<<20)
	filter := &nativeDialogTestFilter{direct: true}
	p := New(Config{ObservationClock: clock, CompletionGrace: grace, CallTimeout: time.Minute, ApplicationFilter: filter, SIPRetention: owner})
	t.Cleanup(p.Close)
	const invite = "INVITE sip:peer@example.test SIP/2.0"
	const goodbye = "BYE sip:peer@example.test SIP/2.0"
	const success = "SIP/2.0 200 OK"
	const unavailable = "SIP/2.0 487 Request Terminated"
	const offer = "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 12000 RTP/AVP 0\r\n"
	const newOffer = "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 24000 RTP/AVP 0\r\n"
	send := func(start, to, branch, cseq, body string) callregistry.Lifetime {
		t.Helper()
		return sendNativeDialogSIP(t, p, start, "origin", to, branch, cseq, body)
	}
	callID := "native-dialog"
	lifetime := send(invite, "", "first", "1 INVITE", offer)
	require.NotZero(t, lifetime)
	require.Equal(t, lifetime, send(invite, "", "parallel", "1 INVITE", ""))
	require.Equal(t, lifetime, send("CANCEL sip:peer@example.test SIP/2.0", "", "first", "1 CANCEL", ""))
	require.Equal(t, lifetime, send(success, "first-peer", "first", "1 CANCEL", ""))
	require.Nil(t, p.calls[callID].completion)
	require.Equal(t, lifetime, send(unavailable, "first-peer", "first", "1 INVITE", ""))
	require.Nil(t, p.calls[callID].completion, "another INVITE can still answer")
	require.Equal(t, lifetime, send(unavailable, "parallel-peer", "parallel", "1 INVITE", ""))
	firstCompletion := p.calls[callID].completion
	require.NotNil(t, firstCompletion)
	require.Equal(t, base.Add(grace), firstCompletion.deadline)

	p.AdvanceObservation(base.Add(grace - time.Nanosecond))
	require.Equal(t, lifetime, send(unavailable, "parallel-peer", "parallel", "1 INVITE", ""))
	require.Same(t, firstCompletion, p.calls[callID].completion)
	filter.direct = false
	require.Zero(t, send(invite, "", "serial", "2 INVITE", newOffer), "inherited selection cannot adopt a new branch's offer")
	require.Empty(t, p.CallIDsForEndpoint("192.0.2.1:24000"))
	filter.direct = true
	require.Equal(t, lifetime, send(invite, "", "serial", "2 INVITE", newOffer))
	p.AdvanceObservation(base.Add(grace))
	p.finishCompletionIfDue(callID, lifetime, firstCompletion)
	require.Equal(t, []string{callID}, p.CallIDsForEndpoint("192.0.2.1:24000"))
	require.Equal(t, lifetime, send(success, "leg-one", "serial", "2 INVITE", ""))
	require.Equal(t, lifetime, send(success, "leg-two", "serial", "2 INVITE", ""))
	require.Equal(t, lifetime, send(invite, "leg-one", "reinvite", "3 INVITE", ""))
	require.Equal(t, lifetime, send("SIP/2.0 488 Not Acceptable Here", "leg-one", "reinvite", "3 INVITE", ""))
	current, ok := p.Call(callID)
	require.True(t, ok)
	require.Equal(t, "ACTIVE", current.State)

	require.Equal(t, lifetime, send(goodbye, "leg-one", "bye-one", "4 BYE", ""))
	require.Equal(t, lifetime, send(success, "leg-one", "bye-one", "4 BYE", ""))
	require.Nil(t, p.calls[callID].completion)
	require.Equal(t, lifetime, send(goodbye, "leg-two", "bye-two", "4 BYE", ""))
	lastCompletion := p.calls[callID].completion
	require.NotNil(t, lastCompletion)
	require.True(t, lastCompletion.armed)
	require.Equal(t, lifetime, send(success, "leg-two", "bye-two", "4 BYE", ""))
	p.AdvanceObservation(lastCompletion.deadline)
	_, ok = p.Call(callID)
	require.False(t, ok)
	require.Empty(t, p.CallIDsForEndpoint("192.0.2.1:24000"))

	require.Zero(t, send(invite, "", "serial", "2 INVITE", newOffer))
	require.Empty(t, p.CallIDsForEndpoint("192.0.2.1:24000"))
	replacement := sendNativeDialogSIP(t, p, invite, "new-origin", "", "replacement", "1 INVITE", offer)
	require.NotZero(t, replacement)
	require.NotEqual(t, lifetime, replacement)
	p.finishCompletionIfDue(callID, lifetime, lastCompletion)
	current, ok = p.Call(callID)
	require.True(t, ok)
	require.Equal(t, replacement, current.Lifetime)
	p.Close()
	require.Zero(t, owner.Snapshot().MetadataBytes)
	require.Zero(t, owner.Snapshot().PayloadBytes)
}

func TestNativeUDPInviteFailureUsesRetryWindow(t *testing.T) {
	base := time.Unix(200, 0)
	clock := observationclock.NewReplay()
	clock.Advance(base)
	p := New(Config{ObservationClock: clock, CompletionGrace: time.Second, SIPRetryWindow: 3 * time.Second})
	t.Cleanup(p.Close)
	invite := "INVITE sip:peer@example.test SIP/2.0"
	lifetime := sendNativeDialogSIP(t, p, invite, "origin", "", "first", "1 INVITE", "")
	require.NotZero(t, lifetime)
	sendNativeDialogSIP(t, p, "SIP/2.0 503 Service Unavailable", "origin", "peer", "first", "1 INVITE", "")
	p.AdvanceObservation(base.Add(2 * time.Second))
	current, ok := p.Call("native-dialog")
	require.True(t, ok)
	require.Equal(t, "FAILED", current.State)
	retry := sendNativeDialogSIP(t, p, invite, "origin", "", "retry", "2 INVITE", "")
	require.Equal(t, lifetime, retry)
	p.AdvanceObservation(base.Add(3 * time.Second))
	current, ok = p.Call("native-dialog")
	require.True(t, ok)
	require.Equal(t, "INVITE", current.State)
}

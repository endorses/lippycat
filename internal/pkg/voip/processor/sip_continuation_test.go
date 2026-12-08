package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/stretchr/testify/require"
)

func TestNativeUDPChallengeContinuationRequiresNewSequenceAndSelection(t *testing.T) {
	const grace = time.Second
	const retryWindow = 3 * time.Second
	base := time.Unix(100, 0)
	clock := observationclock.NewReplay()
	clock.Advance(base)
	filter := &nativeDialogTestFilter{direct: true}
	p := New(Config{ObservationClock: clock, CompletionGrace: grace, SIPRetryWindow: retryWindow, ApplicationFilter: filter})
	t.Cleanup(p.Close)
	const invite = "INVITE sip:peer@example.test SIP/2.0"
	lifetime := sendNativeDialogSIP(t, p, invite, "origin", "", "first", "1 INVITE", "")
	require.NotZero(t, lifetime)
	sendNativeDialogSIP(t, p, "SIP/2.0 407 Proxy Authentication Required", "origin", "peer", "first", "1 INVITE", "")
	deadline := p.calls["native-dialog"].completion.deadline
	require.Equal(t, base.Add(retryWindow), deadline)
	p.AdvanceObservation(base.Add(2 * grace))
	require.Zero(t, sendNativeDialogSIP(t, p, invite, "origin", "", "same-sequence", "1 INVITE", ""))
	filter.direct = false
	require.Zero(t, sendNativeDialogSIP(t, p, invite, "origin", "", "retry", "2 INVITE", ""))
	require.Equal(t, deadline, p.calls["native-dialog"].completion.deadline)
	filter.direct = true
	require.Equal(t, lifetime, sendNativeDialogSIP(t, p, invite, "origin", "", "retry", "2 INVITE", ""))
	p.AdvanceObservation(deadline)
	require.Equal(t, lifetime, sendNativeDialogSIP(t, p, "SIP/2.0 200 OK", "origin", "peer", "retry", "2 INVITE", ""))
}

func TestNativeUDPPostBYEForkAnswerUsesOriginalGrace(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
	}{
		{"before_deadline", time.Second - time.Nanosecond},
		{"at_deadline", time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const grace = time.Second
			const offer = "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 23000 RTP/AVP 0\r\n"
			base := time.Unix(100, 0)
			clock := observationclock.NewReplay()
			clock.Advance(base)
			p := New(Config{ObservationClock: clock, CompletionGrace: grace})
			t.Cleanup(p.Close)
			const invite = "INVITE sip:peer@example.test SIP/2.0"
			const success = "SIP/2.0 200 OK"
			lifetime := sendNativeDialogSIP(t, p, invite, "origin", "", "early", "1 INVITE", offer)
			require.NotZero(t, lifetime)
			sendNativeDialogSIP(t, p, "SIP/2.0 183 Session Progress", "origin", "early-peer", "early", "1 INVITE", "")
			sendNativeDialogSIP(t, p, invite, "origin", "", "answered", "1 INVITE", "")
			sendNativeDialogSIP(t, p, success, "origin", "answered-peer", "answered", "1 INVITE", "")
			const bye = "BYE sip:peer@example.test SIP/2.0"
			sendNativeDialogSIP(t, p, bye, "origin", "answered-peer", "bye", "2 BYE", "")
			completion := p.calls["native-dialog"].completion
			require.Equal(t, base.Add(grace), completion.deadline)
			p.AdvanceObservation(base.Add(grace / 2))
			require.Zero(t, sendNativeDialogSIP(t, p, invite, "origin", "", "unsolicited", "2 INVITE", ""))
			require.Equal(t, lifetime, sendNativeDialogSIP(t, p, bye, "origin", "answered-peer", "bye-hop", "2 BYE", ""))
			require.Same(t, completion, p.calls["native-dialog"].completion)
			p.AdvanceObservation(base.Add(tc.delay))
			late := sendNativeDialogSIP(t, p, success, "origin", "early-peer", "early", "1 INVITE", "")
			if tc.delay == grace {
				require.Zero(t, late)
				require.Empty(t, p.CallIDsForEndpoint("192.0.2.1:23000"))
				return
			}
			require.Equal(t, lifetime, late)
			p.AdvanceObservation(base.Add(grace))
			current, ok := p.Call("native-dialog")
			require.True(t, ok)
			require.Equal(t, lifetime, current.Lifetime)
			require.Equal(t, "ACTIVE", current.State)
		})
	}
}

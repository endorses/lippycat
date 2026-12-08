package callselection

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sip"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *testClock) Advance(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.now = c.now.Add(d) }

func trackerFixture(t *testing.T, alter func(*Config)) (*Tracker, *testClock) {
	t.Helper()
	clock := &testClock{now: time.Now()}
	config := Config{
		Domains: []mediaadmission.DomainID{1, 2}, Processor: voipprocessor.DefaultConfig(), Limits: mediaadmission.DefaultConfig(), TrailingGrace: 2 * time.Second, Now: clock.Now,
		Authorize: func(source Source) error {
			if source.NodeID != "hunter-a" && source.NodeID != "hunter-b" && !(source.Local && source.NodeID == "tap") {
				return ErrSource
			}
			return nil
		},
		Match: func(event sip.Event, _ *pipeline.PacketEnvelope, _ Source) (Selection, error) {
			return Selection{Selected: event.Method == "INVITE" && event.FromUser == "alice", FilterIDs: []string{"identity-filter"}, Revision: 4}, nil
		},
	}
	if alter != nil {
		alter(&config)
	}
	tracker, err := New(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, tracker.Close()) })
	return tracker, clock
}

func udpEnvelope(t *testing.T, clock *testClock, node string, domain mediaadmission.DomainID, payload []byte, media bool) (*pipeline.PacketEnvelope, Source) {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP("192.0.2.1").To4(), DstIP: net.ParseIP("192.0.2.2").To4()}
	udp := &layers.UDP{SrcPort: 5060, DstPort: 5060}
	if media {
		udp.SrcPort, udp.DstPort = 40000, 50000
	}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ip, udp, gopacket.Payload(payload)))
	envelope := &pipeline.PacketEnvelope{Data: buffer.Bytes(), LinkType: layers.LinkTypeRaw, CaptureTime: clock.Now(), Source: pipeline.SourceProvenance{Kind: pipeline.SourceGRPC, NodeID: node, InterfaceName: "capture0"}}
	return envelope, Source{NodeID: node, InterfaceName: "capture0", Domain: domain}
}

func message(start, fromTag, toTag, branch string, cseq int, method, body string) []byte {
	to := "<sip:bob@example.invalid>"
	if toTag != "" {
		to += ";tag=" + toTag
	}
	return []byte(fmt.Sprintf("%s\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=%s\r\nFrom: <sip:alice@example.invalid>;tag=%s\r\nTo: %s\r\nCall-ID: call@example.invalid\r\nCSeq: %d %s\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", start, branch, fromTag, to, cseq, method, len(body), body))
}

func invite(fromTag string) []byte {
	return message("INVITE sip:bob@example.invalid SIP/2.0", fromTag, "", "z9hG4bK-invite", 1, "INVITE", "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 40000 RTP/AVP 0\r\n")
}
func response() []byte {
	return message("SIP/2.0 200 OK", "alice-tag", "bob-tag", "z9hG4bK-invite", 1, "INVITE", "v=0\r\nc=IN IP4 192.0.2.2\r\nm=audio 50000 RTP/AVP 0\r\n")
}
func rtp() []byte { return []byte{0x80, 0, 0, 10, 0, 0, 0, 1, 0, 0, 0, 2, 0, 1, 2, 3} }

func process(t *testing.T, tracker *Tracker, clock *testClock, node string, payload []byte) Result {
	t.Helper()
	envelope, source := udpEnvelope(t, clock, node, 1, payload, false)
	result, err := tracker.Process(envelope, source)
	require.NoError(t, err)
	return result
}

func rejectDialog(t *testing.T, tracker *Tracker, clock *testClock, payload []byte, expected error) {
	t.Helper()
	envelope, source := udpEnvelope(t, clock, "hunter-b", 1, payload, false)
	_, err := tracker.Process(envelope, source)
	require.ErrorIs(t, err, expected)
}

func TestSelectedCallMovesSourcesWithoutNewSignalling(t *testing.T) {
	tracker, clock := trackerFixture(t, nil)
	first := process(t, tracker, clock, "hunter-a", invite("alice-tag"))
	require.NotNil(t, first.Call)
	lifetime := first.Call.Info.Lifetime
	require.Equal(t, []string{"identity-filter"}, first.DirectFilterIDs)
	answer := process(t, tracker, clock, "hunter-b", response())
	require.Equal(t, lifetime, answer.Call.Info.Lifetime)
	require.Equal(t, "bob-tag", answer.Call.ToTag)
	media, source := udpEnvelope(t, clock, "hunter-b", 1, rtp(), true)
	result, err := tracker.Process(media, source)
	require.NoError(t, err)
	require.NotNil(t, result.Call)
	require.Equal(t, lifetime, result.Call.Info.Lifetime)
	require.Equal(t, callregistry.MediaResolved, result.Process.MediaResolution.Status)
	require.Equal(t, pipeline.SourceGRPC, media.Source.Kind)
	require.Equal(t, "hunter-b", media.Source.NodeID)
	bye := message("BYE sip:bob@example.invalid SIP/2.0", "alice-tag", "bob-tag", "z9hG4bK-bye", 2, "BYE", "")
	ending := process(t, tracker, clock, "hunter-b", bye)
	require.True(t, ending.Call.Completing)
	require.Equal(t, lifetime, ending.Call.Info.Lifetime)
	require.Equal(t, []string{"identity-filter"}, ending.InheritedFilterIDs)
	clock.Advance(time.Second)
	copyOfBye := message("BYE sip:bob@example.invalid SIP/2.0", "alice-tag", "bob-tag", "z9hG4bK-bye-hop", 2, "BYE", "")
	require.Equal(t, ending.Call.CompletionDeadline, process(t, tracker, clock, "hunter-a", copyOfBye).Call.CompletionDeadline)
	byeReply := message("SIP/2.0 200 OK", "alice-tag", "bob-tag", "z9hG4bK-bye-hop", 2, "BYE", "")
	require.Equal(t, ending.Call.CompletionDeadline, process(t, tracker, clock, "hunter-a", byeReply).Call.CompletionDeadline)
	require.Len(t, tracker.Snapshot(), 1, "completion keeps exact attribution through configured trailing grace")
	clock.Advance(time.Second)
	tracker.Sweep()
	require.Empty(t, tracker.Snapshot())
	result, err = tracker.Process(media, source)
	require.NoError(t, err)
	require.Nil(t, result.Call)
	require.Equal(t, callregistry.MediaUnresolved, result.Process.MediaResolution.Status)
}

func TestSelectedAttemptsKeepOwnershipThroughCancellationAndContinuation(t *testing.T) {
	allowContinuation := false
	tracker, clock := trackerFixture(t, func(config *Config) {
		config.TrailingGrace = time.Second
		config.SIPCompletionGrace = 2 * time.Second
		base := config.Match
		config.Match = func(event sip.Event, envelope *pipeline.PacketEnvelope, source Source) (Selection, error) {
			selection, err := base(event, envelope, source)
			if event.ViaBranch == "z9hG4bK-continue" && !allowContinuation {
				selection = Selection{}
			}
			return selection, err
		}
	})
	first := process(t, tracker, clock, "hunter-a", invite("alice-tag"))
	lifetime := first.Call.Info.Lifetime
	cancel := message("CANCEL sip:bob@example.invalid SIP/2.0", "alice-tag", "", "z9hG4bK-invite", 1, "CANCEL", "")
	cancelOK := message("SIP/2.0 200 OK", "alice-tag", "bob-tag", "z9hG4bK-invite", 1, "CANCEL", "")
	require.False(t, process(t, tracker, clock, "hunter-b", cancel).Call.Completing)
	require.False(t, process(t, tracker, clock, "hunter-b", cancelOK).Call.Completing)

	failed := message("SIP/2.0 487 Request Terminated", "alice-tag", "bob-tag", "z9hG4bK-invite", 1, "INVITE", "")
	ending := process(t, tracker, clock, "hunter-b", failed).Call
	require.True(t, ending.Completing)
	require.Equal(t, clock.Now().Add(2*time.Second), ending.CompletionDeadline)
	clock.Advance(time.Second)
	require.Equal(t, ending.CompletionDeadline, process(t, tracker, clock, "hunter-a", failed).Call.CompletionDeadline)
	ack := message("ACK sip:bob@example.invalid SIP/2.0", "alice-tag", "bob-tag", "z9hG4bK-invite", 1, "ACK", "")
	require.Equal(t, ending.CompletionDeadline, process(t, tracker, clock, "hunter-a", ack).Call.CompletionDeadline)
	unknownACK := message("ACK sip:bob@example.invalid SIP/2.0", "alice-tag", "unknown-tag", "z9hG4bK-invite", 1, "ACK", "")
	envelope, source := udpEnvelope(t, clock, "hunter-b", 1, unknownACK, false)
	_, err := tracker.Process(envelope, source)
	require.ErrorIs(t, err, ErrDialog)

	next := message("INVITE sip:bob@example.invalid SIP/2.0", "alice-tag", "", "z9hG4bK-continue", 1, "INVITE", "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 40002 RTP/AVP 0\r\n")
	envelope, source = udpEnvelope(t, clock, "hunter-b", 1, next, false)
	_, err = tracker.Process(envelope, source)
	require.ErrorIs(t, err, ErrDialog)
	require.Equal(t, ending.CompletionDeadline, tracker.Snapshot()[0].CompletionDeadline)

	allowContinuation = true
	clock.Advance(500 * time.Millisecond)
	continued := process(t, tracker, clock, "hunter-b", next).Call
	require.Equal(t, lifetime, continued.Info.Lifetime)
	require.False(t, continued.Completing)
	require.True(t, continued.CompletionDeadline.IsZero())
	clock.Advance(time.Second)
	tracker.Sweep()
	require.Equal(t, lifetime, tracker.Snapshot()[0].Info.Lifetime)

	answer := message("SIP/2.0 200 OK", "alice-tag", "other-bob-tag", "z9hG4bK-continue", 1, "INVITE", "v=0\r\nc=IN IP4 192.0.2.2\r\nm=audio 50002 RTP/AVP 0\r\n")
	require.Equal(t, lifetime, process(t, tracker, clock, "hunter-a", answer).Call.Info.Lifetime)
	bye := message("BYE sip:bob@example.invalid SIP/2.0", "alice-tag", "other-bob-tag", "z9hG4bK-bye", 3, "BYE", "")
	require.True(t, process(t, tracker, clock, "hunter-a", bye).Call.Completing)
	clock.Advance(2 * time.Second)
	tracker.Sweep()
	require.Empty(t, tracker.Snapshot())
	_, err = tracker.Process(envelope, source)
	require.ErrorIs(t, err, ErrRetired)
	require.Empty(t, tracker.Snapshot())
	replacement := process(t, tracker, clock, "hunter-b", invite("new-tag"))
	require.NotEqual(t, lifetime, replacement.Call.Info.Lifetime)
}

func TestSelectedChallengedByeKeepsOriginalCompletionDeadline(t *testing.T) {
	for _, challenge := range []string{"401 Unauthorized", "407 Proxy Authentication Required"} {
		t.Run(challenge, func(t *testing.T) {
			tracker, clock := trackerFixture(t, nil)
			first := process(t, tracker, clock, "hunter-a", invite("alice-tag"))
			process(t, tracker, clock, "hunter-b", response())
			bye := message("BYE sip:bob@example.invalid SIP/2.0", "alice-tag", "bob-tag", "z9hG4bK-bye", 2, "BYE", "")
			ending := process(t, tracker, clock, "hunter-b", bye).Call
			require.True(t, ending.Completing)
			require.Equal(t, clock.Now().Add(2*time.Second), ending.CompletionDeadline)
			retry := message("BYE sip:bob@example.invalid SIP/2.0", "alice-tag", "bob-tag", "z9hG4bK-retry", 3, "BYE", "")
			rejectDialog(t, tracker, clock, retry, ErrDialog)
			wrong := message("SIP/2.0 "+challenge, "alice-tag", "bob-tag", "z9hG4bK-unknown", 2, "BYE", "")
			rejectDialog(t, tracker, clock, wrong, ErrDialog)
			clock.Advance(time.Second)
			matched := message("SIP/2.0 "+challenge, "alice-tag", "bob-tag", "z9hG4bK-bye", 2, "BYE", "")
			reply := message("SIP/2.0 200 OK", "alice-tag", "bob-tag", "z9hG4bK-retry", 3, "BYE", "")
			for _, payload := range [][]byte{matched, retry, reply} {
				observed := process(t, tracker, clock, "hunter-b", payload).Call
				require.Equal(t, first.Call.Info.Lifetime, observed.Info.Lifetime)
				require.True(t, observed.Completing)
				require.Equal(t, ending.CompletionDeadline, observed.CompletionDeadline)
			}
			clock.Advance(time.Second)
			rejectDialog(t, tracker, clock, reply, ErrRetired)
			require.Empty(t, tracker.Snapshot())
		})
	}
}

func TestSelectedInviteChallengeRequiresNewSequenceAndSelection(t *testing.T) {
	const retryWindow = 5 * time.Second
	selected := false
	tracker, clock := trackerFixture(t, func(config *Config) {
		config.RetryWindow = retryWindow
		match := config.Match
		config.Match = func(event sip.Event, envelope *pipeline.PacketEnvelope, source Source) (Selection, error) {
			if event.Method == "INVITE" && event.ViaBranch != "z9hG4bK-invite" && !selected {
				return Selection{}, nil
			}
			return match(event, envelope, source)
		}
	})
	first := process(t, tracker, clock, "hunter-a", invite("alice-tag")).Call
	challenge := message("SIP/2.0 407 Proxy Authentication Required", "alice-tag", "bob-tag", "z9hG4bK-invite", 1, "INVITE", "")
	ending := process(t, tracker, clock, "hunter-b", challenge).Call
	require.True(t, ending.Completing)
	require.Equal(t, clock.Now().Add(retryWindow), ending.CompletionDeadline)
	clock.Advance(time.Second)
	ack := message("ACK sip:bob@example.invalid SIP/2.0", "alice-tag", "bob-tag", "z9hG4bK-invite", 1, "ACK", "")
	require.Equal(t, ending.CompletionDeadline, process(t, tracker, clock, "hunter-a", ack).Call.CompletionDeadline)
	const offer = "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 40002 RTP/AVP 0\r\n"
	retry := message("INVITE sip:bob@example.invalid SIP/2.0", "alice-tag", "", "z9hG4bK-retry", 2, "INVITE", offer)
	rejectDialog(t, tracker, clock, retry, ErrDialog)
	selected = true
	sameSequence := message("INVITE sip:bob@example.invalid SIP/2.0", "alice-tag", "", "z9hG4bK-retry", 1, "INVITE", offer)
	rejectDialog(t, tracker, clock, sameSequence, ErrDialog)
	require.Equal(t, ending.CompletionDeadline, tracker.Snapshot()[0].CompletionDeadline)
	continued := process(t, tracker, clock, "hunter-a", retry)
	require.Equal(t, []string{"identity-filter"}, continued.DirectFilterIDs)
	require.Equal(t, first.Info.Lifetime, continued.Call.Info.Lifetime)
	require.False(t, continued.Call.Completing)
	require.True(t, continued.Call.CompletionDeadline.IsZero())
	answer := message("SIP/2.0 200 OK", "alice-tag", "answered-bob-tag", "z9hG4bK-retry", 2, "INVITE", "v=0\r\nc=IN IP4 192.0.2.2\r\nm=audio 50002 RTP/AVP 0\r\n")
	require.Equal(t, first.Info.Lifetime, process(t, tracker, clock, "hunter-b", answer).Call.Info.Lifetime)
	clock.Advance(retryWindow)
	tracker.Sweep()
	require.Equal(t, first.Info.Lifetime, tracker.Snapshot()[0].Info.Lifetime)
}

func TestSelectedPendingForkCanAnswerOnlyBeforeByeDeadline(t *testing.T) {
	for _, atDeadline := range []bool{false, true} {
		name := "before deadline"
		if atDeadline {
			name = "at deadline"
		}
		t.Run(name, func(t *testing.T) {
			tracker, clock := trackerFixture(t, nil)
			// Distinct confirmed fork tags can require media-admission fallback.
			// This test exercises the tracker deadline and lifetime on their own.
			require.NoError(t, tracker.domains[1].processor.SetMetadataObserver(nil))
			first := process(t, tracker, clock, "hunter-a", invite("alice-tag")).Call
			const forkVia = "z9hG4bK-other-fork"
			fork := message("INVITE sip:bob@example.invalid SIP/2.0", "alice-tag", "", forkVia, 1, "INVITE", "")
			process(t, tracker, clock, "hunter-a", fork)
			progress := message("SIP/2.0 183 Session Progress", "alice-tag", "other-bob-tag", forkVia, 1, "INVITE", "")
			process(t, tracker, clock, "hunter-b", progress)
			process(t, tracker, clock, "hunter-b", response())
			bye := message("BYE sip:bob@example.invalid SIP/2.0", "alice-tag", "bob-tag", "z9hG4bK-bye", 2, "BYE", "")
			ending := process(t, tracker, clock, "hunter-a", bye).Call
			require.True(t, ending.Completing)
			require.Equal(t, clock.Now().Add(2*time.Second), ending.CompletionDeadline)
			unknown := message("INVITE sip:bob@example.invalid SIP/2.0", "alice-tag", "", "z9hG4bK-new", 3, "INVITE", "")
			rejectDialog(t, tracker, clock, unknown, ErrDialog)
			wrongAnswer := message("SIP/2.0 200 OK", "alice-tag", "other-bob-tag", "z9hG4bK-unseen", 1, "INVITE", "")
			rejectDialog(t, tracker, clock, wrongAnswer, ErrDialog)
			answer := message("SIP/2.0 200 OK", "alice-tag", "other-bob-tag", forkVia, 1, "INVITE", "v=0\r\nc=IN IP4 192.0.2.2\r\nm=audio 50002 RTP/AVP 0\r\n")
			if atDeadline {
				clock.Advance(ending.CompletionDeadline.Sub(clock.Now()))
				rejectDialog(t, tracker, clock, answer, ErrRetired)
				require.Empty(t, tracker.Snapshot())
				return
			}
			clock.Advance(ending.CompletionDeadline.Sub(clock.Now()) - time.Nanosecond)
			continued := process(t, tracker, clock, "hunter-b", answer).Call
			require.Equal(t, first.Info.Lifetime, continued.Info.Lifetime)
			require.False(t, continued.Completing)
			require.True(t, continued.CompletionDeadline.IsZero())
			clock.Advance(time.Nanosecond)
			tracker.Sweep()
			require.Equal(t, first.Info.Lifetime, tracker.Snapshot()[0].Info.Lifetime)
		})
	}
}

func TestWrongTagsAndTransactionsCannotMutateOrEndCall(t *testing.T) {
	tracker, clock := trackerFixture(t, nil)
	process(t, tracker, clock, "hunter-a", invite("alice-tag"))
	process(t, tracker, clock, "hunter-a", response())
	before := tracker.Snapshot()[0]
	for _, payload := range [][]byte{
		message("BYE sip:bob@example.invalid SIP/2.0", "forged", "bob-tag", "z9hG4bK-bye", 2, "BYE", ""),
		message("SIP/2.0 200 OK", "alice-tag", "bob-tag", "wrong-branch", 2, "BYE", ""),
		message("ACK sip:bob@example.invalid SIP/2.0", "alice-tag", "bob-tag", "z9hG4bK-ack", 77, "ACK", "v=0\r\nc=IN IP4 192.0.2.99\r\nm=audio 60000 RTP/AVP 0\r\n"),
		message("UPDATE sip:bob@example.invalid SIP/2.0", "alice-tag", "forged", "z9hG4bK-update", 3, "UPDATE", ""),
	} {
		envelope, source := udpEnvelope(t, clock, "hunter-b", 1, payload, false)
		_, err := tracker.Process(envelope, source)
		require.ErrorIs(t, err, ErrDialog)
		after := tracker.Snapshot()[0]
		require.False(t, after.Completing)
		require.Equal(t, before.Endpoints, after.Endpoints)
		require.Equal(t, before.Info.Lifetime, after.Info.Lifetime)
	}
}

func TestCallIDReuseHasNewLifetimeAndRejectsOldDialog(t *testing.T) {
	tracker, clock := trackerFixture(t, nil)
	process(t, tracker, clock, "hunter-a", invite("alice-tag"))
	process(t, tracker, clock, "hunter-a", response())
	old := tracker.Snapshot()[0].Info.Lifetime
	process(t, tracker, clock, "hunter-b", message("BYE sip:bob@example.invalid SIP/2.0", "alice-tag", "bob-tag", "z9hG4bK-bye", 2, "BYE", ""))
	clock.Advance(2 * time.Second)
	tracker.Sweep()
	fresh := process(t, tracker, clock, "hunter-b", invite("new-alice-tag"))
	require.NotEqual(t, old, fresh.Call.Info.Lifetime)
	envelope, source := udpEnvelope(t, clock, "hunter-a", 1, response(), false)
	_, err := tracker.Process(envelope, source)
	require.ErrorIs(t, err, ErrDialog)
	require.Equal(t, "", tracker.Snapshot()[0].ToTag)
}

func TestObservationDomainsAndAuthenticatedSourceAreEnforced(t *testing.T) {
	tracker, clock := trackerFixture(t, nil)
	envelope, source := udpEnvelope(t, clock, "hunter-a", 1, invite("alice-tag"), false)
	for _, bad := range []Source{{NodeID: "hunter-b", InterfaceName: source.InterfaceName, Domain: 1}, {NodeID: "hunter-a", InterfaceName: "different", Domain: 1}, {NodeID: "hunter-a", InterfaceName: source.InterfaceName, Domain: 3}, {NodeID: "hunter-a", InterfaceName: source.InterfaceName, Domain: 1, Local: true}} {
		_, err := tracker.Process(envelope, bad)
		require.ErrorIs(t, err, ErrSource)
	}
	untrusted, untrustedSource := udpEnvelope(t, clock, "forged", 1, invite("alice-tag"), false)
	_, err := tracker.Process(untrusted, untrustedSource)
	require.ErrorIs(t, err, ErrSource)
	require.Empty(t, tracker.Snapshot())
	first, err := tracker.Process(envelope, source)
	require.NoError(t, err)
	source.Domain = 2
	second, err := tracker.Process(envelope, source)
	require.NoError(t, err)
	require.NotEqual(t, first.Call.Info.Lifetime, second.Call.Info.Lifetime)
	require.Len(t, tracker.Snapshot(), 2)
	media, mediaSource := udpEnvelope(t, clock, "hunter-b", 1, rtp(), true)
	resolved, err := tracker.Process(media, mediaSource)
	require.NoError(t, err)
	require.Equal(t, first.Call.Info.Lifetime, resolved.Call.Info.Lifetime)
	mediaSource.Domain = 2
	resolved, err = tracker.Process(media, mediaSource)
	require.NoError(t, err)
	require.Equal(t, second.Call.Info.Lifetime, resolved.Call.Info.Lifetime)
}

func TestForwardedFilterClaimsDoNotSelectCalls(t *testing.T) {
	tracker, clock := trackerFixture(t, func(config *Config) {
		config.Match = func(sip.Event, *pipeline.PacketEnvelope, Source) (Selection, error) { return Selection{}, nil }
	})
	envelope, source := udpEnvelope(t, clock, "hunter-a", 1, invite("alice-tag"), false)
	envelope.MatchedFilterIDs = []string{"forged-target"}
	result, err := tracker.Process(envelope, source)
	require.NoError(t, err)
	require.Nil(t, result.Call)
	require.Empty(t, tracker.Snapshot())
	media, source := udpEnvelope(t, clock, "hunter-b", 1, rtp(), true)
	result, err = tracker.Process(media, source)
	require.NoError(t, err)
	require.Nil(t, result.Call)
}

func TestTapLocalUsesSameTrackerAndRetainsItsProvenance(t *testing.T) {
	tracker, clock := trackerFixture(t, nil)
	envelope, source := udpEnvelope(t, clock, "tap", 1, invite("alice-tag"), false)
	envelope.Source.Kind = pipeline.SourceLiveCapture
	source.Local = true
	result, err := tracker.Process(envelope, source)
	require.NoError(t, err)
	require.NotNil(t, result.Call)
	require.Len(t, result.Call.Endpoints, 2)
	require.Equal(t, pipeline.SourceLiveCapture, envelope.Source.Kind)
	require.Equal(t, "tap", envelope.Source.NodeID)
}

func TestMetadataLimitsRejectBeforeRegistryMutation(t *testing.T) {
	tracker, clock := trackerFixture(t, func(config *Config) { config.MaxBytes = 128 })
	envelope, source := udpEnvelope(t, clock, "hunter-a", 1, invite("alice-tag"), false)
	_, err := tracker.Process(envelope, source)
	require.ErrorIs(t, err, ErrCapacity)
	require.Empty(t, tracker.Snapshot())
}

func TestSnapshotIsOwnedAndUnknownTrafficDoesNotFail(t *testing.T) {
	tracker, clock := trackerFixture(t, nil)
	process(t, tracker, clock, "hunter-a", invite("alice-tag"))
	process(t, tracker, clock, "hunter-a", response())
	snapshot := tracker.Snapshot()
	snapshot[0].FilterIDs[0] = "mutated"
	snapshot[0].Dialogs[0].ToTag = "mutated"
	snapshot[0].Endpoints[0].Port = 1
	current := tracker.Snapshot()[0]
	require.Equal(t, "identity-filter", current.FilterIDs[0])
	require.Equal(t, "bob-tag", current.Dialogs[0].ToTag)
	require.NotEqual(t, uint16(1), current.Endpoints[0].Port)
	envelope, source := udpEnvelope(t, clock, "hunter-a", 1, []byte("unrelated UDP protocol"), false)
	result, err := tracker.Process(envelope, source)
	require.NoError(t, err)
	require.Nil(t, result.Process)
}

func TestRejectedChallengeRetryKeepsSeparateSignalingEvidence(t *testing.T) {
	allowRetry := false
	tracker, clock := trackerFixture(t, func(config *Config) {
		config.RetryWindow = 5 * time.Second
		match := config.Match
		config.Match = func(event sip.Event, envelope *pipeline.PacketEnvelope, source Source) (Selection, error) {
			if event.ViaBranch == "z9hG4bK-retry" && !allowRetry {
				return Selection{}, nil
			}
			return match(event, envelope, source)
		}
	})
	const origin, peer, inviteBranch, retryBranch = "alice-tag", "retry-peer", "z9hG4bK-invite", "z9hG4bK-retry"
	const inviteStart = "INVITE sip:bob@example.invalid SIP/2.0"
	first := process(t, tracker, clock, "hunter-a", invite(origin)).Call
	challenge := message("SIP/2.0 407 Proxy Authentication Required", origin, "challenge-peer", inviteBranch, 1, "INVITE", "")
	deadline := process(t, tracker, clock, "hunter-a", challenge).Call.CompletionDeadline
	retry := message(inviteStart, origin, "", retryBranch, 1, "INVITE", "")
	answer := message("SIP/2.0 200 OK", origin, peer, retryBranch, 1, "INVITE", "v=0\r\nc=IN IP4 192.0.2.2\r\nm=audio 50002 RTP/AVP 0\r\n")
	rejectDialog(t, tracker, clock, retry, ErrDialog)
	rejectDialog(t, tracker, clock, answer, ErrDialog)
	allowRetry = true
	clock.Advance(5*time.Second - time.Nanosecond)
	rejectDialog(t, tracker, clock, retry, ErrSignalingOnly)
	rejectDialog(t, tracker, clock, answer, ErrSignalingOnly)
	ack := message("ACK sip:bob@example.invalid SIP/2.0", origin, peer, "z9hG4bK-ack", 1, "ACK", "")
	rejectDialog(t, tracker, clock, ack, ErrSignalingOnly)
	held := tracker.Snapshot()[0]
	require.Equal(t, first.Info.Lifetime, held.Info.Lifetime)
	require.Equal(t, deadline, held.CompletionDeadline)
	require.Empty(t, held.Dialogs)
	require.NotContains(t, held.Endpoints, mediaadmission.EndpointKey{Domain: 1, Addr: netip.MustParseAddr("192.0.2.2"), Port: 50002})
	clock.Advance(time.Nanosecond)
	rejectDialog(t, tracker, clock, retry, ErrRetired)
	require.Empty(t, tracker.Snapshot())
}

func TestTerminalFailureRetainsOnlyExactNegativeACK(t *testing.T) {
	tracker, clock := trackerFixture(t, func(config *Config) {
		config.TrailingGrace = time.Second
		config.SIPCompletionGrace = 2 * time.Second
	})
	const origin, peer, branch = "alice-tag", "failed-peer", "z9hG4bK-invite"
	first := process(t, tracker, clock, "hunter-a", invite(origin)).Call
	require.NotEmpty(t, first.Endpoints)
	failure := message("SIP/2.0 404 Not Found", origin, peer, branch, 1, "INVITE", "")
	held := process(t, tracker, clock, "hunter-a", failure).Call
	require.True(t, held.Completing)
	require.Empty(t, held.Endpoints)
	require.Equal(t, clock.Now().Add(2*time.Second), held.CompletionDeadline)
	const ackStart = "ACK sip:bob@example.invalid SIP/2.0"
	rejectDialog(t, tracker, clock, message(ackStart, origin, peer, "z9hG4bK-other", 1, "ACK", ""), ErrRetired)
	rejectDialog(t, tracker, clock, message("INVITE sip:bob@example.invalid SIP/2.0", origin, "", "z9hG4bK-next", 2, "INVITE", ""), ErrRetired)
	clock.Advance(2*time.Second - time.Nanosecond)
	ack := message(ackStart, origin, peer, branch, 1, "ACK", "")
	observed := process(t, tracker, clock, "hunter-b", ack).Call
	require.Equal(t, first.Info.Lifetime, observed.Info.Lifetime)
	require.Equal(t, held.CompletionDeadline, observed.CompletionDeadline)
	require.Empty(t, observed.Endpoints)
	clock.Advance(time.Nanosecond)
	rejectDialog(t, tracker, clock, ack, ErrRetired)
	require.Empty(t, tracker.Snapshot())
}

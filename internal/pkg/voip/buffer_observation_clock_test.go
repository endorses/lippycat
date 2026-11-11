package voip

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func clockBufferManager(t *testing.T, clock *observationclock.Clock, bounded bool) *BufferManager {
	t.Helper()
	bm := NewBufferManagerWithObservationClock(time.Minute, 100, clock)
	if clock.Replay() {
		select {
		case <-bm.janitorDone:
		default:
			t.Fatal("replay manager must not start a wall janitor")
		}
	}
	if bounded {
		owner := sipretention.New(8<<20, 8<<20)
		require.NoError(t, bm.SetSIPRetention(owner))
		t.Cleanup(func() {
			bm.Close()
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	} else {
		t.Cleanup(bm.Close)
	}
	return bm
}

func TestBufferObservationClockReplayExpiryBeforeLookupPreservesPacketTime(t *testing.T) {
	for _, at := range []time.Time{time.Time{}, time.Unix(0, 0), time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)} {
		for _, bounded := range []bool{false, true} {
			t.Run(at.String()+map[bool]string{false: "/legacy", true: "/bounded"}[bounded], func(t *testing.T) {
				clock := observationclock.NewReplay()
				clock.Advance(at)
				bm := clockBufferManager(t, clock, bounded)
				packet := createUDPPacket(5060, 5060, []byte("original SIP"))
				captured := time.Date(2500, 2, 3, 4, 5, 6, 7, time.UTC)
				packet.Metadata().Timestamp = captured
				metadata := &CallMetadata{CallID: "call", SDPBody: "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 4000 RTP/AVP 0\r\n"}
				matched, err := bm.AddSIPResultRetained("call", packet, pipeline.SIPResult{}, metadata, "eth0", layers.LinkTypeEthernet, nil)
				require.NoError(t, err)
				require.False(t, matched)
				bm.mu.RLock()
				created := bm.buffers["call"].createdAt
				bm.mu.RUnlock()
				require.True(t, at.Equal(created))
				for range 3 {
					bm.ExpireCurrent()
				}
				require.True(t, at.Equal(clock.Now()), "wall janitor ticks cannot advance replay")
				require.Equal(t, 1, bm.GetBufferCount())
				bm.AdvanceObservation(at.Add(time.Minute - time.Nanosecond))
				require.Equal(t, 1, bm.GetBufferCount())
				clock.Advance(at.Add(time.Minute)) // Lookup itself must expire inclusively.
				called := false
				require.False(t, bm.CheckFilterWithTypedCallback("call", func(*CallMetadata) bool { called = true; return true }, nil))
				require.False(t, called, "expired metadata cannot be inspected or refreshed by a filter")
				require.Zero(t, bm.GetBufferCount())
				require.True(t, captured.Equal(packet.Metadata().Timestamp))
				require.Equal(t, []byte("original SIP"), packet.TransportLayer().LayerPayload())
			})
		}
	}
}

func TestBufferObservationClockLiveUsesInjectedNowInsteadOfCaptureDates(t *testing.T) {
	at := time.Unix(100, 0)
	var current atomic.Value
	current.Store(at)
	clock := observationclock.NewLive(func() time.Time { return current.Load().(time.Time) })
	bm := clockBufferManager(t, clock, true)
	packet := createUDPPacket(5060, 5060, []byte("capture"))
	captured := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	packet.Metadata().Timestamp = captured
	_, err := bm.AddSIPResultRetained("call", packet, pipeline.SIPResult{}, &CallMetadata{CallID: "call"}, "eth0", layers.LinkTypeEthernet, nil)
	require.NoError(t, err)
	bm.AdvanceObservation(time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC))
	require.Equal(t, 1, bm.GetBufferCount())
	require.True(t, at.Equal(clock.Now()))
	current.Store(at.Add(time.Minute))
	require.Zero(t, bm.GetBufferCount())
	require.True(t, captured.Equal(packet.Metadata().Timestamp))
	current.Store(at) // A backwards supplied live now cannot undo expiry.
	require.Zero(t, bm.GetBufferCount())
	require.True(t, at.Add(time.Minute).Equal(clock.Now()))
}

func TestBufferObservationClockMatchExpiresBeforeEvidenceRefresh(t *testing.T) {
	at := time.Time{}
	clock := observationclock.NewReplay()
	clock.Advance(at)
	bm := clockBufferManager(t, clock, true)
	bm.matchedTTL = time.Minute
	bm.MarkCallMatched("call", &CallMetadata{CallID: "call", SDPBody: "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 4000 RTP/AVP 0\r\n"}, "eth0", layers.LinkTypeEthernet)
	bm.StoreMatchedFilterIDs("call", []string{"old"})
	require.True(t, bm.IsCallMatched("call"))
	clock.Advance(at.Add(time.Minute))
	bm.StoreMatchedFilterIDs("call", []string{"new"}) // Must expire before merge.
	require.False(t, bm.IsCallMatched("call"))
	require.Equal(t, []string{"new"}, bm.MatchedFilterIDs("call"))
	bm.MarkCallMatched("call", &CallMetadata{CallID: "call", SDPBody: "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 5000 RTP/AVP 0\r\n"}, "eth0", layers.LinkTypeEthernet)
	require.True(t, bm.IsCallMatched("call"))
	_, old := bm.GetCallIDForRTPPort("192.0.2.1:4000")
	require.False(t, old)
	_, fresh := bm.GetCallIDForRTPPort("192.0.2.1:5000")
	require.True(t, fresh)
	require.Equal(t, []string{"new"}, bm.MatchedFilterIDs("call"))
}

type bufferClockMatcher struct{ valid bool }

func (m *bufferClockMatcher) MatchPacketWithSelectionProof(gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	return m.valid, []string{"selected"}, capturepolicy.FilterSelectionProof{"selected": [32]byte{1}}
}
func (m *bufferClockMatcher) CurrentSelection(proof capturepolicy.FilterSelectionProof) (bool, []string) {
	if m.valid && proof["selected"] == ([32]byte{1}) {
		return true, []string{"selected"}
	}
	return false, nil
}
func TestBufferObservationClockDoesNotReplaceCurrentAuthorityOrCallLifetime(t *testing.T) {
	clock := observationclock.NewReplay()
	clock.Advance(time.Time{})
	bm := clockBufferManager(t, clock, true)
	registry := callregistry.New(callregistry.Config{MaxCalls: 4, MaxEndpointsPerCall: 4, MaxEndpointAssociations: 8})
	t.Cleanup(registry.Close)
	bm.BindRegistry(registry)
	registry.Upsert(callregistry.Call{CallID: "call"})
	require.True(t, registry.TryAssociateEndpoint("call", "192.0.2.1:4000"))
	matcher := &bufferClockMatcher{valid: true}
	bm.SetSelectionProofMatcher(matcher)
	bm.StoreMatchedSelection("call", []string{"selected"}, capturepolicy.FilterSelectionProof{"selected": [32]byte{1}})
	bm.MarkCallMatched("call", &CallMetadata{CallID: "call"}, "eth0", layers.LinkTypeEthernet)
	frozen := bm.SIPSelectionCheck("call")
	require.True(t, frozen())
	matcher.valid = false
	require.False(t, frozen(), "paused replay cannot preserve revoked selection")
	require.False(t, bm.IsCallMatched("call"))
	matcher.valid = true
	registry.Remove("call", callregistry.EndCompleted)
	registry.Upsert(callregistry.Call{CallID: "call"})
	bm.MarkCallMatched("call", &CallMetadata{CallID: "call"}, "eth0", layers.LinkTypeEthernet)
	require.Empty(t, bm.MatchedFilterIDs("call"), "a reused call cannot revive earlier selection evidence")
	require.False(t, bm.IsCallMatched("call"), "old proof cannot select replacement lifetime")
	bm.StoreMatchedSelection("call", []string{"selected"}, capturepolicy.FilterSelectionProof{"selected": [32]byte{1}})
	bm.MarkCallMatched("call", &CallMetadata{CallID: "call"}, "eth0", layers.LinkTypeEthernet)
	require.True(t, bm.IsCallMatched("call"))
	require.False(t, frozen(), "reselecting a Call-ID cannot authorize an older lifetime")
}

func TestBufferObservationClockConcurrentLookupsAndAdvance(t *testing.T) {
	clock := observationclock.NewReplay()
	clock.Advance(time.Time{})
	bm := clockBufferManager(t, clock, true)
	bm.MarkCallMatched("call", &CallMetadata{CallID: "call"}, "eth0", layers.LinkTypeEthernet)
	var workers sync.WaitGroup
	for range 3 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range 50 {
				bm.IsCallMatched("call")
				bm.MatchedFilterIDs("call")
				bm.GetBufferCount()
			}
		}()
	}
	bm.AdvanceObservation(time.Time{}.Add(DefaultMatchedTTL))
	workers.Wait()
	require.False(t, bm.IsCallMatched("call"))
	require.Zero(t, bm.GetBufferCount())
}

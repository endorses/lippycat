package processor

import (
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/endorses/lippycat/internal/pkg/voip/sipusers"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type localSelectionFilter struct {
	generation byte
	deny       bool
}

func (f *localSelectionFilter) MatchPacket(gopacket.Packet) bool { return !f.deny }
func (f *localSelectionFilter) MatchPacketWithIDs(gopacket.Packet) (bool, []string) {
	return !f.deny, []string{"managed"}
}
func (f *localSelectionFilter) MatchPacketWithSelectionProof(gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	return !f.deny, []string{"managed"}, capturepolicy.FilterSelectionProof{"managed": {f.generation}}
}
func (f *localSelectionFilter) CurrentSelection(proof capturepolicy.FilterSelectionProof) (bool, []string) {
	return len(proof) > 0, []string{"managed"}
}
func localSelectedPacket(t *testing.T, user, from, to string, terminal bool) capture.PacketInfo {
	start, cseq := "INVITE sip:peer@example.test SIP/2.0", "1 INVITE"
	if terminal {
		start, cseq = "SIP/2.0 200 OK", "2 BYE"
	}
	payload := fmt.Sprintf("%s\r\nFrom: <sip:%s@example.test>;tag=%s\r\nTo: <sip:peer@example.test>;tag=%s\r\nCall-ID: shared-visible\r\nCSeq: %s\r\nContent-Length: 0\r\n\r\n", start, user, from, to, cseq)
	return capture.PacketInfo{Packet: createUDPPacket(t, []byte(payload), 5060, 5060)}
}
func localSelectedProcessor(t *testing.T) (*Processor, *localSelectionFilter, *observationclock.Clock, *sipretention.Owner) {
	selector, err := sipusers.NewSelector([]string{"alice"})
	require.NoError(t, err)
	clock := observationclock.NewReplay()
	clock.Advance(time.Unix(1000, 0))
	owner := sipretention.New(4<<20, 4<<20)
	filter := &localSelectionFilter{generation: 1}
	p := New(Config{LocalSIPSelector: selector, ApplicationFilter: filter, NeedFilterIDs: true, ObservationClock: clock, CallTimeout: time.Minute, SIPRetention: owner})
	t.Cleanup(p.Close)
	return p, filter, clock, owner
}
func TestLocalSIPStatelessDirectDialogCannotAlterSiblingProofOrCompleteIt(t *testing.T) {
	p, filter, _, owner := localSelectedProcessor(t)
	first := p.ProcessPacketInfo(localSelectedPacket(t, "alice", "origin", "remote", false))
	require.NotNil(t, first)
	first.Release()
	call, ok := p.Call("shared-visible")
	require.True(t, ok)
	p.mu.RLock()
	prior := capturepolicy.MergeProofs(nil, p.calls["shared-visible"].selectionProof)
	p.mu.RUnlock()
	filter.generation = 2
	other := p.ProcessPacketInfo(localSelectedPacket(t, "alice", "other-origin", "other-remote", true))
	require.NotNil(t, other)
	require.True(t, other.LocalSIPSelected)
	require.Equal(t, callregistry.Lifetime{}, other.CallLifetime, "independent direct selection cannot borrow sibling ownership")
	current, ok := p.Call("shared-visible")
	require.True(t, ok)
	require.Equal(t, call.Lifetime, current.Lifetime)
	p.mu.RLock()
	require.Equal(t, prior, p.calls["shared-visible"].selectionProof)
	require.Equal(t, "origin", p.calls["shared-visible"].metadata.FromTag)
	p.mu.RUnlock()
	denied := p.ProcessPacketInfo(localSelectedPacket(t, "unknown", "other-origin", "other-remote", false))
	require.Nil(t, denied)
	p.Close()
	require.Positive(t, owner.Snapshot().MetadataBytes, "stateless metadata remains charged through its retained result")
	other.Release()
	require.Zero(t, owner.Snapshot().MetadataBytes)
	require.Zero(t, owner.Snapshot().PayloadBytes)
}
func TestLocalSIPPendingExpiryCannotRenewInheritanceOrReviveRetiredCall(t *testing.T) {
	p, _, clock, _ := localSelectedProcessor(t)
	first := p.ProcessPacketInfo(localSelectedPacket(t, "alice", "origin", "remote", false))
	require.NotNil(t, first)
	var expired callregistry.Call
	p.SetCompletionHandler(func(call callregistry.Call, _ callregistry.EndReason) { expired = call })
	clock.Advance(clock.Now().Add(time.Minute))
	p.cleanupExpiredCalls()
	require.NotEqual(t, callregistry.Lifetime{}, expired.Lifetime)
	require.True(t, first.LocalSIPSelected, "already accepted output keeps its immutable local receipt")
	event := sharedsip.Event{CallID: "shared-visible", FromTag: "origin", ToTag: "remote", Headers: map[string]string{"from": "<sip:unknown@example.test>"}}
	require.False(t, p.LocalSIPAllowed(event, &pipeline.PacketEnvelope{}))
	require.False(t, p.LocalDialogQualified(&pipeline.PacketEnvelope{}, "shared-visible", "origin", "remote"))
	require.Nil(t, p.ProcessPacketInfo(localSelectedPacket(t, "unknown", "origin", "remote", false)))
	p.FinalizeCallLifetime("shared-visible", expired.Lifetime)
	_, ok := p.Call("shared-visible")
	require.False(t, ok)
	require.Nil(t, p.ProcessPacketInfo(localSelectedPacket(t, "unknown", "origin", "remote", false)), "retired inheritance cannot allocate a replacement owner")
	replacement := p.ProcessPacketInfo(localSelectedPacket(t, "alice", "new-origin", "new-remote", false))
	require.NotNil(t, replacement)
	defer replacement.Release()
	require.NotEqual(t, expired.Lifetime, replacement.CallLifetime)
	require.False(t, p.LocalSIPAllowed(event, &pipeline.PacketEnvelope{}), "old parsed dialog cannot inherit from a replacement lifetime")
	first.Release()
}

func TestLocalSIPPendingEvictionClosesInheritanceBeforeFinalizer(t *testing.T) {
	p, _, _, _ := localSelectedProcessor(t)
	first := p.ProcessPacketInfo(localSelectedPacket(t, "alice", "origin", "remote", false))
	require.NotNil(t, first)
	defer first.Release()
	p.SetCompletionHandler(func(callregistry.Call, callregistry.EndReason) {})
	p.eventMu.Lock()
	p.mu.Lock()
	_, pending := p.evictOldestCallLocked("other")
	p.mu.Unlock()
	p.eventMu.Unlock()
	require.True(t, pending)
	event := sharedsip.Event{CallID: "shared-visible", FromTag: "origin", ToTag: "remote", Headers: map[string]string{"from": "<sip:unknown@example.test>"}}
	require.False(t, p.LocalSIPAllowed(event, &pipeline.PacketEnvelope{}))
	require.False(t, p.LocalDialogQualified(&pipeline.PacketEnvelope{}, "shared-visible", "origin", "remote"))
	require.True(t, first.LocalSIPSelected, "retirement does not revoke already accepted local receipt")
}

func TestLocalSIPStatelessCannotBorrowManagedSiblingOrNotifyObserver(t *testing.T) {
	p, filter, _, _ := localSelectedProcessor(t)
	observer := &recordingMetadataObserver{}
	require.NoError(t, p.SetMetadataObserver(observer))
	first := p.ProcessPacketInfo(localSelectedPacket(t, "alice", "origin", "remote", false))
	require.NotNil(t, first)
	first.Release()
	require.Len(t, observer.selected, 1)
	filter.deny = true
	denied := p.ProcessPacketInfo(localSelectedPacket(t, "alice", "other", "different", true))
	if denied != nil {
		defer denied.Release()
		require.False(t, denied.IsVoIP)
	}
	require.Len(t, observer.selected, 1)
	require.Len(t, observer.observed, 1)
	filter.deny = false
	direct := p.ProcessPacketInfo(localSelectedPacket(t, "alice", "other", "different", true))
	require.NotNil(t, direct)
	defer direct.Release()
	require.True(t, direct.LocalSIPSelected)
	require.Zero(t, direct.CallLifetime)
	require.Len(t, observer.selected, 1)
	require.Len(t, observer.observed, 1)
}

//go:build hunter || all

package voip

import (
	"context"
	"crypto/sha256"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type localProofRecord struct {
	metadata          *data.PacketMetadata
	info              capture.PacketInfo
	local             *pipeline.LocalSelectionProof
	current           func() bool
	direct, inherited []string
}
type localProofForwarder struct {
	recordingHunterForwarder
	localRecords chan localProofRecord
	source       [32]byte
}

func (f *localProofForwarder) ForwardPacketInfoWithLocalSelection(info capture.PacketInfo, metadata *data.PacketMetadata, direct, inherited []string, _ []byte, current func() bool, local *pipeline.LocalSelectionProof) error {
	// Keep exactly the values supplied by the adapter; cloning here would conceal
	// aliasing defects in the production handoff.
	f.localRecords <- localProofRecord{info: info, metadata: metadata, local: local, current: current, direct: direct, inherited: inherited}
	return nil
}
func (f *localProofForwarder) LocalSignallingSelectionProof() *pipeline.LocalSelectionProof {
	return &pipeline.LocalSelectionProof{SourcePolicy: f.source}
}

type localProofFilter struct {
	revision atomic.Uint32
	direct   atomic.Bool
}

func newLocalProofFilter() *localProofFilter {
	f := &localProofFilter{}
	f.revision.Store(1)
	f.direct.Store(true)
	return f
}
func (f *localProofFilter) MatchPacket(gopacket.Packet) bool { return f.direct.Load() }
func (f *localProofFilter) MatchPacketWithSelectionProof(gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	if !f.direct.Load() {
		return false, nil, nil
	}
	return true, []string{"selected"}, capturepolicy.FilterSelectionProof{"selected": [32]byte{byte(f.revision.Load())}}
}
func (f *localProofFilter) MatchPacketLevelWithSelectionProof(gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	return true, []string{"packet-level"}, capturepolicy.FilterSelectionProof{"packet-level": [32]byte{byte(f.revision.Load())}}
}
func (f *localProofFilter) CurrentSelection(proof capturepolicy.FilterSelectionProof) (bool, []string) {
	var ids []string
	for id, token := range proof {
		if token == ([32]byte{byte(f.revision.Load())}) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return len(ids) > 0, ids
}

func TestHunterSIPLocalProofHandoffCannotBorrowUpdatedCallProof(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			forwarder := &localProofForwarder{localRecords: make(chan localProofRecord, 2)}
			buffers := NewBufferManager(time.Minute, 10)
			t.Cleanup(buffers.Close)
			filter := newLocalProofFilter()
			tracker := TestCallTracker(t)
			message := policySIPMessage("INVITE", "alice", "alice-tag")
			if transport == "tcp" {
				handler := NewHunterForwardHandler(tracker, forwarder, buffers)
				t.Cleanup(handler.Close)
				handler.SetApplicationFilter(filter)
				nf, tf := hunterFlow(t)
				require.True(t, handler.HandleSIPMessageAt(message, "policy-call", "192.0.2.1:5060", "198.51.100.2:5060", nf, tf, time.Now()))
			} else {
				handler := NewUDPPacketHandler(tracker, forwarder, buffers)
				t.Cleanup(handler.Close)
				handler.SetApplicationFilter(filter)
				packet := createUDPPacket(5060, 5060, message)
				require.True(t, handler.HandleUDPPacket(capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: "proof-source"}, packet.TransportLayer().(*layers.UDP)))
			}
			var record localProofRecord
			select {
			case record = <-forwarder.localRecords:
			case <-time.After(time.Second):
				t.Fatal("selected SIP never reached value-proof handoff")
			}
			require.NotNil(t, record.local)
			require.Equal(t, [32]byte{1}, record.local.Direct["selected"])
			filter.revision.Store(2)
			buffers.StoreMatchedSelection("policy-call", []string{"selected"}, capturepolicy.FilterSelectionProof{"selected": [32]byte{2}})
			require.True(t, buffers.SelectionProofCurrent("policy-call"), "new call observations have a current replacement")
			require.Equal(t, [32]byte{1}, record.local.Direct["selected"], "queued evidence is immutable original evidence")
			valid, _ := filter.CurrentSelection(capturepolicy.FilterSelectionProof(record.local.Direct))
			require.False(t, valid)
			record.local.Direct["selected"] = [32]byte{9}
			require.Equal(t, [32]byte{2}, buffers.frozenSelectionProof("policy-call")["selected"], "handoff token maps do not alias live call state")
			require.Zero(t, forwarder.count(), "proof-aware sink bypasses lossy legacy forwarding")
		})
	}
}

func TestHunterQueuedMultipartSMSCannotUseReplacementInheritedProof(t *testing.T) {
	buffers := NewBufferManager(time.Minute, 10)
	t.Cleanup(buffers.Close)
	tracker := TestCallTracker(t)
	forwarder := &localProofForwarder{localRecords: make(chan localProofRecord, 2)}
	handler := NewHunterForwardHandler(tracker, forwarder, buffers)
	t.Cleanup(handler.Close)
	filter := newLocalProofFilter()
	handler.SetApplicationFilter(filter)
	nf, tf := hunterFlow(t)
	require.True(t, handler.HandleSIPMessageAt(policySIPMessage("INVITE", "alice", "alice-tag"), "policy-call", "192.0.2.1:5060", "198.51.100.2:5060", nf, tf, time.Now()))
	select {
	case <-forwarder.localRecords:
	case <-time.After(time.Second):
		t.Fatal("initial direct call did not establish inherited selection")
	}
	filter.direct.Store(false)
	controller, err := smsflow.New(smsflow.Config{Keywords: []string{"secret"}})
	require.NoError(t, err)
	handler.capturePolicy.sms.Close()
	handler.capturePolicy.sms = controller
	require.True(t, handler.HandleSIPMessageAt(hunterSMS(t, "policy-call", "sec", 1, 1), "policy-call", "192.0.2.1:5060", "198.51.100.2:5060", nf, tf, time.Now()))
	require.Eventually(t, func() bool { return handler.orchestrator.Stats()[hunterSIPSinkName].Accepted >= 2 }, time.Second, time.Millisecond)
	filter.revision.Store(2)
	buffers.StoreMatchedSelection("policy-call", []string{"selected"}, capturepolicy.FilterSelectionProof{"selected": [32]byte{2}})
	require.True(t, buffers.SelectionProofCurrent("policy-call"))
	require.True(t, handler.HandleSIPMessageAt(hunterSMS(t, "policy-call", "ret", 2, 2), "policy-call", "192.0.2.1:5060", "198.51.100.2:5060", nf, tf, time.Now()))
	require.Eventually(t, func() bool { return handler.orchestrator.Stats()[hunterSIPSinkName].Accepted >= 3 }, time.Second, time.Millisecond)
	require.Positive(t, controller.Stats().Rejected)
	handler.orchestrator.Close()
	require.Empty(t, forwarder.localRecords, "multipart completion must not replace the retained first contributor's authority")
}

func TestHunterLocalRTPFreezesPacketLevelProof(t *testing.T) {
	forwarder := &localProofForwarder{localRecords: make(chan localProofRecord, 1)}
	buffers := NewBufferManager(time.Minute, 10)
	t.Cleanup(buffers.Close)
	handler := NewUDPPacketHandler(TestCallTracker(t), forwarder, buffers)
	t.Cleanup(handler.Close)
	filter := newLocalProofFilter()
	handler.SetApplicationFilter(filter)
	packet := createUDPPacket(30000, 45000, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1})
	require.True(t, handler.HandleUDPPacket(capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet}, packet.TransportLayer().(*layers.UDP)))
	record := <-forwarder.localRecords
	require.Equal(t, []string{"packet-level"}, record.direct)
	require.Equal(t, pipeline.SelectionTokenSet{"packet-level": [32]byte{1}}, record.local.Direct)
	require.Empty(t, record.local.Owners, "unresolved RTP cannot inherit SIP identities")
	filter.revision.Store(2)
	valid, _ := filter.CurrentSelection(capturepolicy.FilterSelectionProof(record.local.Direct))
	require.False(t, valid)
}

func TestHunterSIPAllProofIndependentAndLegacyForwarderCompatible(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{false: "value-proof", true: "legacy"}[legacy], func(t *testing.T) {
			buffers := NewBufferManager(time.Minute, 10)
			t.Cleanup(buffers.Close)
			typed := &localProofForwarder{localRecords: make(chan localProofRecord, 1), source: [32]byte{7}}
			old := &exactReplayForwarder{records: make(chan exactReplayForwardRecord, 1)}
			var forwarder PacketForwarder = typed
			if legacy {
				forwarder = old
			}
			handler := NewHunterForwardHandler(TestCallTracker(t), forwarder, buffers)
			t.Cleanup(handler.Close)
			filter := newLocalProofFilter()
			filter.direct.Store(false)
			handler.SetApplicationFilter(filter)
			require.NoError(t, handler.SetCapturePolicies(CapturePolicies{Signalling: SignallingAll, Media: MediaLocal}, nil))
			nf, tf := hunterFlow(t)
			require.True(t, handler.HandleSIPMessageAt(policySIPMessage("INVITE", "alice", "alice-tag"), "policy-call", "192.0.2.1:5060", "198.51.100.2:5060", nf, tf, time.Now()))
			if legacy {
				select {
				case <-old.records:
				case <-time.After(time.Second):
					t.Fatal("legacy PacketInfo forwarding lost SIP-all")
				}
				return
			}
			select {
			case record := <-typed.localRecords:
				require.Equal(t, [32]byte{7}, record.local.SourcePolicy)
				require.Empty(t, record.local.Direct)
				require.Empty(t, record.direct)
			case <-time.After(time.Second):
				t.Fatal("SIP-all source token not handed off")
			}
		})
	}
}

func TestHunterRemoteReceiptRemainsOriginalAcrossSMSRefreezeAndHandoff(t *testing.T) {
	event, err := sharedsip.Parse(policySIPMessage("MESSAGE", "anonymous", "alice-tag"), sharedsip.ParseOptions{})
	require.NoError(t, err)
	proof := []byte{1, 2, 3}
	ids := []string{"remote-original"}
	association := RemoteCallAssociation{Lifetime: callregistry.Lifetime{Session: 4, Generation: 5}, SelectionRevision: 6, CapturePolicyRevision: 7, ProcessorID: "processor-original", ControlGeneration: 8, InheritedFilterIDs: ids, CaptureSelectionProof: proof}
	env := &pipeline.PacketEnvelope{LocalSelection: &pipeline.LocalSelectionProof{SourcePolicy: [32]byte{9}}}
	freezeRemoteSignalling(env, remoteSignallingReceipt{event: event, proof: association, required: true})
	expected := *env.LocalSelection.RemoteSignalling
	require.Equal(t, event.CallID, expected.CallID)
	require.Equal(t, event.FromTag, expected.FromTag)
	require.Equal(t, event.ToTag, expected.ToTag)
	require.Equal(t, event.Method, expected.Method)
	require.Equal(t, event.CSeqMethod, expected.CSeqMethod)
	require.Equal(t, event.CSeqNumber, expected.CSeqNumber)
	require.Equal(t, uint64(4), expected.Session)
	require.Equal(t, uint64(5), expected.Generation)
	require.Equal(t, uint64(6), expected.SelectionRevision)
	require.Equal(t, uint64(7), expected.CapturePolicyRevision)
	require.Equal(t, uint64(8), expected.ControlGeneration)
	require.Equal(t, "processor-original", expected.ProcessorID)
	require.Equal(t, sha256.Sum256(proof), expected.ProofDigest)
	ids[0], proof[0] = "replacement", 99
	event.CallID, association.ProcessorID = "replacement", "replacement"
	require.Equal(t, []string{"remote-original"}, env.LocalSelection.RemoteSignalling.InheritedFilterIDs)
	freezeSMSSelection(env, newLocalProofFilter(), nil, nil, "policy-call", false, nil, false)
	require.Equal(t, expected, *env.LocalSelection.RemoteSignalling)
	require.Equal(t, [32]byte{9}, env.LocalSelection.SourcePolicy)
	forwarder := &localProofForwarder{localRecords: make(chan localProofRecord, 1)}
	require.NoError(t, forwardPacketInfoWithLocalSelection(forwarder, capture.PacketInfo{}, nil, nil, nil, nil, nil, env.LocalSelection))
	record := <-forwarder.localRecords
	env.LocalSelection.RemoteSignalling.InheritedFilterIDs[0] = "mutated-after-handoff"
	env.LocalSelection.RemoteSignalling.Generation++
	require.Equal(t, expected, *record.local.RemoteSignalling)
}

func TestHunterRemoteSignallingReplacementCannotRescueOriginalReceipt(t *testing.T) {
	resolver := &policyRemoteResolver{active: true, sipAllowed: true, generation: 2}
	policies := defaultHunterCapturePolicy()
	require.NoError(t, policies.set(CapturePolicies{Media: MediaProcessor}, resolver))
	message := policySIPMessage("BYE", "anonymous", "alice-tag")
	packet := createUDPPacket(5060, 5060, message)
	event, err := sharedsip.Parse(message, sharedsip.ParseOptions{})
	require.NoError(t, err)
	env := envelopeForHunterPacket(capture.PacketInfo{Packet: packet, Interface: "media-domain", LinkType: layers.LinkTypeEthernet})
	receipt := remoteSignallingReceipt{event: event, required: true, proof: RemoteCallAssociation{CallID: event.CallID, Lifetime: callregistry.Lifetime{Session: 77, Generation: 1}, InheritedFilterIDs: []string{"remote-filter"}}}
	freezeRemoteSignalling(env, receipt)
	forwarder := &localProofForwarder{localRecords: make(chan localProofRecord, 1)}
	sink := hunterForwardSink{forwarder: forwarder, capturePolicy: policies}
	result := sink.HandleSIP(context.Background(), sipflow.SinkInput{Result: pipeline.SIPResultFromEvent(event, env), Attachment: receipt})
	require.Equal(t, pipeline.OutcomeFiltered, result.Outcome)
	require.Empty(t, forwarder.localRecords)
	require.Equal(t, uint64(1), env.LocalSelection.RemoteSignalling.Generation)
}

func TestHunterInheritedSMSChecksKeepFrozenRuleAfterAssociationExpiry(t *testing.T) {
	buffers := NewBufferManager(time.Minute, 10)
	t.Cleanup(buffers.Close)
	filter := newLocalProofFilter()
	buffers.SetSelectionProofMatcher(filter)
	registry := callregistry.New(callregistry.Config{MaxCalls: 4, MaxEndpointsPerCall: 4, MaxEndpointAssociations: 8})
	t.Cleanup(registry.Close)
	buffers.BindRegistry(registry)
	registry.Upsert(callregistry.Call{CallID: "call"})
	buffers.StoreMatchedSelection("call", []string{"selected"}, capturepolicy.FilterSelectionProof{"selected": [32]byte{1}})
	buffers.MarkCallMatched("call", &CallMetadata{CallID: "call"}, "eth0", layers.LinkTypeEthernet)
	env := &pipeline.PacketEnvelope{}
	freezeSMSSelection(env, filter, buffers, nil, "call", false, nil, false)
	require.NotNil(t, env.CurrentCaptureAssociation)
	require.True(t, env.CurrentCaptureAssociation())
	require.True(t, env.CurrentCaptureSelection())
	registry.Remove("call", callregistry.EndCompleted)
	require.False(t, env.CurrentCaptureAssociation(), "multipart records held before admission must still fail association expiry")
	require.True(t, env.CurrentCaptureSelection(), "admitted records retain the original rule independently of analysis expiry")
	filter.revision.Store(2)
	buffers.StoreMatchedSelection("call", []string{"selected"}, capturepolicy.FilterSelectionProof{"selected": [32]byte{2}})
	require.False(t, env.CurrentCaptureSelection(), "replacement rule or call proof cannot authorize the old record")
}

type rtpOwnershipMatcher struct {
	*localProofFilter
	direct bool
	change func()
}

func (f *rtpOwnershipMatcher) MatchPacketLevelWithSelectionProof(p gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	if f.change != nil {
		f.change()
	}
	if !f.direct {
		return false, nil, nil
	}
	return f.localProofFilter.MatchPacketLevelWithSelectionProof(p)
}

func TestRTPAdmissionPinsOriginalUniqueOwnerAcrossDirectMatch(t *testing.T) {
	for _, tc := range []struct {
		name              string
		direct, competing bool
	}{
		{"direct and unique", true, false},
		{"direct and newly ambiguous", true, true},
		{"inherited only and unique", false, false},
		{"inherited only and newly ambiguous", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const endpoint, callID = "192.168.1.200:20000", "original-call"
			tracker := TestCallTracker(t)
			buffers := NewBufferManager(time.Minute, 10)
			t.Cleanup(buffers.Close)
			dst := &localProofForwarder{localRecords: make(chan localProofRecord, 1)}
			h := NewUDPPacketHandler(tracker, dst, buffers)
			t.Cleanup(h.Close)
			associateEndpointForTest(tracker, endpoint, callID)
			matcher := &rtpOwnershipMatcher{localProofFilter: newLocalProofFilter(), direct: tc.direct}
			if tc.competing {
				matcher.change = func() { associateEndpointForTest(tracker, endpoint, "competing-call") }
			}
			h.SetApplicationFilter(matcher)
			buffers.StoreMatchedSelection(callID, []string{"signalling"}, capturepolicy.FilterSelectionProof{"signalling": [32]byte{1}})
			buffers.MarkCallMatched(callID, &CallMetadata{CallID: callID}, "eth0", layers.LinkTypeEthernet)
			packet := createUDPPacket(30000, 20000, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1})
			raw := append([]byte(nil), packet.Data()...)
			info := capture.PacketInfo{Packet: packet, Interface: "eth0", LinkType: layers.LinkTypeEthernet}
			accepted := h.HandleUDPPacket(info, packet.TransportLayer().(*layers.UDP))
			if tc.competing && !tc.direct {
				require.False(t, accepted)
				require.Empty(t, dst.localRecords)
				return
			}
			require.True(t, accepted)
			require.Len(t, dst.localRecords, 1)
			record := <-dst.localRecords
			require.Same(t, packet, record.info.Packet)
			require.Equal(t, raw, record.info.Packet.Data())
			require.EqualValues(t, 1, record.metadata.GetRtp().GetSequence())
			require.NotNil(t, record.local)
			if tc.direct {
				require.Equal(t, []string{"packet-level"}, record.direct)
				require.Equal(t, pipeline.SelectionTokenSet{"packet-level": [32]byte{1}}, record.local.Direct)
			}
			if tc.competing {
				require.Nil(t, record.metadata.GetSip())
				require.Empty(t, record.inherited)
				require.Empty(t, record.local.Owners)
			} else {
				require.Equal(t, callID, record.metadata.GetSip().GetCallId())
				require.Equal(t, []string{"signalling"}, record.inherited)
				require.Equal(t, []pipeline.SelectionTokenSet{{"signalling": [32]byte{1}}}, record.local.Owners)
			}
		})
	}
}

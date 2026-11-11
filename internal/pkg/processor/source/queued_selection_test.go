package source

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type queuedSelectionFilter struct {
	direct bool
	active capturepolicy.FilterSelectionProof
}

func (f *queuedSelectionFilter) MatchPacket(packet gopacket.Packet) bool { return f.direct }
func (f *queuedSelectionFilter) MatchPacketLevelWithIDs(packet gopacket.Packet) (bool, []string) {
	return false, nil
}
func (f *queuedSelectionFilter) MatchPacketWithIDs(packet gopacket.Packet) (bool, []string) {
	if !f.direct {
		return false, nil
	}
	return true, []string{"first", "second"}
}
func (f *queuedSelectionFilter) MatchPacketWithSelectionProof(packet gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	if !f.direct {
		return false, nil, nil
	}
	return true, []string{"first", "second"}, capturepolicy.FilterSelectionProof{"first": {1}, "second": {2}}
}
func (f *queuedSelectionFilter) CurrentSelection(proof capturepolicy.FilterSelectionProof) (bool, []string) {
	var ids []string
	for _, id := range []string{"first", "second"} {
		if original, ok := proof[id]; ok && f.active[id] == original {
			ids = append(ids, id)
		}
	}
	return len(ids) > 0, ids
}
func queuedSelectionSource(t *testing.T) *LocalSource {
	t.Helper()
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "voip", BatchSize: 100, BatchBuffer: 4})
	s.ctx = t.Context()
	t.Cleanup(s.closeSMS)
	t.Cleanup(s.radiusProcessor.Close)
	require.NoError(t, s.SetSMSConfig(smsflow.Config{Keywords: []string{"hello"}}))
	return s
}
func TestQueuedSelectionRevalidatesOriginalPredicatesAfterPublication(t *testing.T) {
	for _, mode := range []string{"renewal", "partial", "replacement", "removed"} {
		t.Run(mode, func(t *testing.T) {
			s := queuedSelectionSource(t)
			f := &queuedSelectionFilter{direct: true, active: capturepolicy.FilterSelectionProof{"first": {1}, "second": {2}}}
			s.SetApplicationFilter(f)
			envelope := smsSourcePacket(t, "queued", "hello", 0)
			completed := 0
			s.appendEnvelope(envelope, nil, func() { completed++ }, s.smsSelectionCheck(smsSourceInfo(envelope), callregistry.Lifetime{}))
			s.sendBatch()
			batch := <-s.Batches()
			t.Cleanup(batch.RunAfterProcess)
			require.Len(t, batch.Envelopes, 1)
			require.Positive(t, s.ForwardingPayloadSnapshot().Bytes)
			switch mode {
			case "partial":
				delete(f.active, "first")
			case "replacement":
				f.active = capturepolicy.FilterSelectionProof{"first": {9}, "second": {9}}
			case "removed":
				s.SetApplicationFilter(nil)
			}
			batch.RunBeforeProcess()
			if mode == "replacement" || mode == "removed" {
				require.Empty(t, batch.Envelopes)
				require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
				require.EqualValues(t, 1, s.Stats().PacketsDropped)
			} else {
				require.Len(t, batch.Envelopes, 1)
				expected := []string{"first", "second"}
				if mode == "partial" {
					expected = []string{"second"}
				}
				require.Equal(t, expected, envelope.MatchedFilterIDs)
				require.Equal(t, expected, envelope.DirectMatchedFilterIDs)
			}
			require.Zero(t, completed, "release checks do not acknowledge consumer completion")
			f.active = capturepolicy.FilterSelectionProof{"first": {1}, "second": {2}}
			batch.RunBeforeProcess()
			if mode == "replacement" || mode == "removed" {
				require.Empty(t, batch.Envelopes, "repeated admission cannot restore a rejected packet")
			}
			batch.RunAfterProcess()
			batch.RunAfterProcess()
			require.Equal(t, 1, completed)
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
			require.Zero(t, s.ForwardingPayloadSnapshot().Allocations)
		})
	}
}

func TestQueuedSelectionFrozenInheritedProofSurvivesCacheExpiry(t *testing.T) {
	s := queuedSelectionSource(t)
	clock := observationclock.NewReplay()
	at := time.Time{}
	clock.Advance(at)
	require.NoError(t, s.SetObservationClock(clock))
	f := &queuedSelectionFilter{active: capturepolicy.FilterSelectionProof{"first": {1}}}
	s.SetApplicationFilter(f)
	envelope := smsSourcePacket(t, "inherited", "hello", 0)
	s.callFilterCache.Store("inherited", cachedFilterIDs{storedAt: at, filterIDs: []string{"first"}, proof: capturepolicy.FilterSelectionProof{"first": {1}}})
	check := s.smsSelectionCheck(smsSourceInfo(envelope), callregistry.Lifetime{})
	s.appendEnvelopeDirect(envelope, nil, nil, check)
	s.sendBatch()
	batch := <-s.Batches()
	t.Cleanup(batch.RunAfterProcess)
	clock.Advance(at.Add(callFilterCacheTTL))
	s.callFilterCache.Expire()
	require.Zero(t, s.callFilterCache.Len())
	batch.RunBeforeProcess()
	require.Len(t, batch.Envelopes, 1)
	require.Equal(t, []string{"first"}, envelope.InheritedMatchedFilterIDs)
	later := smsSourcePacket(t, "inherited", "hello", 0)
	require.False(t, s.smsSelectionCheck(smsSourceInfo(later), callregistry.Lifetime{})(later), "later admission cannot inherit retired cache authority")
}

func TestQueuedSelectionRemoteWithdrawalAfterPublication(t *testing.T) {
	for _, mode := range []string{"unchanged", "withdrawn", "reused", "revision"} {
		t.Run(mode, func(t *testing.T) {
			s := queuedSelectionSource(t)
			s.SetApplicationFilter(&sourcePolicyFilter{})
			remote := &sourcePolicyResolver{active: true, proof: capturepolicy.RemoteCallAssociation{CallID: "policy", Lifetime: callregistry.Lifetime{Session: 1, Generation: 1}, SelectionRevision: 1, InheritedFilterIDs: []string{"remote"}}}
			require.NoError(t, s.SetCapturePolicies(capturepolicy.CapturePolicies{Signalling: capturepolicy.SignallingNone, Media: capturepolicy.MediaProcessor}, remote))
			info := sourcePolicyPacket(t, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}, 45000)
			handled, accepted := s.policyPacket(info, nil)
			require.True(t, handled)
			require.NotNil(t, accepted)
			completed := 0
			s.appendPolicyPacket(accepted, func() { completed++ })
			s.sendBatch()
			batch := <-s.Batches()
			t.Cleanup(batch.RunAfterProcess)
			require.Len(t, batch.Envelopes, 1)
			switch mode {
			case "withdrawn":
				remote.active = false
			case "reused":
				remote.proof.Lifetime.Generation++
			case "revision":
				remote.proof.SelectionRevision++
			}
			batch.RunBeforeProcess()
			if mode == "unchanged" {
				require.Len(t, batch.Envelopes, 1)
			} else {
				require.Empty(t, batch.Envelopes)
				require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
			}
			require.Zero(t, completed)
			batch.RunAfterProcess()
			batch.RunAfterProcess()
			require.Equal(t, 1, completed)
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

func TestQueuedSelectionRetirementDoesNotRunChecksOrCompletion(t *testing.T) {
	s := payloadSource(t, 1024)
	checks, completed := 0, 0
	envelope := &pipeline.PacketEnvelope{Data: []byte("owned")}
	s.appendEnvelopeDirect(envelope, nil, func() { completed++ }, func(*pipeline.PacketEnvelope) bool { checks++; return true })
	batch := <-s.Batches()
	require.Equal(t, 1, checks)
	batch.ReleaseForwardingPayloads()
	require.Nil(t, batch.beforeProcess)
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	require.Equal(t, 1, checks)
	require.Zero(t, completed)
	batch.RunAfterProcess()
	require.Equal(t, 1, completed)
}

func TestQueuedSelectionHookRemainsLocalAcrossWireRoundTrip(t *testing.T) {
	envelope := smsSourcePacket(t, "wire", "hello", 0)
	checks := 0
	batch := &PacketBatch{SourceID: "local", Envelopes: []*pipeline.PacketEnvelope{envelope}, beforeProcess: func(*PacketBatch) { checks++ }}
	wire, err := batch.ToProtoBatchE()
	require.NoError(t, err)
	remote, err := FromProtoBatchE(wire)
	require.NoError(t, err)
	require.Nil(t, remote.beforeProcess)
	remote.RunBeforeProcess()
	remote.RunBeforeProcess()
	require.Zero(t, checks)
	require.Len(t, remote.Envelopes, 1)
	batch.RunBeforeProcess()
	batch.RunBeforeProcess()
	require.Equal(t, 1, checks)
}

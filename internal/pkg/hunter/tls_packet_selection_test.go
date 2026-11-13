//go:build hunter || all

package hunter

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func captureTLSSelection(t *testing.T, h *Hunter, info capture.PacketInfo) tlscapture.PacketSelectionSnapshot {
	t.Helper()
	budget, err := h.TLSPacketSnapshotBudget(info, 1<<20)
	require.NoError(t, err)
	s, err := h.SnapshotTLSPacket(info, budget)
	require.NoError(t, err)
	require.Equal(t, budget, s.Bytes())
	_, err = h.SnapshotTLSPacket(info, budget-1)
	require.ErrorIs(t, err, errTLSSelectionLimit)
	return s
}
func tlsProofFor(t *testing.T, h *Hunter, s tlscapture.PacketSelectionSnapshot, name string) tlscapture.PacketMessageProof {
	t.Helper()
	n, err := h.TLSMessageProofBudget(s, 1<<20)
	require.NoError(t, err)
	p, err := h.SelectTLSMessage(s, tlscapture.PacketMessage{Metadata: &types.TLSMetadata{HandshakeType: "ClientHello", SNI: name}}, n)
	require.NoError(t, err)
	_, err = h.SelectTLSMessage(s, tlscapture.PacketMessage{Metadata: &types.TLSMetadata{HandshakeType: "ClientHello", SNI: name}}, n-1)
	require.ErrorIs(t, err, errTLSSelectionLimit)
	return p
}

func TestTLSOriginalSelectionRequiresEveryOwnerAndCommonAttribution(t *testing.T) {
	h, af, info, batches := mailSelectionFixture(t)
	t.Cleanup(af.Close)
	a := httpSelectionFilter("a", management.FilterType_FILTER_TLS_SNI, "a.test")
	b := httpSelectionFilter("b", management.FilterType_FILTER_TLS_SNI, "b.test")
	common := httpSelectionFilter("common", management.FilterType_FILTER_TLS_SNI, "*.test")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a, b, common}))
	s := captureTLSSelection(t, h, info)
	owners := []tlscapture.PacketMessageProof{tlsProofFor(t, h, s, "a.test"), tlsProofFor(t, h, s, "b.test")}
	n, err := h.TLSOriginalOwnersBudget(s, len(owners), 1<<20)
	require.NoError(t, err)
	selected, err := h.SelectTLSOriginalOwners(s, owners, n)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
	_, err = h.SelectTLSOriginalOwners(s, owners, n-1)
	require.ErrorIs(t, err, errTLSSelectionLimit)
	released := 0
	require.NoError(t, selected.ForwardRetained(info, &data.PacketMetadata{}, nil, func() { released++ }))
	h.packetProducer.SendBatch()
	require.Equal(t, 1, released)
	require.Len(t, *batches, 1)
	require.Equal(t, []string{"common"}, (*batches)[0].Packets[0].InheritedMatchedFilterIDs)
	require.Len(t, (*batches)[0].Packets[0].LocalSelection.Owners, 2)
	// Both disjoint alternatives may select ordinary output, but neither
	// individual ID claims the bytes belonging to the other message owner.
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a, b}))
	s = captureTLSSelection(t, h, info)
	owners = []tlscapture.PacketMessageProof{tlsProofFor(t, h, s, "a.test"), tlsProofFor(t, h, s, "b.test")}
	selected, err = h.SelectTLSOriginalOwners(s, owners, 1<<20)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
	require.NoError(t, selected.ForwardRetained(info, &data.PacketMetadata{}, nil, nil))
	h.packetProducer.SendBatch()
	require.Len(t, *batches, 2)
	require.Empty(t, (*batches)[1].Packets[0].MatchedFilterIDs)
	// A completed selection waiting in an incomplete batch is rechecked at seal.
	require.NoError(t, selected.ForwardRetained(info, &data.PacketMetadata{}, nil, func() { released++ }))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{b}))
	h.packetProducer.SendBatch()
	require.Equal(t, 2, released)
	require.Len(t, *batches, 2)
	// Revocation after proof construction is rechecked at actual producer admission.
	require.ErrorIs(t, selected.ForwardRetained(info, &data.PacketMetadata{}, nil, func() { released++ }), forwarding.ErrCaptureProvenance)
	require.ErrorIs(t, selected.ForwardRetained(info, &data.PacketMetadata{}, nil, nil), tlscapture.ErrPacketSelectionRejected)
	h.packetProducer.SendBatch()
	require.Equal(t, 3, released)
	require.Len(t, *batches, 2)
}

func TestTLSCapturedPredicateLifetimesDoNotRevive(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	t.Cleanup(af.Close)
	rule := httpSelectionFilter("domain", management.FilterType_FILTER_TLS_SNI, "*.test")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
	old := captureTLSSelection(t, h, info)
	require.NoError(t, af.UpdateFiltersChecked(nil))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
	now := captureTLSSelection(t, h, info)
	both, err := old.Intersect(now, old.Bytes())
	require.NoError(t, err)
	require.Nil(t, tlsProofFor(t, h, both, "a.test"))
	require.Nil(t, tlsProofFor(t, h, old, "a.test"))
	require.NotNil(t, tlsProofFor(t, h, now, "a.test"))
	_, err = old.Intersect(now, both.Bytes()-1)
	require.ErrorIs(t, err, errTLSSelectionLimit)
}

func TestTLSIndependentOriginalSelectionSurvivesUnavailableMessage(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	t.Cleanup(af.Close)
	domain := httpSelectionFilter("domain", management.FilterType_FILTER_TLS_SNI, "*.test")
	ip := httpSelectionFilter("ip", management.FilterType_FILTER_IP_ADDRESS, "10.0.0.1")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{domain}))
	s := captureTLSSelection(t, h, info)
	selected, err := h.SelectTLSOriginalOwners(s, []tlscapture.PacketMessageProof{tlsProofFor(t, h, s, "a.test"), nil}, 1<<20)
	require.NoError(t, err)
	require.Nil(t, selected.ForwardRetained)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{domain, ip}))
	s = captureTLSSelection(t, h, info)
	selected, err = h.SelectTLSOriginalOwners(s, []tlscapture.PacketMessageProof{nil}, 1<<20)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
	// Packet-local evidence is never inherited by another contributing original.
	intersection, err := s.Intersect(s, s.Bytes())
	require.NoError(t, err)
	require.Empty(t, intersection.(*tlsSelectionSnapshot).direct)
}

func TestTLSPacketCapturedCandidatesMatchExistingNormalizedMatcher(t *testing.T) {
	const hash = "abcdef0123456789abcdef0123456789"
	const ja4 = "t13d1516h2_8daaf6152771_02713d6af862"
	for _, tc := range []struct {
		name     string
		kind     management.FilterType
		pattern  string
		metadata types.TLSMetadata
	}{
		{"SNI", management.FilterType_FILTER_TLS_SNI, "*.EXAMPLE.test.", types.TLSMetadata{HandshakeType: "ClientHello", SNI: "A.example.TEST."}},
		{"JA3", management.FilterType_FILTER_TLS_JA3, strings.ToUpper(hash), types.TLSMetadata{HandshakeType: "ClientHello", JA3Fingerprint: " " + hash + " "}},
		{"JA3S", management.FilterType_FILTER_TLS_JA3S, strings.ToUpper(hash), types.TLSMetadata{HandshakeType: "ServerHello", JA3SFingerprint: hash}},
		{"retry", management.FilterType_FILTER_TLS_JA3S, hash, types.TLSMetadata{HandshakeType: "HelloRetryRequest", JA3SFingerprint: strings.ToUpper(hash)}},
		{"JA4", management.FilterType_FILTER_TLS_JA4, ja4, types.TLSMetadata{HandshakeType: "ClientHello", JA4Fingerprint: " " + ja4 + " "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, af, info, _ := mailSelectionFixture(t)
			t.Cleanup(af.Close)
			rule := httpSelectionFilter("match", tc.kind, tc.pattern)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
			s := captureTLSSelection(t, h, info)
			budget, err := h.TLSMessageProofBudget(s, 1<<20)
			require.NoError(t, err)
			proof, err := h.SelectTLSMessage(s, tlscapture.PacketMessage{Metadata: &tc.metadata}, budget)
			require.NoError(t, err)
			require.NotNil(t, proof)
			matched, ids := af.tlsMatcher.MatchTLSHandshake(tc.metadata.SNI, tc.metadata.JA3Fingerprint, tc.metadata.JA3SFingerprint, tc.metadata.JA4Fingerprint)
			require.True(t, matched)
			require.Equal(t, []string{"match"}, ids)
			result := proof.(*tlsMessageProof)
			require.Len(t, result.tokens, 1)
			require.Equal(t, s.(*tlsSelectionSnapshot).candidates[0].lifetime, result.tokens["match"])
			missing, err := h.SelectTLSMessage(s, tlscapture.PacketMessage{Metadata: &types.TLSMetadata{HandshakeType: "ClientHello"}}, budget)
			require.NoError(t, err)
			require.Nil(t, missing)
			unknown := tc.metadata
			unknown.HandshakeType = "Handshake"
			missing, err = h.SelectTLSMessage(s, tlscapture.PacketMessage{Metadata: &unknown}, budget)
			require.NoError(t, err)
			require.Nil(t, missing)
		})
	}
}

func TestTLSPacketTransactionalPublicationPreservesOnlyContinuousPredicates(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	t.Cleanup(af.Close)
	rule := httpSelectionFilter("sni", management.FilterType_FILTER_TLS_SNI, "*.test")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
	snapshot := captureTLSSelection(t, h, info)
	publish := func(filters []*management.Filter) {
		prepared, err := af.PrepareFiltersStateChecked(filters, true)
		require.NoError(t, err)
		require.NoError(t, prepared.Commit())
		require.NoError(t, prepared.Close())
	}
	publish([]*management.Filter{rule})
	require.NotNil(t, tlsProofFor(t, h, snapshot, "a.test"), "unchanged committed predicate retains uninterrupted lifetime")
	publish(nil)
	publish([]*management.Filter{rule})
	require.Nil(t, tlsProofFor(t, h, snapshot, "a.test"), "removed/readded ID cannot revive a captured candidate")
	require.NotNil(t, tlsProofFor(t, h, captureTLSSelection(t, h, info), "a.test"))
}

func TestTLSUnfilteredOriginalBudgetAndCapturedLifetime(t *testing.T) {
	h, af, info, batches := mailSelectionFixture(t)
	t.Cleanup(af.Close)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	initializeEmptyPolicyFixture(t, af)
	snapshot := captureTLSSelection(t, h, info)
	base, err := packetGroupedBaseBudget(0, 1<<20, tlsGroupedSelectionBytes)
	require.NoError(t, err)
	budget, err := h.TLSOriginalOwnersBudget(snapshot, 0, 1<<20)
	require.NoError(t, err)
	require.Equal(t, base+int(unsafe.Sizeof(TLSPacketSelectionProvider{}))+int(unsafe.Sizeof(tlsSelectionIdentity{}))+len(unfilteredSelection), budget, "independent empty-policy direct entry is charged even without message owners")
	selected, err := h.SelectTLSOriginalOwners(snapshot, nil, budget)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
	_, err = h.SelectTLSOriginalOwners(snapshot, nil, budget-1)
	require.ErrorIs(t, err, errTLSSelectionLimit)
	released := 0
	require.NoError(t, selected.ForwardRetained(info, &data.PacketMetadata{}, nil, func() { released++ }))
	h.packetProducer.SendBatch()
	require.Equal(t, 1, released)
	require.Len(t, *batches, 1)
	require.Contains(t, (*batches)[0].Packets[0].LocalSelection.Direct, unfilteredSelection)
	require.Empty(t, (*batches)[0].Packets[0].MatchedFilterIDs)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("new", management.FilterType_FILTER_TLS_SNI, "*")}))
	require.NoError(t, af.UpdateFiltersChecked(nil))
	require.ErrorIs(t, selected.ForwardRetained(info, &data.PacketMetadata{}, nil, func() { released++ }), tlscapture.ErrPacketSelectionRejected)
	require.Equal(t, 2, released)
	h.packetProducer.SendBatch()
	require.Len(t, *batches, 1)
}

func TestTLSPacketProofRejectsForeignMatcherAndSealingGuard(t *testing.T) {
	h, af, info, batches := mailSelectionFixture(t)
	t.Cleanup(af.Close)
	other, otherAF, otherInfo, _ := mailSelectionFixture(t)
	t.Cleanup(otherAF.Close)
	rule := httpSelectionFilter("selected", management.FilterType_FILTER_TLS_SNI, "*.test")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
	require.NoError(t, otherAF.UpdateFiltersChecked([]*management.Filter{rule}))
	snapshot := captureTLSSelection(t, h, info)
	foreign := captureTLSSelection(t, other, otherInfo)
	_, err := snapshot.Intersect(foreign, 1<<20)
	require.ErrorIs(t, err, errTLSSelectionScope)
	_, err = h.TLSMessageProofBudget(foreign, 1<<20)
	require.ErrorIs(t, err, errTLSSelectionScope)
	foreignProof := tlsProofFor(t, other, foreign, "a.test")
	_, err = h.SelectTLSOriginalOwners(snapshot, []tlscapture.PacketMessageProof{foreignProof}, 1<<20)
	require.ErrorIs(t, err, errTLSSelectionScope)
	proof := tlsProofFor(t, h, snapshot, "a.test")
	selected, err := h.SelectTLSOriginalOwners(snapshot, []tlscapture.PacketMessageProof{proof}, 1<<20)
	require.NoError(t, err)
	allowed := true
	released := 0
	h.statsCollector = stats.New()
	require.NoError(t, selected.ForwardRetained(info, &data.PacketMetadata{}, func() bool { return allowed }, func() { released++ }))
	require.EqualValues(t, 1, h.statsCollector.GetMatched())
	allowed = false
	h.packetProducer.SendBatch()
	require.Equal(t, 1, released)
	require.Empty(t, *batches)
	require.ErrorIs(t, selected.ForwardRetained(info, &data.PacketMetadata{}, func() bool { return allowed }, func() { released++ }), tlscapture.ErrPacketSelectionRejected)
	require.Equal(t, 2, released)
	require.EqualValues(t, 1, h.statsCollector.GetMatched(), "rejected admission cannot increment matched originals")
}

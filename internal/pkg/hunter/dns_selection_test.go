//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func captureDNSSelection(t *testing.T, h *Hunter, info capture.PacketInfo) dnscapture.PacketSelectionSnapshot {
	t.Helper()
	budget, err := h.DNSPacketSnapshotBudget(info, 1<<20)
	require.NoError(t, err)
	s, err := h.SnapshotDNSPacket(info, budget)
	require.NoError(t, err)
	require.Equal(t, budget, s.Bytes())
	_, err = h.SnapshotDNSPacket(info, budget-1)
	require.ErrorIs(t, err, errDNSSelectionLimit)
	return s
}
func dnsProofFor(t *testing.T, h *Hunter, s dnscapture.PacketSelectionSnapshot, name string) dnscapture.PacketMessageProof {
	t.Helper()
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, (&layers.DNS{ID: 1, Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}).SerializeTo(b, gopacket.SerializeOptions{FixLengths: true}))
	n, err := h.DNSMessageProofBudget(s, 1<<20)
	require.NoError(t, err)
	p, err := h.SelectDNSMessage(s, dnscapture.PacketMessage{Wire: b.Bytes()}, n)
	require.NoError(t, err)
	_, err = h.SelectDNSMessage(s, dnscapture.PacketMessage{Wire: b.Bytes()}, n-1)
	require.ErrorIs(t, err, errDNSSelectionLimit)
	return p
}

func TestDNSOriginalSelectionRequiresEveryOwnerAndCommonAttribution(t *testing.T) {
	h, af, info, batches := mailSelectionFixture(t)
	t.Cleanup(af.Close)
	a := httpSelectionFilter("a", management.FilterType_FILTER_DNS_DOMAIN, "a.test")
	b := httpSelectionFilter("b", management.FilterType_FILTER_DNS_DOMAIN, "b.test")
	common := httpSelectionFilter("common", management.FilterType_FILTER_DNS_DOMAIN, "*.test")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a, b, common}))
	s := captureDNSSelection(t, h, info)
	owners := []dnscapture.PacketMessageProof{dnsProofFor(t, h, s, "a.test"), dnsProofFor(t, h, s, "b.test")}
	n, err := h.DNSOriginalOwnersBudget(s, len(owners), 1<<20)
	require.NoError(t, err)
	selected, err := h.SelectDNSOriginalOwners(s, owners, n)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
	_, err = h.SelectDNSOriginalOwners(s, owners, n-1)
	require.ErrorIs(t, err, errDNSSelectionLimit)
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
	s = captureDNSSelection(t, h, info)
	owners = []dnscapture.PacketMessageProof{dnsProofFor(t, h, s, "a.test"), dnsProofFor(t, h, s, "b.test")}
	selected, err = h.SelectDNSOriginalOwners(s, owners, 1<<20)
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
	h.packetProducer.SendBatch()
	require.Equal(t, 3, released)
	require.Len(t, *batches, 2)
}

func TestDNSCapturedPredicateLifetimesDoNotRevive(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	t.Cleanup(af.Close)
	rule := httpSelectionFilter("domain", management.FilterType_FILTER_DNS_DOMAIN, "*.test")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
	old := captureDNSSelection(t, h, info)
	require.NoError(t, af.UpdateFiltersChecked(nil))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
	now := captureDNSSelection(t, h, info)
	both, err := old.Intersect(now, old.Bytes())
	require.NoError(t, err)
	require.Nil(t, dnsProofFor(t, h, both, "a.test"))
	require.Nil(t, dnsProofFor(t, h, old, "a.test"))
	require.NotNil(t, dnsProofFor(t, h, now, "a.test"))
	_, err = old.Intersect(now, both.Bytes()-1)
	require.ErrorIs(t, err, errDNSSelectionLimit)
}

func TestDNSIndependentOriginalSelectionSurvivesUnavailableMessage(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	t.Cleanup(af.Close)
	domain := httpSelectionFilter("domain", management.FilterType_FILTER_DNS_DOMAIN, "*.test")
	ip := httpSelectionFilter("ip", management.FilterType_FILTER_IP_ADDRESS, "10.0.0.1")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{domain}))
	s := captureDNSSelection(t, h, info)
	selected, err := h.SelectDNSOriginalOwners(s, []dnscapture.PacketMessageProof{dnsProofFor(t, h, s, "a.test"), nil}, 1<<20)
	require.NoError(t, err)
	require.Nil(t, selected.ForwardRetained)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{domain, ip}))
	s = captureDNSSelection(t, h, info)
	selected, err = h.SelectDNSOriginalOwners(s, []dnscapture.PacketMessageProof{nil}, 1<<20)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
	// Packet-local evidence is never inherited by another contributing original.
	intersection, err := s.Intersect(s, s.Bytes())
	require.NoError(t, err)
	require.Empty(t, intersection.(*dnsSelectionSnapshot).direct)
}

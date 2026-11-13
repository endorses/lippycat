//go:build hunter || tap || all

package hunter

import (
	"errors"
	"testing"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func sharedDNSSelectionWire(t *testing.T, name string) []byte {
	t.Helper()
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, (&layers.DNS{ID: 1, Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}).SerializeTo(b, gopacket.SerializeOptions{FixLengths: true}))
	return b.Bytes()
}

func TestSharedDNSLocalDomainsConjoinEveryOwner(t *testing.T) {
	for _, mode := range []string{"IP", "no-filter"} {
		t.Run(mode, func(t *testing.T) {
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			if mode == "IP" {
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true}}))
			} else {
				af.SetNoFilterPolicy(NoFilterPolicyAllow)
				require.NoError(t, af.UpdateFiltersChecked(nil))
			}
			patterns := []string{"allowed.test"}
			observed, released := 0, 0
			var seal func() bool
			provider := NewDNSPacketSelectionProvider(af, patterns, func(message dnscapture.PacketMessage) {
				observed++
				if message.Metadata != nil {
					message.Metadata.QueryName = "allowed.test"
				}
			}, func(_ capture.PacketInfo, _ *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
				if !guard(&pipeline.PacketEnvelope{}) {
					release()
					return dnscapture.ErrPacketSelectionRejected
				}
				seal = func() bool { defer release(); return guard(&pipeline.PacketEnvelope{}) }
				return nil
			}, nil)
			patterns[0] = "other.test" // The provider owns its immutable configuration.
			info := sharedTLSSelectionPacket(t)
			n, err := provider.DNSPacketSnapshotBudget(info, 1<<20)
			require.NoError(t, err)
			snapshot, err := provider.SnapshotDNSPacket(info, n)
			require.NoError(t, err)
			proofFor := func(name string) dnscapture.PacketMessageProof {
				budget, err := provider.DNSMessageProofBudget(snapshot, 1<<20)
				require.NoError(t, err)
				proof, err := provider.SelectDNSMessage(snapshot, dnscapture.PacketMessage{Wire: sharedDNSSelectionWire(t, name), Metadata: &types.DNSMetadata{QueryName: "allowed.test"}}, budget)
				require.NoError(t, err)
				return proof
			}
			good, bad := proofFor("allowed.test"), proofFor("other.test")
			require.NotNil(t, good)
			require.Nil(t, bad, "observer/correlated metadata cannot provide a local wire-name match")
			require.Equal(t, 2, observed, "the observer runs before local rejection")
			for _, owners := range [][]dnscapture.PacketMessageProof{nil, {nil}, {good, nil}, {good, bad}} {
				selected, err := provider.SelectDNSOriginalOwners(snapshot, owners, 1<<20)
				require.NoError(t, err)
				require.Nil(t, selected.ForwardRetained)
			}
			budget, err := provider.DNSOriginalOwnersBudget(snapshot, 2, 1<<20)
			require.NoError(t, err)
			selected, err := provider.SelectDNSOriginalOwners(snapshot, []dnscapture.PacketMessageProof{good, good}, budget)
			require.NoError(t, err)
			require.NotNil(t, selected.ForwardRetained)
			_, err = provider.SelectDNSOriginalOwners(snapshot, []dnscapture.PacketMessageProof{good, good}, budget-1)
			require.ErrorIs(t, err, errDNSSelectionLimit)
			require.NoError(t, selected.ForwardRetained(info, nil, nil, func() { released++ }))
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "different", Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: "other.test", Enabled: true}}))
			require.False(t, seal())
			require.Equal(t, 1, released)
		})
	}
}

func TestSharedDNSLocalNamesUseQuestionsOwnersAndCNAMETargets(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	require.NoError(t, af.UpdateFiltersChecked(nil))
	wire := gopacket.NewSerializeBuffer()
	require.NoError(t, (&layers.DNS{ID: 1, QR: true, Questions: []layers.DNSQuestion{{Name: []byte("question.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}, Answers: []layers.DNSResourceRecord{{Name: []byte("owner.test"), Type: layers.DNSTypeCNAME, Class: layers.DNSClassIN, CNAME: []byte("target.test")}}}).SerializeTo(wire, gopacket.SerializeOptions{FixLengths: true}))
	for _, name := range []string{"question.test", "owner.test", "target.test"} {
		t.Run(name, func(t *testing.T) {
			observed := 0
			provider := NewDNSPacketSelectionProvider(af, []string{name}, func(dnscapture.PacketMessage) { observed++ }, func(capture.PacketInfo, *data.PacketMetadata, func(*pipeline.PacketEnvelope) bool, func()) error {
				return nil
			}, nil)
			snapshot, err := provider.SnapshotDNSPacket(sharedTLSSelectionPacket(t), 1<<20)
			require.NoError(t, err)
			proof, err := provider.SelectDNSMessage(snapshot, dnscapture.PacketMessage{Wire: wire.Bytes()}, 1<<20)
			require.NoError(t, err)
			require.NotNil(t, proof)
			require.Equal(t, 1, observed)
			proof, err = provider.SelectDNSMessage(snapshot, dnscapture.PacketMessage{Wire: wire.Bytes()[:len(wire.Bytes())-1]}, 1<<20)
			require.NoError(t, err)
			require.Nil(t, proof)
			require.Equal(t, 1, observed, "invalid wire cannot enter the observer")
		})
	}
}

func TestSharedDNSProofIdentityBudgetsAndPublisherErrors(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	require.NoError(t, af.UpdateFiltersChecked(nil))
	failure := errors.New("publisher failure")
	publish := func(_ capture.PacketInfo, _ *data.PacketMetadata, _ func(*pipeline.PacketEnvelope) bool, release func()) error {
		release()
		return failure
	}
	provider := NewDNSPacketSelectionProvider(af, []string{"a.test"}, nil, publish, nil)
	other := NewDNSPacketSelectionProvider(af, []string{"a.test"}, nil, publish, nil)
	legacy := NewDNSPacketSelectionProvider(af, nil, nil, publish, nil)
	info := sharedTLSSelectionPacket(t)
	a, err := provider.SnapshotDNSPacket(info, 1<<20)
	require.NoError(t, err)
	b, err := other.SnapshotDNSPacket(info, 1<<20)
	require.NoError(t, err)
	_, err = a.Intersect(b, 1<<20)
	require.ErrorIs(t, err, errDNSSelectionScope)
	_, err = other.SelectDNSMessage(a, dnscapture.PacketMessage{Wire: sharedDNSSelectionWire(t, "a.test")}, 1<<20)
	require.ErrorIs(t, err, errDNSSelectionScope)
	plain, err := legacy.SnapshotDNSPacket(info, 1<<20)
	require.NoError(t, err)
	base, err := packetGroupedBaseBudget(0, 1<<20, dnsGroupedSelectionBytes)
	require.NoError(t, err)
	budget, err := legacy.DNSOriginalOwnersBudget(plain, 0, 1<<20)
	require.NoError(t, err)
	require.Equal(t, base+int(unsafe.Sizeof(DNSPacketSelectionProvider{}))+int(unsafe.Sizeof(dnsSelectionIdentity{}))+len(unfilteredSelection), budget, "empty-policy direct proof is charged even without message owners")
	selected, err := legacy.SelectDNSOriginalOwners(plain, nil, budget)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
	released := 0
	require.ErrorIs(t, selected.ForwardRetained(info, nil, nil, func() { released++ }), failure)
	require.Equal(t, 1, released)
	require.Zero(t, testing.AllocsPerRun(10, func() {
		_, e1 := provider.DNSPacketSnapshotBudget(info, 1<<20)
		_, e2 := provider.DNSMessageProofBudget(a, 1<<20)
		_, e3 := provider.DNSOriginalOwnersBudget(a, 2, 1<<20)
		if e1 != nil || e2 != nil || e3 != nil {
			panic("budget unexpectedly refused")
		}
	}), "native budget preflight retains no auxiliary allocations")
}

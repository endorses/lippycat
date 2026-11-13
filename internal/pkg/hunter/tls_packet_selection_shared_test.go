//go:build hunter || tap || all

package hunter

import (
	"errors"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func sharedTLSSelectionPacket(t *testing.T) capture.PacketInfo {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}}
	tcp := &layers.TCP{SrcPort: 1234, DstPort: 443, ACK: true}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload("test")))
	return capture.PacketInfo{Packet: gopacket.NewPacket(b.Bytes(), layers.LayerTypeIPv4, gopacket.Default)}
}

func TestSharedTLSLocalPredicateConjoinsEveryOriginalOwner(t *testing.T) {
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
			local := tlscapture.NewContentFilter(tlscapture.ContentFilterConfig{SNIPatterns: []string{"allowed.test"}})
			published, released := 0, 0
			var seal func() bool
			provider := NewTLSPacketSelectionProvider(af, local, func(_ capture.PacketInfo, _ *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
				env := &pipeline.PacketEnvelope{}
				if !guard(env) {
					if release != nil {
						release()
					}
					return tlscapture.ErrPacketSelectionRejected
				}
				published++
				seal = func() bool { defer release(); return guard(&pipeline.PacketEnvelope{}) }
				return nil
			}, nil)
			info := sharedTLSSelectionPacket(t)
			budget, err := provider.TLSPacketSnapshotBudget(info, 1<<20)
			require.NoError(t, err)
			snapshot, err := provider.SnapshotTLSPacket(info, budget)
			require.NoError(t, err)
			proofFor := func(name string) tlscapture.PacketMessageProof {
				n, err := provider.TLSMessageProofBudget(snapshot, 1<<20)
				require.NoError(t, err)
				proof, err := provider.SelectTLSMessage(snapshot, tlscapture.PacketMessage{Metadata: &types.TLSMetadata{HandshakeType: "ClientHello", SNI: name}}, n)
				require.NoError(t, err)
				return proof
			}
			good, bad := proofFor("allowed.test"), proofFor("other.test")
			for _, owners := range [][]tlscapture.PacketMessageProof{nil, {nil}, {good, nil}, {good, bad}} {
				selected, err := provider.SelectTLSOriginalOwners(snapshot, owners, 1<<20)
				require.NoError(t, err)
				require.Nil(t, selected.ForwardRetained)
			}
			n, err := provider.TLSOriginalOwnersBudget(snapshot, 2, 1<<20)
			require.NoError(t, err)
			selected, err := provider.SelectTLSOriginalOwners(snapshot, []tlscapture.PacketMessageProof{good, good}, n)
			require.NoError(t, err)
			require.NotNil(t, selected.ForwardRetained)
			_, err = provider.SelectTLSOriginalOwners(snapshot, []tlscapture.PacketMessageProof{good, good}, n-1)
			require.ErrorIs(t, err, errTLSSelectionLimit)
			require.NoError(t, selected.ForwardRetained(info, &data.PacketMetadata{}, nil, func() { released++ }))
			require.Equal(t, 1, published)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "unrelated", Type: management.FilterType_FILTER_TLS_SNI, Pattern: "other.test", Enabled: true}}))
			require.False(t, seal())
			require.Equal(t, 1, released)
		})
	}
}

func TestSharedTLSLocalProofCannotCrossFilterAndLegacyIPRemainsIndependent(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true}}))
	publish := func(_ capture.PacketInfo, _ *data.PacketMetadata, _ func(*pipeline.PacketEnvelope) bool, _ func()) error {
		return nil
	}
	first := NewTLSPacketSelectionProvider(af, tlscapture.NewContentFilter(tlscapture.ContentFilterConfig{SNIPatterns: []string{"a.test"}}), publish, nil)
	second := NewTLSPacketSelectionProvider(af, tlscapture.NewContentFilter(tlscapture.ContentFilterConfig{SNIPatterns: []string{"b.test"}}), publish, nil)
	legacy := NewTLSPacketSelectionProvider(af, nil, publish, nil)
	info := sharedTLSSelectionPacket(t)
	a, err := first.SnapshotTLSPacket(info, 1<<20)
	require.NoError(t, err)
	b, err := second.SnapshotTLSPacket(info, 1<<20)
	require.NoError(t, err)
	_, err = a.Intersect(b, 1<<20)
	require.ErrorIs(t, err, errTLSSelectionScope)
	_, err = second.SelectTLSMessage(a, tlscapture.PacketMessage{}, 1<<20)
	require.ErrorIs(t, err, errTLSSelectionScope)
	unfiltered, err := legacy.SnapshotTLSPacket(info, 1<<20)
	require.NoError(t, err)
	selected, err := legacy.SelectTLSOriginalOwners(unfiltered, []tlscapture.PacketMessageProof{nil}, 1<<20)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
}

func TestSharedTLSPublisherErrorsAndLossUnits(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	require.NoError(t, af.UpdateFiltersChecked(nil))
	failure := errors.New("publisher refused")
	incidents, originals := 0, uint64(0)
	provider := NewTLSPacketSelectionProvider(af, nil, func(_ capture.PacketInfo, _ *data.PacketMetadata, _ func(*pipeline.PacketEnvelope) bool, release func()) error {
		release()
		return failure
	}, func(_ string, n uint64) { incidents++; originals += n })
	info := sharedTLSSelectionPacket(t)
	snapshot, err := provider.SnapshotTLSPacket(info, 1<<20)
	require.NoError(t, err)
	selected, err := provider.SelectTLSOriginalOwners(snapshot, nil, 1<<20)
	require.NoError(t, err)
	releases := 0
	require.ErrorIs(t, selected.ForwardRetained(info, nil, nil, func() { releases++ }), failure)
	require.Equal(t, 1, releases)
	provider.RecordTLSLoss("analysis-only", 0)
	provider.RecordTLSLoss("raw", 2)
	require.Equal(t, 2, incidents)
	require.EqualValues(t, 2, originals)
}

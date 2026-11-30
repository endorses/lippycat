//go:build hunter || all

package capture

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestCapturePolicyEquivalenceUsesEffectiveRestriction(t *testing.T) {
	bpf := func(id, pattern string) *management.Filter {
		return &management.Filter{Id: id, Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: pattern}
	}
	email := &management.Filter{Id: "email", Enabled: true, Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "approval"}
	radius := &management.Filter{Id: "radius", Enabled: true, Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "alice"}
	for _, tt := range []struct {
		name, base, processor string
		before, after         []*management.Filter
		same                  bool
	}{
		{name: "application_only", before: []*management.Filter{email}, same: true},
		{name: "same_ordered_branches", base: "tcp", before: []*management.Filter{bpf("one", "port 25"), bpf("two", "port 587")}, after: []*management.Filter{bpf("renamed", "port 25"), email, bpf("other", "port 587")}, same: true},
		{name: "independent_vlan_branches_reordered", same: true, before: []*management.Filter{bpf("vlan", "vlan and udp"), bpf("tcp", "tcp")}, after: []*management.Filter{bpf("tcp", "tcp"), bpf("vlan", "vlan and udp")}},
		{name: "duplicate_encapsulation_clause", same: true, before: []*management.Filter{bpf("vlan", "vlan and udp"), bpf("tcp", "tcp")}, after: []*management.Filter{bpf("vlan", "vlan and udp"), bpf("duplicate", "vlan and udp"), bpf("tcp", "tcp")}},
		{name: "changed_branch", before: []*management.Filter{bpf("one", "port 25")}, after: []*management.Filter{bpf("one", "port 587")}},
		{name: "removed_branch", before: []*management.Filter{bpf("one", "port 25")}},
		{name: "added_branch", after: []*management.Filter{bpf("one", "port 25")}},
		{name: "radius_preserves_base", base: "tcp", before: []*management.Filter{email}, after: []*management.Filter{email, radius}, same: true},
		{name: "radius_preserves_dynamic", before: []*management.Filter{bpf("one", "port 25")}, after: []*management.Filter{bpf("one", "port 25"), radius}, same: true},
		{name: "radius_preserves_processor_exclusion", processor: "processor:55555", after: []*management.Filter{radius}, same: true},
		{name: "radius_with_unrestricted_capture", after: []*management.Filter{radius}, same: true},
		{name: "radius_identity_only", base: "tcp", before: []*management.Filter{radius}, after: []*management.Filter{{Id: "radius2", Enabled: true, Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "bob"}}, same: true},
		{name: "foreign_target_ignored", after: []*management.Filter{{Id: "bpf", Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: "port 25", TargetHunters: []string{"another"}}}, same: true},
		{name: "disabled_ignored", after: []*management.Filter{{Id: "bpf", Type: management.FilterType_FILTER_BPF, Pattern: "port 25"}}, same: true},
		{name: "local_only_ignored", after: []*management.Filter{{Id: "bpf", Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: "port 25", DistributionScope: management.FilterDistributionScope_FILTER_DISTRIBUTION_SCOPE_LOCAL_ONLY}}, same: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := New(Config{HunterID: "edge", BaseFilter: tt.base, ProcessorAddr: tt.processor, RADIUSPorts: []uint16{1812, 2812}}, context.Background())
			var before []*management.Filter
			for _, f := range tt.before {
				before = append(before, proto.Clone(f).(*management.Filter))
			}
			require.Equal(t, tt.same, m.CapturePolicyEquivalent(tt.before, tt.after))
			require.Equal(t, tt.same, m.CapturePolicyEquivalent(tt.after, tt.before))
			require.Equal(t, before, tt.before, "comparison cannot mutate published filter definitions")
		})
	}
}

func TestCapturePolicyComparisonKeepsIndependentEncapsulationClauses(t *testing.T) {
	// Libpcap's vlan primitive changes the decoding offset of subsequent terms.
	// Display expressions can therefore differ even when the managed clauses are equivalent.
	m := New(Config{HunterID: "edge"}, context.Background())
	vlan := &management.Filter{Id: "vlan", Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: "vlan and udp"}
	tcp := &management.Filter{Id: "tcp", Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: "tcp"}
	left, right := []*management.Filter{vlan, tcp}, []*management.Filter{tcp, vlan}
	packet := make([]byte, 54)
	packet[12], packet[14], packet[17], packet[23], packet[46] = 8, 0x45, 40, 6, 0x50
	ci := gopacket.CaptureInfo{CaptureLength: len(packet), Length: len(packet)}
	compile := func(filters []*management.Filter) *pcap.BPF {
		bpf, err := pcap.NewBPF(layers.LinkTypeEthernet, 65535, m.buildCombinedBPFFilter(filters))
		require.NoError(t, err)
		return bpf
	}
	require.False(t, compile(left).Matches(ci, packet))
	require.True(t, compile(right).Matches(ci, packet))
	require.True(t, m.CapturePolicyEquivalent(left, right))
}

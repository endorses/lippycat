package filtering

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestLocalEffectivePolicyUsesExactCaptureSource(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{SourceID: "tap-a-local", BaseBPF: "udp"})
	bpf, app := &mockBPFUpdater{}, &mockAppFilterUpdater{}
	target.SetBPFUpdater(bpf)
	target.SetApplicationFilter(app)
	desired := []*management.Filter{
		{Id: "global", Type: management.FilterType_FILTER_BPF, Pattern: "port 53", Enabled: true},
		{Id: "local-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.129/24", Enabled: true, TargetHunters: []string{"tap-a-local"}},
		{Id: "local-sip", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true, TargetHunters: []string{"tap-a-local"}},
		{Id: "foreign", Type: management.FilterType_FILTER_BPF, Pattern: "tcp", Enabled: true, TargetHunters: []string{"tap-b-local"}},
		{Id: "disabled", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "invalid-disabled-predicate", Enabled: false},
	}
	count, err := target.ApplyFilterBatch(desired)
	require.NoError(t, err)
	require.EqualValues(t, 5, count)
	require.Equal(t, 3, target.FilterCount())
	require.Len(t, target.GetActiveFilters(), 3)
	require.Contains(t, bpf.LastFilter(), "udp")
	require.Contains(t, bpf.LastFilter(), "port 53")
	require.NotContains(t, bpf.LastFilter(), "net 192.0.2.0/24", "mixed selection must observe SIP outside the IP selector")
	require.NotContains(t, bpf.LastFilter(), "tcp")
	require.NotContains(t, bpf.LastFilter(), "invalid")
	require.Len(t, app.GetFilters(), 2)
	require.Equal(t, "local-sip", app.GetFilters()[1].Id)
	retarget := proto.Clone(desired[2]).(*management.Filter)
	retarget.TargetHunters = []string{"tap-a"}
	_, err = target.ApplyFilter(retarget)
	require.NoError(t, err)
	require.Len(t, app.GetFilters(), 1, "processor identity must not alias its distinct local capture source")
	require.Equal(t, "local-ip", app.GetFilters()[0].Id)
	require.Contains(t, bpf.LastFilter(), "net 192.0.2.0/24", "IP-only selection can narrow capture")
	require.Equal(t, 2, target.FilterCount())
	disabled := proto.Clone(desired[0]).(*management.Filter)
	disabled.Enabled = false
	_, err = target.ApplyFilter(disabled)
	require.NoError(t, err)
	require.Equal(t, 1, target.FilterCount())
	require.NotContains(t, bpf.LastFilter(), "port 53")
	// Desired definitions remain removable after projection makes them inactive.
	count, err = target.RemoveFilter("foreign")
	require.NoError(t, err)
	require.EqualValues(t, 1, count)
}

func TestLocalCandidateValidationPreservesAllEffectiveOutputs(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(map[bool]string{false: "batch", true: "shared_snapshot"}[shared], func(t *testing.T) {
			target := NewLocalTarget(LocalTargetConfig{SourceID: "tap-a-local", BaseBPF: "udp"})
			bpf, app := &mockBPFUpdater{}, &mockAppFilterUpdater{}
			target.SetBPFUpdater(bpf)
			target.SetApplicationFilter(app)
			base := &management.Filter{Id: "shared/capture/existing", Type: management.FilterType_FILTER_BPF, Pattern: "port 53", Enabled: true}
			_, err := target.ApplyFilter(base)
			require.NoError(t, err)
			before := target.GetActiveFilters()
			beforeBPF := bpf.LastFilter()
			bpfCalls, appCalls := bpf.FilterCount(), app.CallCount()
			cases := [][]*management.Filter{
				{{Id: "shared/capture/new", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "not-a-real-IP", Enabled: true, TargetHunters: []string{"tap-a-local"}}},
				{{Id: "shared/capture/new", Type: management.FilterType(999), Pattern: "udp", Enabled: true}},
				{{Id: "shared/capture/duplicate", Type: management.FilterType_FILTER_BPF, Pattern: "tcp", Enabled: true}, {Id: "shared/capture/duplicate", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true}},
			}
			for _, candidate := range cases {
				if shared {
					err = target.ReplaceSharedSnapshot("shared/capture/", candidate)
				} else {
					_, err = target.ApplyFilterBatch(candidate)
				}
				require.Error(t, err)
				after := target.GetActiveFilters()
				require.Len(t, after, len(before))
				require.True(t, proto.Equal(before[0], after[0]))
				require.Equal(t, beforeBPF, bpf.LastFilter())
				require.Equal(t, bpfCalls, bpf.FilterCount())
				require.Equal(t, appCalls, app.CallCount())
				require.Equal(t, 1, target.FilterCount())
			}
		})
	}
}

func TestCentralOnlyLocalSelectorsCannotLeakIntoCaptureProjection(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{SourceID: "tap-local", BaseBPF: "udp", CentralOnlyFilters: true})
	bpf, app := &mockBPFUpdater{}, &mockAppFilterUpdater{}
	target.SetBPFUpdater(bpf)
	target.SetApplicationFilter(app)
	_, err := target.ApplyFilterBatch([]*management.Filter{
		{Id: "central", Type: management.FilterType_FILTER_SIP_URI, Pattern: "sip:alice@example.test", Enabled: true, DistributionScope: management.FilterDistributionScope_FILTER_DISTRIBUTION_SCOPE_LOCAL_ONLY, TargetHunters: []string{"elsewhere"}},
		{Id: "distributed-elsewhere", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.9", Enabled: true, TargetHunters: []string{"elsewhere"}},
	})
	require.NoError(t, err)
	require.Empty(t, app.GetFilters())
	require.Equal(t, 1, bpf.FilterCount(), "first complete publication must initialize even an empty capture projection")
	active := target.GetActiveFilters()
	require.Len(t, active, 1)
	require.Equal(t, "central", active[0].Id)
	require.Equal(t, 1, target.FilterCount())
}

type declaredLocalApp struct{ mockAppFilterUpdater }

func (*declaredLocalApp) SupportsFilterType(kind management.FilterType) bool {
	return kind == management.FilterType_FILTER_DNS_DOMAIN
}
func TestLocalPolicyRespectsInstalledAppCapabilities(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{SourceID: "tap-local"})
	app := &declaredLocalApp{}
	bpf := &mockBPFUpdater{}
	target.SetBPFUpdater(bpf)
	target.SetApplicationFilter(app)
	_, err := target.ApplyFilter(&management.Filter{Id: "dns", Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: "example.test", Enabled: true})
	require.NoError(t, err)
	require.Len(t, app.GetFilters(), 1)
	bpfCalls, appCalls := bpf.FilterCount(), app.CallCount()
	for _, unsupported := range []*management.Filter{
		{Id: "call", Type: management.FilterType_FILTER_CALL_ID, Pattern: "call-id", Enabled: true},
		{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.9", Enabled: true},
	} {
		_, err = target.ApplyFilter(unsupported)
		require.ErrorIs(t, err, ErrLocalFilterCapability)
		require.Equal(t, bpfCalls, bpf.FilterCount())
		require.Equal(t, appCalls, app.CallCount())
		require.Len(t, app.GetFilters(), 1)
		require.Equal(t, "dns", app.GetFilters()[0].Id)
		require.Equal(t, 1, target.FilterCount())
	}
	_, err = target.ApplyFilter(&management.Filter{Id: "bpf", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true})
	require.NoError(t, err, "capture-only BPF does not require application matcher support")
	require.Equal(t, "udp", bpf.LastFilter())
	require.Len(t, app.GetFilters(), 1)
}

func TestLocalKernelOnlyTargetRetainsIPCaptureSupport(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{SourceID: "tap-local"})
	bpf := &mockBPFUpdater{}
	target.SetBPFUpdater(bpf)
	_, err := target.ApplyFilter(&management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.9", Enabled: true})
	require.NoError(t, err)
	require.Contains(t, bpf.LastFilter(), "host 192.0.2.9")
	require.Equal(t, 1, target.FilterCount())
}

func TestLocalDirectPublicationPreflightsBPFBeforeAnyBoundary(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{SourceID: "tap-local"})
	updater := &validatingBPFUpdater{}
	app := &mockAppFilterUpdater{}
	target.SetBPFUpdater(updater)
	target.SetApplicationFilter(app)
	_, err := target.ApplyFilter(&management.Filter{Id: "old", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true})
	require.NoError(t, err)
	before := target.GetActiveFilters()
	bpfCalls, appCalls := updater.FilterCount(), app.CallCount()
	updater.validationErr = ErrFilterInvalid
	_, err = target.ApplyFilter(&management.Filter{Id: "bad", Type: management.FilterType_FILTER_BPF, Pattern: "invalid bpf syntax", Enabled: true})
	require.Error(t, err)
	require.Equal(t, bpfCalls, updater.FilterCount())
	require.Equal(t, appCalls, app.CallCount())
	after := target.GetActiveFilters()
	require.Len(t, after, 1)
	require.True(t, proto.Equal(before[0], after[0]))
}

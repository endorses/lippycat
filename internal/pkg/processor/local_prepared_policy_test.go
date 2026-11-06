//go:build tap || all

package processor

import (
	"errors"
	"net"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	localfilter "github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type localPreparedPolicyProbe struct {
	*hunter.ApplicationFilter
	prepares, legacy int
	fail             error
	closeErr         error
}

func (p *localPreparedPolicyProbe) PrepareFiltersStateChecked(filters []*management.Filter, initialized bool) (sharedfilter.PreparedApplicationPolicy, error) {
	p.prepares++
	if p.fail != nil {
		return nil, p.fail
	}
	token, err := p.ApplicationFilter.PrepareFiltersStateChecked(filters, initialized)
	if err != nil {
		return token, err
	}
	if p.closeErr != nil {
		return &localPreparedCloseProbe{token: token, err: p.closeErr}, nil
	}
	return token, nil
}
func (p *localPreparedPolicyProbe) UpdateFiltersChecked(filters []*management.Filter) error {
	p.legacy++
	return p.ApplicationFilter.UpdateFiltersChecked(filters)
}

func TestTapPreparedApplicationUsesSameRealMatcherAtProcessorPublication(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "prepared-tap", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	local, target, app := localPolicyTestOwners(t, p, hunter.NoFilterPolicyDeny)
	probe := &localPreparedPolicyProbe{ApplicationFilter: app, fail: errors.New("detached construction rejected")}
	target.SetApplicationFilter(probe)
	local.SetApplicationFilter(probe)
	filter := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true, Revision: 1}
	runtime := p.eventRuntime
	_, err = target.ApplyFilter(filter)
	require.ErrorIs(t, err, probe.fail)
	require.False(t, app.IsPolicyInitialized())
	require.False(t, target.IsPolicyInitialized())
	require.False(t, local.IsStarted())
	require.Same(t, runtime, p.eventRuntime, "preparation failure cannot reset analysis before the source boundary")
	require.Zero(t, probe.legacy)
	probe.fail = nil
	_, err = target.ApplyFilter(filter)
	require.NoError(t, err)
	require.True(t, app.IsPolicyInitialized())
	require.True(t, target.IsPolicyInitialized())
	require.Equal(t, 2, probe.prepares)
	require.Zero(t, probe.legacy, "coordinator must commit the prepared matcher without rebuilding")
	runtime = p.eventRuntime
	renewed := proto.Clone(filter).(*management.Filter)
	renewed.Revision = 2
	renewed.Description = "metadata renewal"
	_, err = target.ApplyFilter(renewed)
	require.NoError(t, err)
	require.Equal(t, 3, probe.prepares)
	require.Zero(t, probe.legacy)
	require.Same(t, runtime, p.eventRuntime, "metadata consumes its prepared candidate without a capture/analysis boundary")
	require.Equal(t, uint64(2), target.GetActiveFilters()[0].Revision)
}

func TestTapPreparationFailureRetainsExistingStoreFirstOutcome(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "prepared-store-first", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	local, target, app := localPolicyTestOwners(t, p, hunter.NoFilterPolicyDeny)
	probe := &localPreparedPolicyProbe{ApplicationFilter: app, fail: errors.New("detached construction rejected")}
	target.SetApplicationFilter(probe)
	require.NoError(t, p.filterManager.Initialize())
	filter := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}
	_, err = p.updateManagedFilter(filter)
	require.ErrorIs(t, err, ErrFilterReconciliation)
	require.Equal(t, securestore.Committed, securestore.OutcomeOf(err), "desired-store commitment still precedes target installation")
	require.Len(t, p.filterManager.GetAll(), 1)
	require.False(t, app.IsPolicyInitialized())
	require.False(t, target.IsPolicyInitialized())
	require.False(t, local.IsStarted())
	require.True(t, p.filterProcessingBlocked())
	require.Zero(t, probe.legacy)
}

type localPreparedRetryCoordinator struct {
	target *localfilter.LocalTarget
	after  error
	calls  int
}

func (c *localPreparedRetryCoordinator) ReconcileLocalFilterChange(localfilter.LocalFilterChange) error {
	return errors.New("unprepared boundary used")
}
func (c *localPreparedRetryCoordinator) ReconcilePreparedLocalFilterChange(change localfilter.LocalFilterChange, token sharedfilter.PreparedApplicationPolicy) error {
	c.calls++
	if err := c.target.ApplyPreparedApplicationPolicy(change.Next, token); err != nil {
		return err
	}
	return c.after
}

func TestTapPublishedPendingBlocksAdmissionAndRetryPreservesNewLifetime(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "pending-tap", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	_, target, app := localPolicyTestOwners(t, p, hunter.NoFilterPolicyDeny)
	coordinator := &localPreparedRetryCoordinator{target: target}
	target.SetCoordinator(coordinator)
	first := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true, Revision: 1}
	_, err = target.ApplyFilter(first)
	require.NoError(t, err)
	changed := proto.Clone(first).(*management.Filter)
	changed.Pattern = "192.0.2.2"
	changed.Revision = 2
	coordinator.after = errors.New("source continuation failed after application publication")
	_, err = target.ApplyFilter(changed)
	require.True(t, sharedfilter.IsPolicyPublished(err))
	require.True(t, target.PolicyPublicationPending())
	require.True(t, p.filterProcessingBlocked())
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP("192.0.2.2"), DstIP: net.ParseIP("198.51.100.1")}
	udp := &layers.UDP{SrcPort: 5000, DstPort: 5001}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload("diagnostic selection")))
	matched, _, proof := app.MatchPacketWithSelectionProof(gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeIPv4, gopacket.Default))
	require.True(t, matched, "diagnostic matcher state records the already-published candidate while ingress is fenced")
	coordinator.after = nil
	before := coordinator.calls
	_, err = target.ApplyFilter(changed)
	require.NoError(t, err)
	require.Equal(t, before+1, coordinator.calls)
	require.False(t, target.PolicyPublicationPending())
	require.False(t, p.filterProcessingBlocked())
	current, _ := app.CurrentSelection(proof)
	require.True(t, current, "reconciliation must not remint the already-published predicate lifetime")
}

type localPreparedCloseProbe struct {
	token sharedfilter.PreparedApplicationPolicy
	err   error
}

func (p *localPreparedCloseProbe) Commit() error { return p.token.Commit() }
func (p *localPreparedCloseProbe) Close() error  { return errors.Join(p.token.Close(), p.err) }
func (p *localPreparedCloseProbe) ValidateBaseline() error {
	if b, ok := p.token.(sharedfilter.PreparedApplicationPolicyBaseline); ok {
		return b.ValidateBaseline()
	}
	return nil
}
func TestTapPublishedOutcomeSurvivesManagedDurableWrapper(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "published-tap-store", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	_, target, app := localPolicyTestOwners(t, p, hunter.NoFilterPolicyDeny)
	cleanup := errors.New("private-synthetic-cleanup-detail")
	probe := &localPreparedPolicyProbe{ApplicationFilter: app, closeErr: cleanup}
	target.SetApplicationFilter(probe)
	require.NoError(t, p.filterManager.Initialize())
	_, err = p.updateManagedFilter(&management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true})
	require.ErrorIs(t, err, cleanup)
	require.True(t, sharedfilter.IsPolicyPublished(err))
	require.Equal(t, securestore.Committed, securestore.OutcomeOf(err))
	require.True(t, target.IsPolicyInitialized())
	require.True(t, app.IsPolicyInitialized())
	require.True(t, target.PolicyPublicationPending())
	require.True(t, p.filterProcessingBlocked())
	require.Len(t, target.GetActiveFilters(), 1)
	require.Len(t, p.filterManager.GetAll(), 1)
	require.NotContains(t, filterMutationStatus(err).Error(), cleanup.Error())
}

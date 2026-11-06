package filtering

import (
	"errors"
	"sync"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingLocalFilterCoordinator struct {
	mu       sync.Mutex
	changes  []LocalFilterChange
	metadata []LocalFilterPolicy
	err      error
}

func (c *recordingLocalFilterCoordinator) ReconcileLocalFilterChange(change LocalFilterChange) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.changes = append(c.changes, change)
	return c.err
}

func (c *recordingLocalFilterCoordinator) PublishLocalFilterMetadata(policy LocalFilterPolicy) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.metadata = append(c.metadata, policy)
	return c.err
}

func (c *recordingLocalFilterCoordinator) Changes() []LocalFilterChange {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]LocalFilterChange(nil), c.changes...)
}

// mockBPFUpdater records BPF filter updates for testing.
type mockBPFUpdater struct {
	mu      sync.Mutex
	filters []string
	err     error
}

func (m *mockBPFUpdater) SetBPFFilter(filter string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.filters = append(m.filters, filter)
	return nil
}

func (m *mockBPFUpdater) LastFilter() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.filters) == 0 {
		return ""
	}
	return m.filters[len(m.filters)-1]
}

func (m *mockBPFUpdater) FilterCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.filters)
}

// mockAppFilterUpdater records application filter updates for testing.
type mockAppFilterUpdater struct {
	mu      sync.Mutex
	filters []*management.Filter
	calls   int
}

func (m *mockAppFilterUpdater) UpdateFilters(filters []*management.Filter) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.filters = filters
	m.calls++
}

func (m *mockAppFilterUpdater) UpdateFiltersChecked(filters []*management.Filter) error {
	m.UpdateFilters(filters)
	return nil
}

func (m *mockAppFilterUpdater) GetFilters() []*management.Filter {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.filters
}

func (m *mockAppFilterUpdater) CallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

func TestNewLocalTarget(t *testing.T) {
	t.Run("default config", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})

		assert.NotNil(t, target)
		assert.Empty(t, target.GetActiveFilters())
		assert.Equal(t, 0, target.FilterCount())
		assert.Equal(t, "", target.GetBaseBPF())
	})

	t.Run("with base BPF", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{
			BaseBPF: "port 5060",
		})

		assert.Equal(t, "port 5060", target.GetBaseBPF())
	})
}

func TestLocalTarget_ApplyFilter(t *testing.T) {
	t.Run("nil filter", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})

		count, err := target.ApplyFilter(nil)

		assert.NoError(t, err)
		assert.Equal(t, uint32(0), count)
		assert.Equal(t, 0, target.FilterCount())
	})

	t.Run("empty ID", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})

		count, err := target.ApplyFilter(&management.Filter{
			Id:      "",
			Pattern: "test",
		})

		assert.NoError(t, err)
		assert.Equal(t, uint32(0), count)
	})

	t.Run("BPF filter", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		bpfUpdater := &mockBPFUpdater{}
		target.SetBPFUpdater(bpfUpdater)

		count, err := target.ApplyFilter(&management.Filter{
			Id:      "test-1",
			Type:    management.FilterType_FILTER_BPF,
			Pattern: "port 5060",
			Enabled: true,
		})

		assert.NoError(t, err)
		assert.Equal(t, uint32(1), count)
		assert.Equal(t, 1, target.FilterCount())
		assert.Equal(t, "port 5060", bpfUpdater.LastFilter())
	})

	t.Run("IP address filter", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		bpfUpdater := &mockBPFUpdater{}
		target.SetBPFUpdater(bpfUpdater)

		count, err := target.ApplyFilter(&management.Filter{
			Id:      "ip-1",
			Type:    management.FilterType_FILTER_IP_ADDRESS,
			Pattern: "192.168.1.100",
			Enabled: true,
		})

		assert.NoError(t, err)
		assert.Equal(t, uint32(1), count)
		assert.Equal(t, "host 192.168.1.100", bpfUpdater.LastFilter())
	})

	t.Run("CIDR filter", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		bpfUpdater := &mockBPFUpdater{}
		target.SetBPFUpdater(bpfUpdater)

		count, err := target.ApplyFilter(&management.Filter{
			Id:      "net-1",
			Type:    management.FilterType_FILTER_IP_ADDRESS,
			Pattern: "10.0.0.0/8",
			Enabled: true,
		})

		assert.NoError(t, err)
		assert.Equal(t, uint32(1), count)
		assert.Equal(t, "net 10.0.0.0/8", bpfUpdater.LastFilter())
	})

	t.Run("SIP user filter with app filter", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		appFilter := &mockAppFilterUpdater{}
		target.SetApplicationFilter(appFilter)

		count, err := target.ApplyFilter(&management.Filter{
			Id:      "sip-1",
			Type:    management.FilterType_FILTER_SIP_USER,
			Pattern: "alice",
			Enabled: true,
		})

		assert.NoError(t, err)
		assert.Equal(t, uint32(1), count)

		filters := appFilter.GetFilters()
		require.Len(t, filters, 1)
		assert.Equal(t, "alice", filters[0].Pattern)
	})

	t.Run("update existing filter", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		bpfUpdater := &mockBPFUpdater{}
		target.SetBPFUpdater(bpfUpdater)

		// Add filter
		_, err := target.ApplyFilter(&management.Filter{
			Id:      "test-1",
			Type:    management.FilterType_FILTER_BPF,
			Pattern: "port 5060",
			Enabled: true,
		})
		require.NoError(t, err)

		// Update filter
		count, err := target.ApplyFilter(&management.Filter{
			Id:      "test-1",
			Type:    management.FilterType_FILTER_BPF,
			Pattern: "port 5061",
			Enabled: true,
		})

		assert.NoError(t, err)
		assert.Equal(t, uint32(1), count)
		assert.Equal(t, 1, target.FilterCount())
		assert.Equal(t, "port 5061", bpfUpdater.LastFilter())
	})

	t.Run("disabled filter not applied", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		bpfUpdater := &mockBPFUpdater{}
		target.SetBPFUpdater(bpfUpdater)

		count, err := target.ApplyFilter(&management.Filter{
			Id:      "test-1",
			Type:    management.FilterType_FILTER_BPF,
			Pattern: "port 5060",
			Enabled: false, // Disabled
		})

		assert.NoError(t, err)
		assert.Equal(t, uint32(1), count)
		// Disabled definitions remain configured, but are not effective policy.
		assert.Zero(t, target.FilterCount())
		assert.Empty(t, target.GetActiveFilters())
	})
}

func TestLocalTarget_ApplicationFilterChangesDoNotReapplyUnchangedBPF(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{BaseBPF: "port 5060"})
	bpfUpdater := &mockBPFUpdater{}
	appFilter := &mockAppFilterUpdater{}
	target.SetBPFUpdater(bpfUpdater)
	target.SetApplicationFilter(appFilter)

	_, err := target.ApplyFilter(&management.Filter{
		Id: "phone-1", Type: management.FilterType_FILTER_PHONE_NUMBER,
		Pattern: "12025550123", Enabled: true,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, bpfUpdater.FilterCount())

	_, err = target.ApplyFilter(&management.Filter{
		Id: "phone-2", Type: management.FilterType_FILTER_PHONE_NUMBER,
		Pattern: "12025550124", Enabled: true,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, bpfUpdater.FilterCount(), "unchanged BPF must not be reapplied")
	assert.Equal(t, 2, appFilter.CallCount())
}

func TestLocalTarget_GenuineBPFChangeIsApplied(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{BaseBPF: "port 5060"})
	target.SetApplicationFilter(&mockAppFilterUpdater{})
	bpfUpdater := &mockBPFUpdater{}
	target.SetBPFUpdater(bpfUpdater)

	_, err := target.ApplyFilter(&management.Filter{
		Id: "phone-1", Type: management.FilterType_FILTER_PHONE_NUMBER,
		Pattern: "12025550123", Enabled: true,
	})
	require.NoError(t, err)

	_, err = target.ApplyFilter(&management.Filter{
		Id: "host-1", Type: management.FilterType_FILTER_IP_ADDRESS,
		Pattern: "192.0.2.10", Enabled: true,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, bpfUpdater.FilterCount())
	assert.Equal(t, "(port 5060) and (host 192.0.2.10)", bpfUpdater.LastFilter())
}

func TestLocalTarget_CoordinatorCommitsOnlyAfterSuccessfulBoundary(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{BaseBPF: "udp"})
	coordinator := &recordingLocalFilterCoordinator{}
	target.SetCoordinator(coordinator)

	filter := &management.Filter{Id: "host-1", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true}
	count, err := target.ApplyFilter(filter)
	require.NoError(t, err)
	require.Equal(t, uint32(1), count)
	require.Equal(t, 1, target.FilterCount())

	changes := coordinator.Changes()
	require.Len(t, changes, 1)
	assert.Equal(t, "udp", changes[0].Previous.BPFExpression)
	assert.Equal(t, "(udp) and (host 192.0.2.10)", changes[0].Next.BPFExpression)

	// Neither caller nor coordinator-owned protobuf pointers alias committed state.
	filter.Pattern = "203.0.113.1"
	changes[0].Next.Filters[0].Pattern = "198.51.100.1"
	assert.Equal(t, "192.0.2.10", target.GetActiveFilters()[0].Pattern)

	coordinator.err = errors.New("boundary failed")
	_, err = target.ApplyFilter(&management.Filter{Id: "host-1", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.20", Enabled: true})
	require.ErrorContains(t, err, "failed to apply filter")
	require.NotContains(t, err.Error(), "boundary failed")
	assert.Equal(t, "192.0.2.10", target.GetActiveFilters()[0].Pattern, "failed boundary must not commit its candidate")
}

func TestLocalTarget_EffectiveNoOpSkipsCoordinatorButCommitsMetadata(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{})
	target.SetApplicationFilter(&mockAppFilterUpdater{})
	coordinator := &recordingLocalFilterCoordinator{}
	target.SetCoordinator(coordinator)

	_, err := target.ApplyFilter(&management.Filter{Id: "sip-1", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Description: "old", Enabled: true})
	require.NoError(t, err)
	require.Len(t, coordinator.Changes(), 1)

	_, err = target.ApplyFilter(&management.Filter{Id: "sip-1", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Description: "new", Enabled: true})
	require.NoError(t, err)
	assert.Len(t, coordinator.Changes(), 1, "metadata-only update must not create a capture/session boundary")
	assert.Equal(t, "new", target.GetActiveFilters()[0].Description)
}

func TestLocalTarget_FailedDefaultReconciliationDoesNotCommit(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{})
	bpfUpdater := &mockBPFUpdater{err: errors.New("pcap failure")}
	target.SetBPFUpdater(bpfUpdater)

	_, err := target.ApplyFilter(&management.Filter{Id: "bpf-1", Type: management.FilterType_FILTER_BPF, Pattern: "port 53", Enabled: true})
	require.ErrorContains(t, err, "failed to apply filter")
	require.NotContains(t, err.Error(), "pcap failure")
	assert.Empty(t, target.GetActiveFilters())
	assert.Zero(t, target.FilterCount())
}

func TestLocalTarget_RemoveCoordinatorFailureRetainsFilter(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{})
	target.SetApplicationFilter(&mockAppFilterUpdater{})
	coordinator := &recordingLocalFilterCoordinator{}
	target.SetCoordinator(coordinator)
	_, err := target.ApplyFilter(&management.Filter{Id: "sip-1", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true})
	require.NoError(t, err)

	coordinator.err = errors.New("retire failed")
	_, err = target.RemoveFilter("sip-1")
	require.ErrorContains(t, err, "failed to reapply filters after removal")
	require.NotContains(t, err.Error(), "retire failed")
	assert.Equal(t, 1, target.FilterCount())
}

func TestLocalTarget_RemoveFilter(t *testing.T) {
	t.Run("empty ID", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})

		count, err := target.RemoveFilter("")

		assert.NoError(t, err)
		assert.Equal(t, uint32(0), count)
	})

	t.Run("non-existent filter", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})

		count, err := target.RemoveFilter("non-existent")

		assert.NoError(t, err)
		assert.Equal(t, uint32(0), count)
	})

	t.Run("remove existing filter", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		bpfUpdater := &mockBPFUpdater{}
		target.SetBPFUpdater(bpfUpdater)

		// Add filter
		_, err := target.ApplyFilter(&management.Filter{
			Id:      "test-1",
			Type:    management.FilterType_FILTER_BPF,
			Pattern: "port 5060",
			Enabled: true,
		})
		require.NoError(t, err)

		// Remove filter
		count, err := target.RemoveFilter("test-1")

		assert.NoError(t, err)
		assert.Equal(t, uint32(1), count)
		assert.Equal(t, 0, target.FilterCount())
	})
}

func TestLocalTarget_GetActiveFilters(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{})

	// Add multiple filters
	_, _ = target.ApplyFilter(&management.Filter{
		Id:      "f1",
		Type:    management.FilterType_FILTER_BPF,
		Pattern: "port 5060",
		Enabled: true,
	})
	_, _ = target.ApplyFilter(&management.Filter{
		Id:      "f2",
		Type:    management.FilterType_FILTER_IP_ADDRESS,
		Pattern: "192.168.1.1",
		Enabled: true,
	})

	filters := target.GetActiveFilters()

	assert.Len(t, filters, 2)

	// Check that filters are present (order may vary due to map)
	ids := make(map[string]bool)
	for _, f := range filters {
		ids[f.Id] = true
	}
	assert.True(t, ids["f1"])
	assert.True(t, ids["f2"])
}

func TestLocalTarget_SupportsFilterType(t *testing.T) {
	t.Run("without app filter", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})

		// BPF-convertible types are always supported
		assert.True(t, target.SupportsFilterType(management.FilterType_FILTER_BPF))
		assert.True(t, target.SupportsFilterType(management.FilterType_FILTER_IP_ADDRESS))

		// VoIP types require app filter
		assert.False(t, target.SupportsFilterType(management.FilterType_FILTER_SIP_USER))
		assert.False(t, target.SupportsFilterType(management.FilterType_FILTER_PHONE_NUMBER))
		assert.False(t, target.SupportsFilterType(management.FilterType_FILTER_CALL_ID))
		assert.False(t, target.SupportsFilterType(management.FilterType_FILTER_CODEC))
	})

	t.Run("with app filter", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		target.SetApplicationFilter(&mockAppFilterUpdater{})

		// All filter types supported
		assert.True(t, target.SupportsFilterType(management.FilterType_FILTER_BPF))
		assert.True(t, target.SupportsFilterType(management.FilterType_FILTER_IP_ADDRESS))
		assert.True(t, target.SupportsFilterType(management.FilterType_FILTER_SIP_USER))
		assert.True(t, target.SupportsFilterType(management.FilterType_FILTER_PHONE_NUMBER))
		assert.True(t, target.SupportsFilterType(management.FilterType_FILTER_CALL_ID))
		assert.True(t, target.SupportsFilterType(management.FilterType_FILTER_CODEC))
	})
}

func TestLocalTarget_BPFGeneration(t *testing.T) {
	t.Run("single BPF filter", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		bpfUpdater := &mockBPFUpdater{}
		target.SetBPFUpdater(bpfUpdater)

		_, _ = target.ApplyFilter(&management.Filter{
			Id:      "f1",
			Type:    management.FilterType_FILTER_BPF,
			Pattern: "port 5060",
			Enabled: true,
		})

		assert.Equal(t, "port 5060", bpfUpdater.LastFilter())
	})

	t.Run("multiple BPF filters combined with OR", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		bpfUpdater := &mockBPFUpdater{}
		target.SetBPFUpdater(bpfUpdater)

		_, _ = target.ApplyFilter(&management.Filter{
			Id:      "f1",
			Type:    management.FilterType_FILTER_BPF,
			Pattern: "port 5060",
			Enabled: true,
		})
		_, _ = target.ApplyFilter(&management.Filter{
			Id:      "f2",
			Type:    management.FilterType_FILTER_BPF,
			Pattern: "port 5061",
			Enabled: true,
		})

		lastFilter := bpfUpdater.LastFilter()
		// Order may vary, but both should be present
		assert.Contains(t, lastFilter, "port 5060")
		assert.Contains(t, lastFilter, "port 5061")
		assert.Contains(t, lastFilter, " or ")
	})

	t.Run("base BPF combined with filter using AND", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{
			BaseBPF: "udp",
		})
		bpfUpdater := &mockBPFUpdater{}
		target.SetBPFUpdater(bpfUpdater)

		_, _ = target.ApplyFilter(&management.Filter{
			Id:      "f1",
			Type:    management.FilterType_FILTER_BPF,
			Pattern: "port 5060",
			Enabled: true,
		})

		assert.Equal(t, "(udp) and (port 5060)", bpfUpdater.LastFilter())
	})

	t.Run("mixed BPF and IP address filters", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		bpfUpdater := &mockBPFUpdater{}
		target.SetBPFUpdater(bpfUpdater)

		_, _ = target.ApplyFilter(&management.Filter{
			Id:      "f1",
			Type:    management.FilterType_FILTER_BPF,
			Pattern: "port 5060",
			Enabled: true,
		})
		_, _ = target.ApplyFilter(&management.Filter{
			Id:      "f2",
			Type:    management.FilterType_FILTER_IP_ADDRESS,
			Pattern: "192.168.1.100",
			Enabled: true,
		})

		lastFilter := bpfUpdater.LastFilter()
		assert.Contains(t, lastFilter, "port 5060")
		assert.Contains(t, lastFilter, "host 192.168.1.100")
		assert.Contains(t, lastFilter, " or ")
	})

	t.Run("invalid IP address rejected", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		bpfUpdater := &mockBPFUpdater{}
		target.SetBPFUpdater(bpfUpdater)

		_, err := target.ApplyFilter(&management.Filter{
			Id:      "f1",
			Type:    management.FilterType_FILTER_IP_ADDRESS,
			Pattern: "not-an-ip",
			Enabled: true,
		})

		// Invalid input cannot broaden capture by becoming an empty expression.
		require.ErrorIs(t, err, ErrFilterInvalid)
		assert.Zero(t, target.FilterCount())
		assert.Zero(t, bpfUpdater.FilterCount())
	})

	t.Run("invalid CIDR rejected", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		bpfUpdater := &mockBPFUpdater{}
		target.SetBPFUpdater(bpfUpdater)

		_, err := target.ApplyFilter(&management.Filter{
			Id:      "f1",
			Type:    management.FilterType_FILTER_IP_ADDRESS,
			Pattern: "192.168.1.0/33", // Invalid CIDR
			Enabled: true,
		})

		require.ErrorIs(t, err, ErrFilterInvalid)
		assert.Zero(t, target.FilterCount())
		assert.Zero(t, bpfUpdater.FilterCount())
	})
}

func TestLocalTarget_SetBaseBPF(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{
		BaseBPF: "udp",
	})
	bpfUpdater := &mockBPFUpdater{}
	target.SetBPFUpdater(bpfUpdater)

	// Add a filter first
	_, _ = target.ApplyFilter(&management.Filter{
		Id:      "f1",
		Type:    management.FilterType_FILTER_BPF,
		Pattern: "port 5060",
		Enabled: true,
	})

	initialFilter := bpfUpdater.LastFilter()
	assert.Contains(t, initialFilter, "udp")

	// Update base BPF
	err := target.SetBaseBPF("tcp")

	assert.NoError(t, err)
	assert.Equal(t, "tcp", target.GetBaseBPF())

	newFilter := bpfUpdater.LastFilter()
	assert.Contains(t, newFilter, "tcp")
	assert.NotContains(t, newFilter, "udp")
}

func TestLocalTarget_FilterRouting(t *testing.T) {
	t.Run("BPF filters go to BPF updater only", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		bpfUpdater := &mockBPFUpdater{}
		appFilter := &mockAppFilterUpdater{}
		target.SetBPFUpdater(bpfUpdater)
		target.SetApplicationFilter(appFilter)

		_, _ = target.ApplyFilter(&management.Filter{
			Id:      "f1",
			Type:    management.FilterType_FILTER_BPF,
			Pattern: "port 5060",
			Enabled: true,
		})

		// BPF filter should be applied
		assert.Equal(t, "port 5060", bpfUpdater.LastFilter())

		// App filter should receive empty list (BPF filters not routed there)
		filters := appFilter.GetFilters()
		assert.Empty(t, filters)
	})

	t.Run("SIP user filters go to app filter only", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		bpfUpdater := &mockBPFUpdater{}
		appFilter := &mockAppFilterUpdater{}
		target.SetBPFUpdater(bpfUpdater)
		target.SetApplicationFilter(appFilter)

		_, _ = target.ApplyFilter(&management.Filter{
			Id:      "f1",
			Type:    management.FilterType_FILTER_SIP_USER,
			Pattern: "alice",
			Enabled: true,
		})

		// App filter should receive the SIP user filter
		filters := appFilter.GetFilters()
		require.Len(t, filters, 1)
		assert.Equal(t, "alice", filters[0].Pattern)
	})

	t.Run("mixed filters routed correctly", func(t *testing.T) {
		target := NewLocalTarget(LocalTargetConfig{})
		bpfUpdater := &mockBPFUpdater{}
		appFilter := &mockAppFilterUpdater{}
		target.SetBPFUpdater(bpfUpdater)
		target.SetApplicationFilter(appFilter)

		// Add BPF filter
		_, _ = target.ApplyFilter(&management.Filter{
			Id:      "bpf-1",
			Type:    management.FilterType_FILTER_BPF,
			Pattern: "port 5060",
			Enabled: true,
		})

		// Add SIP user filter
		_, _ = target.ApplyFilter(&management.Filter{
			Id:      "sip-1",
			Type:    management.FilterType_FILTER_SIP_USER,
			Pattern: "alice",
			Enabled: true,
		})

		// Add IP filter
		_, _ = target.ApplyFilter(&management.Filter{
			Id:      "ip-1",
			Type:    management.FilterType_FILTER_IP_ADDRESS,
			Pattern: "192.168.1.1",
			Enabled: true,
		})

		// BPF updater should have combined BPF + IP
		lastBPF := bpfUpdater.LastFilter()
		assert.Contains(t, lastBPF, "port 5060")
		assert.Contains(t, lastBPF, "host 192.168.1.1")

		// IP remains direct userspace selection authority as well as a
		// capture restriction; SIP and IP IDs are both available for attribution.
		filters := appFilter.GetFilters()
		require.Len(t, filters, 2)
		assert.Equal(t, management.FilterType_FILTER_IP_ADDRESS, filters[0].Type)
		assert.Equal(t, "alice", filters[1].Pattern)
		assert.Equal(t, management.FilterType_FILTER_SIP_USER, filters[1].Type)
	})
}

func TestLocalTarget_Concurrency(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{})
	bpfUpdater := &mockBPFUpdater{}
	appFilter := &mockAppFilterUpdater{}
	target.SetBPFUpdater(bpfUpdater)
	target.SetApplicationFilter(appFilter)

	var wg sync.WaitGroup
	const numGoroutines = 10
	const numOperations = 100

	// Concurrent filter additions
	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for j := 0; j < numOperations; j++ {
				id := "f-" + string(rune('A'+gid)) + "-" + string(rune('0'+j%10))
				_, _ = target.ApplyFilter(&management.Filter{
					Id:      id,
					Type:    management.FilterType_FILTER_BPF,
					Pattern: "port 5060",
					Enabled: true,
				})
			}
		}(i)
	}

	// Concurrent filter reads
	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < numOperations; j++ {
				_ = target.GetActiveFilters()
				_ = target.FilterCount()
				_ = target.GetBaseBPF()
			}
		}()
	}

	wg.Wait()

	// Should not panic or have race conditions
	assert.True(t, target.FilterCount() > 0)
}

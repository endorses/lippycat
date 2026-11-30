//go:build hunter || all

package capture

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	capturepkg "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRADIUSRestartBoundaryWaitsForOldCapture(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := New(Config{BufferSize: 8, SIPBufferSize: 3, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&startupTestInterface{path: startupCapturePath(t, 0)}}
	}}, ctx)
	oldDone := make(chan struct{})
	m.captureDone = oldDone
	var lastOldPacket time.Time
	m.captureCancel = func() {
		assert.Equal(t, oldDone, m.captureDone, "new capture must not start before old readers stop")
		assert.True(t, m.CaptureBoundary().IsZero(), "boundary must include old-reader drain")
		lastOldPacket = time.Now()
		close(oldDone)
	}
	require.NoError(t, m.Restart(nil))
	defer m.Stop()
	buffer := m.packetBuffer
	require.Equal(t, 3, buffer.SIPCap())
	require.True(t, m.CaptureBoundary().After(lastOldPacket))
	require.NotEqual(t, oldDone, m.captureDone)
	require.Same(t, buffer, m.packetBuffer, "capture restart must retain the shared packet buffer")
	select {
	case <-m.captureDone:
	case <-time.After(time.Second):
		t.Fatal("replacement capture did not stop at EOF")
	}
}

func TestStopClosesPacketBufferAfterCaptureStops(t *testing.T) {
	m := New(Config{BufferSize: 8, SIPBufferSize: 3}, context.Background())
	buffer, err := capturepkg.NewPacketBufferWithConfig(context.Background(), capturepkg.PacketBufferConfig{
		RegularCapacity: 8,
		SIPCapacity:     3,
	})
	require.NoError(t, err)
	m.packetBuffer = buffer
	m.captureDone = make(chan struct{})
	close(m.captureDone)

	m.Stop()

	require.True(t, buffer.IsClosed())
}

func TestStartRejectsNegativeSIPBufferBeforeCapture(t *testing.T) {
	m := New(Config{Interfaces: []string{"eth0"}, BufferSize: 8, SIPBufferSize: -1}, context.Background())

	err := m.Start(nil)

	require.ErrorContains(t, err, "sip_buffer_size")
	require.Nil(t, m.packetBuffer)
	require.Nil(t, m.captureCtx)
	require.Nil(t, m.captureCancel)
}

func TestRADIUSRestartTimeoutDoesNotOpenNewCapture(t *testing.T) {
	m := New(Config{BufferSize: 8}, context.Background())
	oldDone := make(chan struct{})
	m.captureDone = oldDone
	cancelled := false
	m.captureCancel = func() { cancelled = true }
	require.ErrorContains(t, m.Restart(nil), "timeout waiting for old capture to stop")
	require.True(t, cancelled)
	require.Equal(t, oldDone, m.captureDone)
	require.Nil(t, m.packetBuffer, "failed restart must not open a new generation")
	require.True(t, m.CaptureBoundary().IsZero())
	close(oldDone)
}

func TestExtractPortFromAddr(t *testing.T) {
	tests := []struct {
		name     string
		addr     string
		expected string
	}{
		{
			name:     "standard port",
			addr:     "processor.example.com:55555",
			expected: "55555",
		},
		{
			name:     "custom port",
			addr:     "10.0.0.5:8443",
			expected: "8443",
		},
		{
			name:     "IPv4 with port",
			addr:     "192.168.1.100:9090",
			expected: "9090",
		},
		{
			name:     "IPv6 with port",
			addr:     "[::1]:55555",
			expected: "55555",
		},
		{
			name:     "IPv6 full address with port",
			addr:     "[2001:db8::1]:8080",
			expected: "8080",
		},
		{
			name:     "empty address",
			addr:     "",
			expected: "",
		},
		{
			name:     "no port",
			addr:     "processor.example.com",
			expected: "",
		},
		{
			name:     "invalid format",
			addr:     "not:a:valid:address:format",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := bpfutil.ExtractPortFromAddr(tt.addr)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestBuildProcessorPortExclusionFilter(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name          string
		processorAddr string
		expected      string
	}{
		{
			name:          "standard port",
			processorAddr: "processor.example.com:55555",
			expected:      "not port 55555",
		},
		{
			name:          "custom port",
			processorAddr: "10.0.0.5:8443",
			expected:      "not port 8443",
		},
		{
			name:          "IPv6 with port",
			processorAddr: "[::1]:9090",
			expected:      "not port 9090",
		},
		{
			name:          "empty address",
			processorAddr: "",
			expected:      "",
		},
		{
			name:          "no port",
			processorAddr: "processor.example.com",
			expected:      "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := New(Config{
				Interfaces:    []string{"eth0"},
				ProcessorAddr: tt.processorAddr,
			}, ctx)

			result := m.buildProcessorPortExclusionFilter()
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestBuildCombinedBPFFilter(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name           string
		baseFilter     string
		processorAddr  string
		dynamicFilters []*management.Filter
		expected       string
	}{
		{
			name:           "no filters at all",
			baseFilter:     "",
			processorAddr:  "",
			dynamicFilters: nil,
			expected:       "",
		},
		{
			name:           "only processor port exclusion",
			baseFilter:     "",
			processorAddr:  "processor:55555",
			dynamicFilters: nil,
			expected:       "not port 55555",
		},
		{
			name:           "only base filter",
			baseFilter:     "not port 22",
			processorAddr:  "",
			dynamicFilters: nil,
			expected:       "not port 22",
		},
		{
			name:           "base filter and processor exclusion",
			baseFilter:     "not port 22",
			processorAddr:  "processor:55555",
			dynamicFilters: nil,
			expected:       "(not port 22) and (not port 55555)",
		},
		{
			name:          "dynamic filter only",
			baseFilter:    "",
			processorAddr: "",
			dynamicFilters: []*management.Filter{
				{Type: management.FilterType_FILTER_BPF, Pattern: "port 443", Enabled: true},
			},
			expected: "(port 443)",
		},
		{
			name:          "dynamic filter with processor exclusion",
			baseFilter:    "",
			processorAddr: "processor:55555",
			dynamicFilters: []*management.Filter{
				{Type: management.FilterType_FILTER_BPF, Pattern: "port 443", Enabled: true},
			},
			expected: "((port 443)) and (not port 55555)",
		},
		{
			name:          "dynamic filter with base filter and processor exclusion",
			baseFilter:    "not port 22",
			processorAddr: "processor:55555",
			dynamicFilters: []*management.Filter{
				{Type: management.FilterType_FILTER_BPF, Pattern: "port 443", Enabled: true},
			},
			expected: "((port 443)) and ((not port 22) and (not port 55555))",
		},
		{
			name:          "multiple dynamic filters with processor exclusion",
			baseFilter:    "",
			processorAddr: "processor:55555",
			dynamicFilters: []*management.Filter{
				{Type: management.FilterType_FILTER_BPF, Pattern: "port 443", Enabled: true},
				{Type: management.FilterType_FILTER_BPF, Pattern: "port 5060", Enabled: true},
			},
			expected: "((port 443) or (port 5060)) and (not port 55555)",
		},
		{
			name:          "multiple dynamic filters with base filter and processor exclusion",
			baseFilter:    "not port 22",
			processorAddr: "processor:8443",
			dynamicFilters: []*management.Filter{
				{Type: management.FilterType_FILTER_BPF, Pattern: "port 443", Enabled: true},
				{Type: management.FilterType_FILTER_BPF, Pattern: "port 5060", Enabled: true},
			},
			expected: "((port 443) or (port 5060)) and ((not port 22) and (not port 8443))",
		},
		{
			name:          "disabled dynamic filter ignored",
			baseFilter:    "",
			processorAddr: "processor:55555",
			dynamicFilters: []*management.Filter{
				{Type: management.FilterType_FILTER_BPF, Pattern: "port 443", Enabled: true},
				{Type: management.FilterType_FILTER_BPF, Pattern: "port 80", Enabled: false},
			},
			expected: "((port 443)) and (not port 55555)",
		},
		{
			name:          "non-BPF filter ignored",
			baseFilter:    "",
			processorAddr: "processor:55555",
			dynamicFilters: []*management.Filter{
				{Type: management.FilterType_FILTER_BPF, Pattern: "port 443", Enabled: true},
				{Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true},
			},
			expected: "((port 443)) and (not port 55555)",
		},
		{
			name:          "IPv6 processor address",
			baseFilter:    "",
			processorAddr: "[2001:db8::1]:55555",
			dynamicFilters: []*management.Filter{
				{Type: management.FilterType_FILTER_BPF, Pattern: "port 443", Enabled: true},
			},
			expected: "((port 443)) and (not port 55555)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := New(Config{
				Interfaces:    []string{"eth0"},
				BaseFilter:    tt.baseFilter,
				ProcessorAddr: tt.processorAddr,
			}, ctx)

			result := m.buildCombinedBPFFilter(tt.dynamicFilters)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestManagerConfigPropagation(t *testing.T) {
	ctx := context.Background()

	config := Config{
		Interfaces:    []string{"eth0", "eth1"},
		BaseFilter:    "not port 22",
		BufferSize:    1000,
		ProcessorAddr: "processor.example.com:55555",
	}

	m := New(config, ctx)

	require.NotNil(t, m)
	assert.Equal(t, config.Interfaces, m.interfaces)
	assert.Equal(t, config.BaseFilter, m.baseFilter)
	assert.Equal(t, config.BufferSize, m.bufferSize)
	assert.Equal(t, config.ProcessorAddr, m.processorAddr)
}

// An enabled manager must return startup errors rather than reporting success
// while its asynchronous reader failed to initialize.
type testAdmissionInstaller struct{}

func (testAdmissionInstaller) Prepare(context.Context, *pcap.Handle, string, string) (capturepkg.PreparedFilter, error) {
	panic("empty interface startup must fail before preparation")
}
func TestAdmissionStartWaitsForReadinessFailure(t *testing.T) {
	m := New(Config{BufferSize: 8, SIPBufferSize: 3, FilterInstaller: testAdmissionInstaller{}}, t.Context())
	require.ErrorContains(t, m.Start(nil), "capture requires at least one interface")
	require.Nil(t, m.captureDone, "invalid source selection must fail before creating a capture generation")
	require.Nil(t, m.captureCtx)
	require.Nil(t, m.packetBuffer)
	m.Stop()
}

func TestSIPPriorityManagerConfigOwnsPortsAndValidatesBeforeCapture(t *testing.T) {
	ports := []uint16{5070}
	m := New(Config{BufferSize: 8, SIPPriority: capturepkg.SIPPriorityConfig{PromotionMaxFlows: 2, PortHints: true, CleartextPorts: ports}}, t.Context())
	ports[0] = 5060
	require.Equal(t, []uint16{5070}, m.sipPriority.CleartextPorts)
	require.NoError(t, m.PrepareBuffer())
	m.Stop()
	invalid := New(Config{BufferSize: 8, SIPPriority: capturepkg.SIPPriorityConfig{PromotionMaxFlows: -1}}, t.Context())
	require.Error(t, invalid.PrepareBuffer())
	require.Nil(t, invalid.GetPacketBuffer())
}

func TestCaptureReopenGenerationOrdersBackwardAndEqualWallTimes(t *testing.T) {
	m := New(Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&startupTestInterface{path: startupCapturePath(t, 0)}}
	}}, t.Context())
	at := time.Unix(100, 0)
	m.boundaryNow = func() time.Time { return at }
	require.NoError(t, m.Start(nil))
	defer m.Stop()
	initial := m.CaptureReopenBoundary()
	require.Zero(t, initial.Generation)
	require.NotEmpty(t, initial.Epoch)
	require.NoError(t, m.Restart(nil))
	first := m.CaptureReopenBoundary()
	require.EqualValues(t, 1, first.Generation)
	require.NotEqual(t, initial.Epoch, first.Epoch)
	require.False(t, first.RequireEpoch)
	at = at.Add(-time.Minute)
	require.NoError(t, m.Restart(nil))
	second := m.CaptureReopenBoundary()
	require.EqualValues(t, 2, second.Generation)
	require.Equal(t, at, second.At)
	require.NotEqual(t, first.Epoch, second.Epoch)
	require.True(t, second.RequireEpoch)
	require.Equal(t, second, m.CaptureReopenBoundary(), "sampling cannot create a reopen")
	require.NoError(t, m.Quiesce(t.Context()))
	require.NoError(t, m.Start(nil))
	third := m.CaptureReopenBoundary()
	require.EqualValues(t, 3, third.Generation)
	require.Equal(t, second.At, third.At)
	require.NotEqual(t, second.Epoch, third.Epoch)
	require.True(t, third.RequireEpoch)
}

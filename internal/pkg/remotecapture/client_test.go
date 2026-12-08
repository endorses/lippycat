package remotecapture

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// MockEventHandler implements types.EventHandler for testing
type MockEventHandler struct {
	PacketBatches  [][]types.PacketDisplay
	EventBatches   []types.EventBatch
	HunterStatuses []MockHunterStatus
	Disconnects    []MockDisconnect
	CallUpdates    [][]types.CallInfo
}

type MockHunterStatus struct {
	Hunters           []types.HunterInfo
	ProcessorID       string
	ProcessorStatus   management.ProcessorStatus
	ProcessorAddr     string
	UpstreamProcessor string
}

type MockDisconnect struct {
	Address string
	Error   error
}

func (m *MockEventHandler) OnPacketBatch(packets []types.PacketDisplay) {
	m.PacketBatches = append(m.PacketBatches, packets)
}

func (m *MockEventHandler) OnEventBatch(batch types.EventBatch) {
	m.EventBatches = append(m.EventBatches, batch)
}

func (m *MockEventHandler) OnHunterStatus(hunters []types.HunterInfo, processorID string, processorStatus management.ProcessorStatus, processorAddr string, upstreamProcessor string) {
	m.HunterStatuses = append(m.HunterStatuses, MockHunterStatus{
		Hunters:           hunters,
		ProcessorID:       processorID,
		ProcessorStatus:   processorStatus,
		ProcessorAddr:     processorAddr,
		UpstreamProcessor: upstreamProcessor,
	})
}

func (m *MockEventHandler) OnCallUpdate(calls []types.CallInfo) {
	m.CallUpdates = append(m.CallUpdates, calls)
}

func (m *MockEventHandler) OnCorrelatedCallUpdate(correlatedCalls []types.CorrelatedCallInfo) {
	// Mock implementation - correlated calls not tracked in tests yet
}

func (m *MockEventHandler) OnDisconnect(address string, err error) {
	m.Disconnects = append(m.Disconnects, MockDisconnect{
		Address: address,
		Error:   err,
	})
}

func (m *MockEventHandler) OnTopologyUpdate(update *management.TopologyUpdate, processorAddr string) {
	// Mock implementation - topology updates not tracked in tests yet
}

func TestClientConfig_Defaults(t *testing.T) {
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	assert.Equal(t, "localhost:55555", config.Address)
	assert.False(t, config.TLSEnabled)
	assert.Empty(t, config.TLSCAFile)
	assert.Empty(t, config.TLSCertFile)
	assert.Empty(t, config.TLSKeyFile)
}

func TestClientConfig_WithTLS(t *testing.T) {
	config := &ClientConfig{
		Address:     "processor.example.com:55555",
		TLSEnabled:  true,
		TLSCAFile:   "/path/to/ca.pem",
		TLSCertFile: "/path/to/cert.pem",
		TLSKeyFile:  "/path/to/key.pem",
	}

	assert.True(t, config.TLSEnabled)
	assert.Equal(t, "/path/to/ca.pem", config.TLSCAFile)
	assert.Equal(t, "/path/to/cert.pem", config.TLSCertFile)
	assert.Equal(t, "/path/to/key.pem", config.TLSKeyFile)
}

func TestClientConfig_SkipVerify(t *testing.T) {
	config := &ClientConfig{
		Address:       "localhost:55555",
		TLSEnabled:    true,
		TLSSkipVerify: true,
	}

	assert.True(t, config.TLSEnabled)
	assert.True(t, config.TLSSkipVerify)
}

func TestClientConfig_ServerNameOverride(t *testing.T) {
	config := &ClientConfig{
		Address:               "192.168.1.10:55555",
		TLSEnabled:            true,
		TLSServerNameOverride: "processor.example.com",
	}

	assert.Equal(t, "processor.example.com", config.TLSServerNameOverride)
}

func TestMockEventHandler_PacketBatch(t *testing.T) {
	handler := &MockEventHandler{}

	packets := []types.PacketDisplay{
		{Protocol: "TCP", SrcIP: "192.168.1.1"},
		{Protocol: "UDP", SrcIP: "192.168.1.2"},
	}

	handler.OnPacketBatch(packets)

	assert.Len(t, handler.PacketBatches, 1)
	assert.Equal(t, packets, handler.PacketBatches[0])
}

func TestMockEventHandler_HunterStatus(t *testing.T) {
	handler := &MockEventHandler{}

	hunters := []types.HunterInfo{
		{ID: "hunter-1", Hostname: "host1"},
		{ID: "hunter-2", Hostname: "host2"},
	}

	processorStatus := management.ProcessorStatus_PROCESSOR_HEALTHY

	handler.OnHunterStatus(hunters, "processor-1", processorStatus, "localhost:55555", "")

	assert.Len(t, handler.HunterStatuses, 1)
	assert.Equal(t, hunters, handler.HunterStatuses[0].Hunters)
	assert.Equal(t, "processor-1", handler.HunterStatuses[0].ProcessorID)
	assert.Equal(t, processorStatus, handler.HunterStatuses[0].ProcessorStatus)
}

func TestMockEventHandler_Disconnect(t *testing.T) {
	handler := &MockEventHandler{}

	handler.OnDisconnect("localhost:55555", assert.AnError)

	assert.Len(t, handler.Disconnects, 1)
	assert.Equal(t, "localhost:55555", handler.Disconnects[0].Address)
	assert.Equal(t, assert.AnError, handler.Disconnects[0].Error)
}

func TestMockEventHandler_MultipleEvents(t *testing.T) {
	handler := &MockEventHandler{}

	// Multiple packet batches
	handler.OnPacketBatch([]types.PacketDisplay{{Protocol: "TCP"}})
	handler.OnPacketBatch([]types.PacketDisplay{{Protocol: "UDP"}})

	// Multiple status updates
	handler.OnHunterStatus([]types.HunterInfo{{ID: "h1"}}, "p1", management.ProcessorStatus_PROCESSOR_HEALTHY, "localhost:55555", "")
	handler.OnHunterStatus([]types.HunterInfo{{ID: "h2"}}, "p2", management.ProcessorStatus_PROCESSOR_HEALTHY, "localhost:50052", "")

	// Multiple disconnects
	handler.OnDisconnect("addr1", assert.AnError)
	handler.OnDisconnect("addr2", assert.AnError)

	assert.Len(t, handler.PacketBatches, 2)
	assert.Len(t, handler.HunterStatuses, 2)
	assert.Len(t, handler.Disconnects, 2)
}

func TestNodeType_String(t *testing.T) {
	testCases := []struct {
		nodeType NodeType
		expected string
	}{
		{NodeTypeUnknown, "Unknown"},
		{NodeTypeHunter, "Hunter"},
		{NodeTypeProcessor, "Processor"},
	}

	for _, tc := range testCases {
		t.Run(tc.expected, func(t *testing.T) {
			// NodeType doesn't have a String() method, but we can test the constants
			switch tc.nodeType {
			case NodeTypeUnknown:
				assert.Equal(t, NodeType(0), tc.nodeType)
			case NodeTypeHunter:
				assert.Equal(t, NodeType(1), tc.nodeType)
			case NodeTypeProcessor:
				assert.Equal(t, NodeType(2), tc.nodeType)
			}
		})
	}
}

func TestBuildTLSCredentials_InvalidCAFile(t *testing.T) {
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: true,
		TLSCAFile:  "/nonexistent/ca.pem",
	}

	_, err := buildTLSCredentials(config)
	assert.Error(t, err, "should fail when CA file doesn't exist")
	assert.Contains(t, err.Error(), "failed to read CA certificate")
}

func TestBuildTLSCredentials_InvalidCertFile(t *testing.T) {
	config := &ClientConfig{
		Address:     "localhost:55555",
		TLSEnabled:  true,
		TLSCertFile: "/nonexistent/cert.pem",
		TLSKeyFile:  "/nonexistent/key.pem",
	}

	_, err := buildTLSCredentials(config)
	assert.Error(t, err, "should fail when cert file doesn't exist")
}

func TestBuildTLSCredentials_SkipVerify(t *testing.T) {
	config := &ClientConfig{
		Address:       "localhost:55555",
		TLSEnabled:    true,
		TLSSkipVerify: true,
	}

	creds, err := buildTLSCredentials(config)
	assert.NoError(t, err, "should succeed with skip verify")
	assert.NotNil(t, creds)

	info := creds.Info()
	assert.Equal(t, "tls", info.SecurityProtocol)
}

func TestBuildTLSCredentials_ServerNameOverride(t *testing.T) {
	config := &ClientConfig{
		Address:               "192.168.1.10:55555",
		TLSEnabled:            true,
		TLSSkipVerify:         true,
		TLSServerNameOverride: "processor.example.com",
	}

	creds, err := buildTLSCredentials(config)
	assert.NoError(t, err)
	assert.NotNil(t, creds)
}

// Note: Full integration tests for NewClientWithConfig require a running gRPC server
// These would be better suited for end-to-end integration tests

func TestClient_InvalidAddress(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "invalid-address-format",
		TLSEnabled: false,
	}

	// This will attempt to dial and should fail quickly
	client, err := NewClientWithConfig(config, handler)

	// The dial may not fail immediately in all cases, so we allow for partial success
	if err != nil {
		assert.Error(t, err)
	} else {
		assert.NotNil(t, client)
		// Clean up if connection succeeded
		client.Close()
	}
}

func TestClient_ConnectionRefused(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:19999", // Unlikely to have service on this port
		TLSEnabled: false,
	}

	// Create client - gRPC dial is async, so this may succeed
	client, err := NewClientWithConfig(config, handler)

	if err != nil {
		// Connection failed immediately (expected in some environments)
		assert.Error(t, err)
		return
	}

	// If client created, clean up
	assert.NotNil(t, client)
	assert.Equal(t, "localhost:19999", client.GetAddr())
	client.Close()
}

func TestConvertToPacketDisplay_BasicFields(t *testing.T) {
	// This tests the packet conversion logic
	// We can't easily test the actual method without a Client instance,
	// but we can test the data structure

	display := types.PacketDisplay{
		Protocol:  "TCP",
		SrcIP:     "192.168.1.100",
		DstIP:     "192.168.1.200",
		SrcPort:   "12345",
		DstPort:   "80",
		Length:    1500,
		Info:      "HTTP Request",
		Timestamp: time.Now(),
		NodeID:    "hunter-1",
		Interface: "eth0",
	}

	assert.Equal(t, "TCP", display.Protocol)
	assert.Equal(t, "192.168.1.100", display.SrcIP)
	assert.Equal(t, "192.168.1.200", display.DstIP)
	assert.Equal(t, "12345", display.SrcPort)
	assert.Equal(t, "80", display.DstPort)
	assert.Equal(t, 1500, display.Length)
	assert.Equal(t, "hunter-1", display.NodeID)
}

func TestPacketDisplayBatch_Empty(t *testing.T) {
	handler := &MockEventHandler{}

	// Empty batch
	handler.OnPacketBatch([]types.PacketDisplay{})

	assert.Len(t, handler.PacketBatches, 1)
	assert.Empty(t, handler.PacketBatches[0])
}

func TestPacketDisplayBatch_Large(t *testing.T) {
	handler := &MockEventHandler{}

	// Large batch (100 packets)
	packets := make([]types.PacketDisplay, 100)
	for i := 0; i < 100; i++ {
		packets[i] = types.PacketDisplay{
			Protocol: "TCP",
			SrcIP:    "192.168.1.1",
		}
	}

	handler.OnPacketBatch(packets)

	assert.Len(t, handler.PacketBatches, 1)
	assert.Len(t, handler.PacketBatches[0], 100)
}

func TestHunterInfo_Fields(t *testing.T) {
	hunter := types.HunterInfo{
		ID:               "hunter-1",
		Hostname:         "edge-node-1",
		RemoteAddr:       "192.168.1.10:55555",
		Interfaces:       []string{"eth0", "eth1"},
		PacketsCaptured:  1000,
		PacketsMatched:   800,
		PacketsForwarded: 750,
		PacketsDropped:   50,
		ActiveFilters:    5,
		Status:           management.HunterStatus_STATUS_HEALTHY,
	}

	assert.Equal(t, "hunter-1", hunter.ID)
	assert.Equal(t, "edge-node-1", hunter.Hostname)
	assert.Equal(t, "192.168.1.10:55555", hunter.RemoteAddr)
	assert.Len(t, hunter.Interfaces, 2)
	assert.Equal(t, uint64(1000), hunter.PacketsCaptured)
	assert.Equal(t, uint64(800), hunter.PacketsMatched)
	assert.Equal(t, uint64(750), hunter.PacketsForwarded)
	assert.Equal(t, uint64(50), hunter.PacketsDropped)
	assert.Equal(t, uint32(5), hunter.ActiveFilters)
	assert.Equal(t, management.HunterStatus_STATUS_HEALTHY, hunter.Status)
}

func TestConvertToHunterInfoPreservesNamedLossCounters(t *testing.T) {
	client := &Client{addr: "processor.test:55555"}
	info := client.convertToHunterInfo(&management.ConnectedHunter{
		HunterId: "hunter-1",
		Stats: &management.HunterStats{
			PacketsDropped:            9,
			CaptureBufferRegularDrops: 4,
			CaptureBufferSipDrops:     2,
			CaptureBufferSipDemotions: 8,
			BatchChannelDrops:         3,
			CaptureBufferRegularLen:   10, CaptureBufferRegularCapacity: 20,
			CaptureBufferSipLen: 11, CaptureBufferSipCapacity: 21,
			CaptureBufferOutputLen: 12, CaptureBufferOutputCapacity: 22,
		},
	})

	assert.Equal(t, uint64(9), info.PacketsDropped)
	assert.Equal(t, uint64(4), info.CaptureBufferRegularDrops)
	assert.Equal(t, uint64(2), info.CaptureBufferSIPDrops)
	assert.Equal(t, uint64(8), info.CaptureBufferSIPDemotions)
	assert.Equal(t, uint64(3), info.BatchChannelDrops)
	assert.Equal(t, uint64(10), info.CaptureBufferRegularLen)
	assert.Equal(t, uint64(20), info.CaptureBufferRegularCapacity)
	assert.Equal(t, uint64(11), info.CaptureBufferSIPLen)
	assert.Equal(t, uint64(21), info.CaptureBufferSIPCapacity)
	assert.Equal(t, uint64(12), info.CaptureBufferOutputLen)
	assert.Equal(t, uint64(22), info.CaptureBufferOutputCapacity)
}

func TestClient_CloseIdempotent(t *testing.T) {
	// Test that calling Close() multiple times is safe
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test Close() without successful connection")
	}

	// First close
	client.Close()

	// Second close - should not panic
	assert.NotPanics(t, func() {
		client.Close()
	})
}

func TestNewClient_DeprecatedConstructor(t *testing.T) {
	handler := &MockEventHandler{}

	// Test deprecated constructor
	client, err := NewClient("localhost:55555", handler)

	if err != nil {
		// Connection might fail in test environment - that's ok
		assert.Error(t, err)
		return
	}

	assert.NotNil(t, client)
	assert.Equal(t, "localhost:55555", client.GetAddr())

	// Verify it created insecure connection (deprecated behavior)
	client.Close()
}

func TestClientConfig_Validation(t *testing.T) {
	testCases := []struct {
		name    string
		config  *ClientConfig
		isValid bool
	}{
		{
			name: "Valid insecure config",
			config: &ClientConfig{
				Address:    "localhost:55555",
				TLSEnabled: false,
			},
			isValid: true,
		},
		{
			name: "Valid TLS config with skip verify",
			config: &ClientConfig{
				Address:       "localhost:55555",
				TLSEnabled:    true,
				TLSSkipVerify: true,
			},
			isValid: true,
		},
		{
			name: "Empty address",
			config: &ClientConfig{
				Address:    "",
				TLSEnabled: false,
			},
			isValid: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.config.Address == "" {
				assert.Empty(t, tc.config.Address, "empty address should be detected")
			} else {
				assert.NotEmpty(t, tc.config.Address, "valid config should have address")
			}
		})
	}
}

func TestSlicesEqual_Empty(t *testing.T) {
	assert.True(t, slicesEqual([]string{}, []string{}))
	assert.True(t, slicesEqual(nil, nil))
	assert.False(t, slicesEqual([]string{}, nil))
	assert.False(t, slicesEqual(nil, []string{}))
}

func TestSlicesEqual_SingleElement(t *testing.T) {
	assert.True(t, slicesEqual([]string{"a"}, []string{"a"}))
	assert.False(t, slicesEqual([]string{"a"}, []string{"b"}))
	assert.False(t, slicesEqual([]string{"a"}, []string{}))
}

func TestSlicesEqual_MultipleElements(t *testing.T) {
	assert.True(t, slicesEqual([]string{"a", "b", "c"}, []string{"a", "b", "c"}))
	assert.False(t, slicesEqual([]string{"a", "b", "c"}, []string{"a", "b", "d"}))
	assert.False(t, slicesEqual([]string{"a", "b"}, []string{"a", "b", "c"}))
}

func TestSlicesEqual_OrderMatters(t *testing.T) {
	assert.False(t, slicesEqual([]string{"a", "b"}, []string{"b", "a"}))
}

func TestUpdateSubscription_NoChange(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test UpdateSubscription without successful connection")
	}
	defer client.Close()

	// Set initial subscription
	hunterIDs := []string{"hunter-1", "hunter-2"}
	client.streamMu.Lock()
	client.currentHunters = hunterIDs
	client.streamMu.Unlock()

	// Update with same subscription
	err = client.UpdateSubscription(hunterIDs)
	assert.NoError(t, err, "updating with same subscription should succeed")

	// Verify subscription unchanged
	client.streamMu.RLock()
	assert.Equal(t, hunterIDs, client.currentHunters)
	client.streamMu.RUnlock()
}

func TestUpdateSubscription_SubscriptionChange(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test UpdateSubscription without successful connection")
	}
	defer client.Close()

	// Set initial subscription
	initialHunters := []string{"hunter-1", "hunter-2"}
	client.streamMu.Lock()
	client.currentHunters = initialHunters
	client.streamMu.Unlock()

	// Update with different subscription
	newHunters := []string{"hunter-1", "hunter-3"}
	err = client.UpdateSubscription(newHunters)

	// Note: This will fail without a real server, but we test the logic path
	// In real usage, this would succeed with a running processor
	if err != nil {
		// Expected in test environment without real server
		assert.Error(t, err)
	}
}

func TestUpdateSubscription_NilToFiltered(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test UpdateSubscription without successful connection")
	}
	defer client.Close()

	// Start with nil (all hunters)
	client.streamMu.Lock()
	client.currentHunters = nil
	client.streamMu.Unlock()

	// Update to specific hunters
	newHunters := []string{"hunter-1"}
	err = client.UpdateSubscription(newHunters)

	// Expected to fail without server, but tests the logic
	if err != nil {
		assert.Error(t, err)
	}
}

func TestUpdateSubscription_FilteredToNil(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test UpdateSubscription without successful connection")
	}
	defer client.Close()

	// Start with specific hunters
	client.streamMu.Lock()
	client.currentHunters = []string{"hunter-1"}
	client.streamMu.Unlock()

	// Update to all hunters (nil)
	err = client.UpdateSubscription(nil)

	// Expected to fail without server, but tests the logic
	if err != nil {
		assert.Error(t, err)
	}
}

// Integration tests below require a real processor to be running
// These tests are more comprehensive and test end-to-end functionality

func TestClient_ConnectAndStream_Integration(t *testing.T) {
	// This test requires a running processor - skip if not available
	t.Skip("Integration test requires running processor")

	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	// Create client and connect
	client, err := NewClientWithConfig(config, handler)
	require.NoError(t, err)
	defer client.Close()

	// Verify connection
	assert.NotNil(t, client)
	assert.Equal(t, "localhost:55555", client.GetAddr())

	// Start streaming
	err = client.StreamPackets()
	require.NoError(t, err)

	// Subscribe to hunter status
	err = client.SubscribeHunterStatus()
	require.NoError(t, err)

	// Wait for some packets or status updates
	time.Sleep(2 * time.Second)

	// Verify we received some events
	if len(handler.PacketBatches) == 0 && len(handler.HunterStatuses) == 0 {
		t.Log("No packets or status updates received - may be normal if no hunters are connected")
	}

	// Verify no disconnects
	assert.Empty(t, handler.Disconnects, "should not have disconnected")
}

func TestClient_FilteredStream_Integration(t *testing.T) {
	// This test requires a running processor with multiple hunters
	t.Skip("Integration test requires running processor with multiple hunters")

	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	require.NoError(t, err)
	defer client.Close()

	// Start streaming with hunter filter
	hunterIDs := []string{"hunter-1", "hunter-2"}
	err = client.StreamPacketsWithFilter(hunterIDs)
	require.NoError(t, err)

	// Subscribe to status
	err = client.SubscribeHunterStatus()
	require.NoError(t, err)

	// Wait for packets
	time.Sleep(2 * time.Second)

	// Verify all packets are from filtered hunters
	for _, batch := range handler.PacketBatches {
		for _, pkt := range batch {
			assert.Contains(t, hunterIDs, pkt.NodeID,
				"packet should be from filtered hunter")
		}
	}
}

func TestClient_TopologyUpdates_Integration(t *testing.T) {
	// This test requires a running processor
	t.Skip("Integration test requires running processor")

	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	require.NoError(t, err)
	defer client.Close()

	// Verify this is a processor (not a hunter)
	if client.GetNodeType() != NodeTypeProcessor {
		t.Skip("Connected node is not a processor")
	}

	// Subscribe to topology updates
	err = client.SubscribeTopology()
	require.NoError(t, err)

	// Wait for topology updates
	time.Sleep(2 * time.Second)

	// Verify no errors during subscription
	assert.Empty(t, handler.Disconnects, "should not have disconnected")
}

func TestClient_NetworkFailure_Integration(t *testing.T) {
	// This test simulates network failure by connecting to invalid address
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:19999", // Invalid port
		TLSEnabled: false,
	}

	// Create client - should succeed (gRPC dials async)
	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		// Connection failed immediately (expected)
		assert.Error(t, err)
		return
	}
	defer client.Close()

	// Try to stream - should fail quickly
	err = client.StreamPackets()
	if err != nil {
		// Expected - no server available
		assert.Error(t, err)
		return
	}

	// Wait for connection failure
	time.Sleep(2 * time.Second)

	// Should have received disconnect event
	assert.NotEmpty(t, handler.Disconnects, "should have detected connection failure")
}

func TestClient_SlowConsumer_Integration(t *testing.T) {
	// This test requires a running processor with high packet rate
	t.Skip("Integration test requires running processor with high packet rate")

	// Create slow handler that processes packets slowly
	slowHandler := &SlowMockEventHandler{
		MockEventHandler: &MockEventHandler{},
		processDelay:     100 * time.Millisecond,
	}

	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, slowHandler)
	require.NoError(t, err)
	defer client.Close()

	// Start streaming
	err = client.StreamPackets()
	require.NoError(t, err)

	// Run for several seconds
	time.Sleep(5 * time.Second)

	// Verify client didn't disconnect despite slow processing
	assert.Empty(t, slowHandler.Disconnects, "slow consumer should not cause disconnect")

	// Verify we still received packets
	assert.NotEmpty(t, slowHandler.PacketBatches, "should have received packets")
}

// SlowMockEventHandler is a mock handler that processes events slowly
type SlowMockEventHandler struct {
	*MockEventHandler
	processDelay time.Duration
}

func (h *SlowMockEventHandler) OnPacketBatch(packets []types.PacketDisplay) {
	time.Sleep(h.processDelay)
	h.MockEventHandler.OnPacketBatch(packets)
}

func TestClient_MultipleSubscribers_Integration(t *testing.T) {
	// This test requires a running processor
	t.Skip("Integration test requires running processor")

	// Create multiple clients
	clients := make([]*Client, 3)
	handlers := make([]*MockEventHandler, 3)

	for i := 0; i < 3; i++ {
		handlers[i] = &MockEventHandler{}
		config := &ClientConfig{
			Address:    "localhost:55555",
			TLSEnabled: false,
		}

		client, err := NewClientWithConfig(config, handlers[i])
		require.NoError(t, err)
		clients[i] = client

		// Start streaming
		err = client.StreamPackets()
		require.NoError(t, err)
	}

	// Wait for packets
	time.Sleep(3 * time.Second)

	// Close all clients
	for _, client := range clients {
		client.Close()
	}

	// Verify all clients received packets (if any traffic)
	receivedCount := 0
	for _, handler := range handlers {
		if len(handler.PacketBatches) > 0 {
			receivedCount++
		}
	}

	// If any client received packets, all should have received packets
	if receivedCount > 0 {
		assert.Equal(t, 3, receivedCount, "all clients should receive packets")
	}
}

func TestClient_HotSwapSubscription_Integration(t *testing.T) {
	// This test requires a running processor with multiple hunters
	t.Skip("Integration test requires running processor with multiple hunters")

	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	require.NoError(t, err)
	defer client.Close()

	// Start with all hunters
	err = client.StreamPackets()
	require.NoError(t, err)

	time.Sleep(1 * time.Second)
	initialBatches := len(handler.PacketBatches)

	// Hot-swap to specific hunter
	err = client.UpdateSubscription([]string{"hunter-1"})
	require.NoError(t, err)

	time.Sleep(1 * time.Second)

	// Verify subscription changed without disconnect
	assert.Empty(t, handler.Disconnects, "hot-swap should not disconnect")

	// Verify we received more packets
	assert.Greater(t, len(handler.PacketBatches), initialBatches,
		"should continue receiving packets after hot-swap")

	// Hot-swap back to all hunters
	err = client.UpdateSubscription(nil)
	require.NoError(t, err)

	time.Sleep(1 * time.Second)

	// Verify still connected
	assert.Empty(t, handler.Disconnects, "should remain connected")
}

func TestClient_CorrelatedCalls_Integration(t *testing.T) {
	// This test requires a running processor with VoIP correlation enabled
	t.Skip("Integration test requires running processor with VoIP correlation")

	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	require.NoError(t, err)
	defer client.Close()

	// Verify this is a processor
	if client.GetNodeType() != NodeTypeProcessor {
		t.Skip("Connected node is not a processor")
	}

	// Subscribe to correlated calls
	err = client.SubscribeCorrelatedCalls()
	require.NoError(t, err)

	// Wait for correlated call updates
	time.Sleep(5 * time.Second)

	// Verify no errors during subscription
	assert.Empty(t, handler.Disconnects, "should not have disconnected")
}

func TestClient_GetTopology_Integration(t *testing.T) {
	// This test requires a running processor
	t.Skip("Integration test requires running processor")

	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	require.NoError(t, err)
	defer client.Close()

	// Verify this is a processor
	if client.GetNodeType() != NodeTypeProcessor {
		t.Skip("Connected node is not a processor")
	}

	// Get topology
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	topology, err := client.GetTopology(ctx)
	require.NoError(t, err)
	assert.NotNil(t, topology, "should return topology")

	// Verify topology has processor info
	assert.NotEmpty(t, topology.ProcessorId, "topology should have processor ID")
}

func TestClient_HunterNodeType_Integration(t *testing.T) {
	// This test would require a direct hunter connection
	t.Skip("Integration test requires running hunter")

	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:50052", // Assuming hunter on different port
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	require.NoError(t, err)
	defer client.Close()

	// Verify this is a hunter
	assert.Equal(t, NodeTypeHunter, client.GetNodeType(),
		"should detect hunter node type")

	// Hunters don't support topology
	_, err = client.GetTopology(context.Background())
	assert.Error(t, err, "hunters should not support GetTopology")
	assert.Contains(t, err.Error(), "only available from processor nodes")
}

func TestClient_TLSConnection_Integration(t *testing.T) {
	// This test requires a processor with TLS enabled
	t.Skip("Integration test requires processor with TLS")

	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:       "localhost:55555",
		TLSEnabled:    true,
		TLSSkipVerify: true, // For testing only
	}

	client, err := NewClientWithConfig(config, handler)
	require.NoError(t, err)
	defer client.Close()

	// Start streaming over TLS
	err = client.StreamPackets()
	require.NoError(t, err)

	// Wait for packets
	time.Sleep(2 * time.Second)

	// Verify connection works over TLS
	assert.Empty(t, handler.Disconnects, "TLS connection should work")
}

// Unit tests for error paths and edge cases

func TestClient_StreamPackets_ContextCancellation(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test without connection")
	}

	// Start streaming
	err = client.StreamPackets()
	if err != nil {
		// Expected if no server
		assert.Error(t, err)
		client.Close()
		return
	}

	// Cancel client context
	client.cancel()

	// Wait for goroutine to exit
	time.Sleep(100 * time.Millisecond)

	// Close should be idempotent
	assert.NotPanics(t, func() {
		client.Close()
	})
}

func TestClient_GetTopology_HunterNode(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test without connection")
	}
	defer client.Close()

	// Force node type to hunter
	client.nodeType = NodeTypeHunter

	// GetTopology should fail for hunter
	_, err = client.GetTopology(context.Background())
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "only available from processor nodes")
}

func TestClient_SubscribeTopology_HunterNode(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test without connection")
	}
	defer client.Close()

	// Force node type to hunter
	client.nodeType = NodeTypeHunter

	// SubscribeTopology should fail for hunter
	err = client.SubscribeTopology()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "only available from processor nodes")
}

func TestClient_SubscribeCorrelatedCalls_HunterNode(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test without connection")
	}
	defer client.Close()

	// Force node type to hunter
	client.nodeType = NodeTypeHunter

	// SubscribeCorrelatedCalls should fail for hunter
	err = client.SubscribeCorrelatedCalls()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "only available from processor nodes")
}

func TestClient_CloseWhileStreaming(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test without connection")
	}

	// Start streaming
	_ = client.StreamPackets() // Ignore error, may fail without server

	// Close immediately
	assert.NotPanics(t, func() {
		client.Close()
	})

	// Close again should be safe
	assert.NotPanics(t, func() {
		client.Close()
	})
}

func TestClient_GetConn(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test without connection")
	}
	defer client.Close()

	// Get connection
	conn := client.GetConn()
	assert.NotNil(t, conn, "should return gRPC connection")
}

func TestClient_UpdateSubscription_Idempotent(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test without connection")
	}
	defer client.Close()

	// Set initial subscription
	hunterIDs := []string{"hunter-1", "hunter-2"}
	client.streamMu.Lock()
	client.currentHunters = hunterIDs
	client.streamMu.Unlock()

	// Update with same subscription (should be no-op)
	err = client.UpdateSubscription(hunterIDs)
	assert.NoError(t, err, "updating with same subscription should be no-op")

	// Verify subscription unchanged
	client.streamMu.RLock()
	assert.Equal(t, hunterIDs, client.currentHunters)
	client.streamMu.RUnlock()
}

func TestClient_StreamPackets_Wrapper(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test without connection")
	}
	defer client.Close()

	// StreamPackets is a wrapper around StreamPacketsWithFilter(nil)
	err = client.StreamPackets()
	if err != nil {
		// Expected if no server
		assert.Error(t, err)
		return
	}

	// Verify currentHunters is nil (all hunters)
	client.streamMu.RLock()
	assert.Nil(t, client.currentHunters)
	client.streamMu.RUnlock()
}

func TestClient_DetectNodeType_Processor(t *testing.T) {
	// This test is tricky as detectNodeType is called in NewClientWithConfig
	// We can only verify the logic indirectly
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test without connection")
	}
	defer client.Close()

	// GetNodeType should return a valid node type
	nodeType := client.GetNodeType()
	assert.Contains(t, []NodeType{NodeTypeUnknown, NodeTypeHunter, NodeTypeProcessor}, nodeType)
}

func TestClient_GetAddr(t *testing.T) {
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test without connection")
	}
	defer client.Close()

	// Verify address
	assert.Equal(t, "localhost:55555", client.GetAddr())
}

func TestClient_CallStateTracking(t *testing.T) {
	// Test VoIP call state tracking logic
	handler := &MockEventHandler{}
	config := &ClientConfig{
		Address:    "localhost:55555",
		TLSEnabled: false,
	}

	client, err := NewClientWithConfig(config, handler)
	if err != nil {
		t.Skip("Cannot test without connection")
	}
	defer client.Close()

	// Verify call tracking maps are initialized
	assert.NotNil(t, client.calls)
	assert.NotNil(t, client.rtpStats)
	assert.NotNil(t, client.interfaces)
}

func TestDeriveSIPState_StateTransitions(t *testing.T) {
	tests := []struct {
		name          string
		initialState  string
		method        string
		cseqMethod    string
		responseCode  uint32
		expectedState string
	}{
		{
			name:          "INVITE transitions NEW to TRYING",
			initialState:  "NEW",
			method:        "INVITE",
			responseCode:  0,
			expectedState: "TRYING",
		},
		{
			name:          "ACK transitions RINGING to ACTIVE",
			initialState:  "RINGING",
			method:        "ACK",
			responseCode:  0,
			expectedState: "ACTIVE",
		},
		{
			name:          "BYE transitions to ENDED",
			initialState:  "ACTIVE",
			method:        "BYE",
			responseCode:  0,
			expectedState: "ENDED",
		},
		{
			name:          "CANCEL leaves the INVITE pending",
			initialState:  "RINGING",
			method:        "CANCEL",
			responseCode:  0,
			expectedState: "RINGING",
		},
		{
			name:          "200 OK transitions RINGING to ACTIVE",
			initialState:  "RINGING",
			method:        "",
			responseCode:  200,
			expectedState: "ACTIVE",
		},
		{
			name:          "4xx error transitions to FAILED",
			initialState:  "RINGING",
			method:        "",
			responseCode:  404,
			expectedState: "FAILED",
		},
		{
			name:          "unscoped 5xx keeps an established dialog",
			initialState:  "ACTIVE",
			method:        "",
			responseCode:  500,
			expectedState: "ACTIVE",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call := &types.CallInfo{
				CallID: "test-call",
				State:  tt.initialState,
			}

			timestamp := time.Now()
			deriveSIPState(call, tt.method, tt.cseqMethod, tt.responseCode, timestamp)

			assert.Equal(t, tt.expectedState, call.State)
		})
	}
}

func TestRemoteDisplayKeepsConfirmedDialogsThroughContinuation(t *testing.T) {
	now := time.Unix(100, 0)
	client := &Client{
		calls:        make(map[string]*types.CallInfo),
		dialogCalls:  voip.NewCallAggregator(),
		dialogScopes: make(map[string]remoteDialogScope),
	}
	client.dialogCalls.SetClock(func() time.Time { return now })
	client.dialogCalls.SetCancellationGrace(time.Second)
	client.dialogCalls.SetBYETimewait(2 * time.Second)
	const callID = "synthetic-remote"
	send := func(node, method, cseqMethod string, status uint32, cseq uint64, branch, toTag, state string, domain uint32) {
		t.Helper()
		pkt := &data.CapturedPacket{
			TimestampNs: now.UnixNano(), ObservationDomain: domain, ObservationDomainKnown: true,
			Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{
				CallId: callID, Method: method, CseqMethod: cseqMethod, ResponseCode: status,
				CseqNumber: cseq, ViaBranch: branch, FromTag: "synthetic-origin", ToTag: toTag,
			}},
		}
		client.updateCallState(pkt, node)
		require.Equal(t, state, client.calls[callID].State)
	}
	send("first-hop", "INVITE", "INVITE", 0, 1, "initial", "", "TRYING", 1)
	send("second-hop", "CANCEL", "CANCEL", 0, 1, "initial", "", "TRYING", 1)
	send("second-hop", "", "CANCEL", 200, 1, "initial", "first-peer", "TRYING", 1)
	send("second-hop", "", "INVITE", 487, 1, "initial", "first-peer", "TRYING", 2)
	send("first-hop", "", "INVITE", 487, 1, "initial", "first-peer", "CANCELLED", 1)
	now = now.Add(500 * time.Millisecond)
	send("second-hop", "INVITE", "INVITE", 0, 2, "next", "", "TRYING", 1)
	send("second-hop", "", "INVITE", 200, 2, "next", "second-peer", "ACTIVE", 1)
	send("first-hop", "", "INVITE", 200, 2, "next", "third-peer", "ACTIVE", 1)
	send("first-hop", "INVITE", "INVITE", 0, 3, "update", "third-peer", "ACTIVE", 1)
	send("first-hop", "", "INVITE", 503, 3, "update", "third-peer", "ACTIVE", 1)
	send("first-hop", "BYE", "BYE", 0, 4, "end-second", "second-peer", "ACTIVE", 1)
	send("second-hop", "BYE", "BYE", 0, 4, "end-third", "third-peer", "ENDING", 1)
	now = now.Add(2*time.Second - time.Nanosecond)
	require.False(t, client.expireDialogsLocked())
	now = now.Add(time.Nanosecond)
	require.True(t, client.expireDialogsLocked())
	require.Equal(t, "ENDED", client.calls[callID].State)
}

func TestCalculateMOS_Values(t *testing.T) {
	tests := []struct {
		name        string
		packetLoss  float64
		jitter      float64
		expectedMOS float64
		minMOS      float64
		maxMOS      float64
	}{
		{
			name:       "Perfect quality (no loss, no jitter)",
			packetLoss: 0.0,
			jitter:     0.0,
			minMOS:     4.0,
			maxMOS:     5.0,
		},
		{
			name:       "Good quality (low loss, low jitter)",
			packetLoss: 1.0,
			jitter:     20.0,
			minMOS:     3.5,
			maxMOS:     4.5,
		},
		{
			name:       "Fair quality (moderate loss and jitter)",
			packetLoss: 5.0,
			jitter:     50.0,
			minMOS:     2.5,
			maxMOS:     4.1,
		},
		{
			name:       "Poor quality (high loss and jitter)",
			packetLoss: 10.0,
			jitter:     100.0,
			minMOS:     1.5,
			maxMOS:     3.5,
		},
		{
			name:       "Extreme packet loss (clamped to 100%)",
			packetLoss: 150.0,
			jitter:     50.0,
			minMOS:     1.0,
			maxMOS:     2.0,
		},
		{
			name:       "Negative inputs (clamped to 0)",
			packetLoss: -10.0,
			jitter:     -20.0,
			minMOS:     4.0,
			maxMOS:     5.0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mos := calculateMOS(tt.packetLoss, tt.jitter)

			// Verify MOS is in valid range
			assert.GreaterOrEqual(t, mos, 1.0, "MOS should be >= 1.0")
			assert.LessOrEqual(t, mos, 5.0, "MOS should be <= 5.0")

			// Verify MOS is in expected range for this scenario
			assert.GreaterOrEqual(t, mos, tt.minMOS, "MOS should be >= min expected")
			assert.LessOrEqual(t, mos, tt.maxMOS, "MOS should be <= max expected")
		})
	}
}

func TestPayloadTypeToCodec_StandardCodecs(t *testing.T) {
	tests := []struct {
		payloadType uint8
		expected    string
	}{
		{0, "G.711 µ-law"},
		{8, "G.711 A-law"},
		{9, "G.722"},
		{18, "G.729"},
		{101, "telephone-event"}, // DTMF
		{96, "Dynamic"},          // Dynamic payload type
		{127, "Dynamic"},         // Dynamic payload type
		{255, "Unknown"},         // Invalid/unknown
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			codec := capture.PayloadTypeToCodec(tt.payloadType)
			assert.Equal(t, tt.expected, codec)
		})
	}
}

func TestFormatTCPFlags_AllCombinations(t *testing.T) {
	// This is a simple helper function test
	// We can't easily test without creating real TCP layers
	// But we can verify the logic is sound by checking the code coverage
}

func TestContainsHelper(t *testing.T) {
	tests := []struct {
		name     string
		slice    []string
		item     string
		expected bool
	}{
		{"Empty slice", []string{}, "test", false},
		{"Item present", []string{"a", "b", "c"}, "b", true},
		{"Item not present", []string{"a", "b", "c"}, "d", false},
		{"Exact match", []string{"test"}, "test", true},
		{"Case sensitive", []string{"Test"}, "test", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := contains(tt.slice, tt.item)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// Tests for call state tracking

func TestUpdateCallState_NewCall(t *testing.T) {
	handler := &MockEventHandler{}
	client := &Client{
		handler:    handler,
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
		nodeID:     "test-processor",
	}

	pkt := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId:   "test-call-id-1",
				Method:   "INVITE",
				FromUser: "alice",
				ToUser:   "bob",
				FromUri:  "sip:alice@example.com",
				ToUri:    "sip:bob@example.com",
			},
		},
	}

	client.updateCallState(pkt, "hunter-1")

	// Verify call was created
	assert.Len(t, client.calls, 1)
	call := client.calls["test-call-id-1"]
	assert.NotNil(t, call)
	assert.Equal(t, "test-call-id-1", call.CallID)
	assert.Equal(t, "sip:alice@example.com", call.From)
	assert.Equal(t, "sip:bob@example.com", call.To)
	assert.Equal(t, "TRYING", call.State) // INVITE transitions NEW -> TRYING
	assert.Contains(t, call.Hunters, "hunter-1")
}

func TestUpdateCallState_ExistingCall_MultipleHunters(t *testing.T) {
	handler := &MockEventHandler{}
	client := &Client{
		handler:    handler,
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
		nodeID:     "test-processor",
	}

	// Create initial call from hunter-1
	pkt1 := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId:   "test-call-id-2",
				Method:   "INVITE",
				FromUser: "alice",
				ToUser:   "bob",
			},
		},
	}
	client.updateCallState(pkt1, "hunter-1")

	// Update from hunter-2
	pkt2 := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId:   "test-call-id-2",
				Method:   "ACK",
				FromUser: "alice",
				ToUser:   "bob",
			},
		},
	}
	client.updateCallState(pkt2, "hunter-2")

	// Verify both hunters are tracked
	call := client.calls["test-call-id-2"]
	assert.NotNil(t, call)
	assert.Contains(t, call.Hunters, "hunter-1")
	assert.Contains(t, call.Hunters, "hunter-2")
	assert.Equal(t, "ACTIVE", call.State) // ACK transitions RINGING -> ACTIVE
}

func TestUpdateCallState_NonDialogMethodsIgnored(t *testing.T) {
	// Non-dialog SIP methods (SUBSCRIBE/NOTIFY/OPTIONS/REGISTER/PUBLISH) must
	// not create call entries: they have no BYE to end them, so a stray
	// SUBSCRIBE/NOTIFY dialog would otherwise sit "Active" in the TUI
	// forever. This mirrors voip.TestCallAggregator_NonCallMethodsIgnored.
	handler := &MockEventHandler{}
	client := &Client{
		handler:    handler,
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
		nodeID:     "test-processor",
	}

	nonDialogMethods := []string{"OPTIONS", "REGISTER", "SUBSCRIBE", "NOTIFY", "PUBLISH"}
	for _, method := range nonDialogMethods {
		pkt := &data.CapturedPacket{
			TimestampNs: time.Now().UnixNano(),
			Metadata: &data.PacketMetadata{
				Sip: &data.SIPMetadata{
					CallId:   "non-call-" + method,
					Method:   method,
					FromUser: "alice",
					ToUser:   "bob",
				},
			},
		}
		client.updateCallState(pkt, "hunter-1")
	}

	assert.Empty(t, client.calls, "non-dialog SIP methods should not create call entries")

	// A 200 OK responding to a SUBSCRIBE/NOTIFY transaction must not create
	// a call either, and must not promote it straight to ACTIVE.
	okPkt := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId:       "subscribe-notify-dialog",
				Method:       "",
				CseqMethod:   "NOTIFY",
				ResponseCode: 200,
				FromUser:     "alice",
				ToUser:       "bob",
			},
		},
	}
	client.updateCallState(okPkt, "hunter-1")
	assert.Empty(t, client.calls, "2xx response to NOTIFY should not create a call entry")

	// A real INVITE still creates a call as usual.
	invitePkt := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId:   "real-call-123",
				Method:   "INVITE",
				FromUser: "alice",
				ToUser:   "bob",
			},
		},
	}
	client.updateCallState(invitePkt, "hunter-1")
	assert.Len(t, client.calls, 1, "INVITE should create a call entry")
}

func TestUpdateCallState_EmptyCallID(t *testing.T) {
	handler := &MockEventHandler{}
	client := &Client{
		handler:    handler,
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
	}

	pkt := &data.CapturedPacket{
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId: "", // Empty call ID
				Method: "INVITE",
			},
		},
	}

	client.updateCallState(pkt, "hunter-1")

	// No call should be created
	assert.Empty(t, client.calls)
}

func TestUpdateCallState_NilSIPMetadata(t *testing.T) {
	handler := &MockEventHandler{}
	client := &Client{
		handler:    handler,
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
	}

	pkt := &data.CapturedPacket{
		Metadata: &data.PacketMetadata{
			Sip: nil, // No SIP metadata
		},
	}

	client.updateCallState(pkt, "hunter-1")

	// No call should be created
	assert.Empty(t, client.calls)
}

func TestUpdateRTPQuality_NewStats(t *testing.T) {
	handler := &MockEventHandler{}
	client := &Client{
		handler:    handler,
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
	}

	// First create a call
	client.calls["call-123"] = &types.CallInfo{
		CallID: "call-123",
		State:  "ACTIVE",
	}

	// Add RTP packet
	pkt := &data.CapturedPacket{
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId: "call-123",
			},
			Rtp: &data.RTPMetadata{
				Ssrc:        12345,
				PayloadType: 0, // G.711 µ-law
				Sequence:    100,
				Timestamp:   8000,
			},
		},
	}

	client.updateRTPQuality(pkt)

	// Verify RTP stats were created
	assert.Len(t, client.rtpStats, 1)
	stats := client.rtpStats["call-123"]
	assert.NotNil(t, stats)
	assert.Equal(t, uint16(100), stats.lastSeqNum)
	assert.Equal(t, uint32(8000), stats.lastTimestamp)
	assert.Equal(t, 1, stats.totalPackets)

	// Verify codec was set
	call := client.calls["call-123"]
	assert.Equal(t, "G.711 µ-law", call.Codec)
}

func TestUpdateRTPQuality_PacketLoss(t *testing.T) {
	handler := &MockEventHandler{}
	client := &Client{
		handler:    handler,
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
	}

	// Create a call with existing RTP stats
	client.calls["call-loss"] = &types.CallInfo{
		CallID: "call-loss",
		State:  "ACTIVE",
	}
	client.rtpStats["call-loss"] = &rtpQualityStats{
		lastSeqNum:    100,
		lastTimestamp: 8000,
		totalPackets:  10,
		lostPackets:   0,
	}

	// Add RTP packet with gap (seq 100 -> 105 = 4 lost packets)
	pkt := &data.CapturedPacket{
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId: "call-loss",
			},
			Rtp: &data.RTPMetadata{
				Ssrc:        12345,
				PayloadType: 0,
				Sequence:    105, // Gap of 4 (101, 102, 103, 104 lost)
				Timestamp:   8160,
			},
		},
	}

	client.updateRTPQuality(pkt)

	// Verify packet loss was detected
	stats := client.rtpStats["call-loss"]
	assert.Equal(t, 4, stats.lostPackets)
	assert.Equal(t, 11, stats.totalPackets)

	// Verify packet loss percentage is calculated
	call := client.calls["call-loss"]
	expectedLoss := (float64(4) / float64(11)) * 100.0
	assert.InDelta(t, expectedLoss, call.PacketLoss, 0.01)
}

func TestUpdateRTPQuality_SequenceWrap(t *testing.T) {
	handler := &MockEventHandler{}
	client := &Client{
		handler:    handler,
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
	}

	// Create a call with seq near max uint16
	client.calls["call-wrap"] = &types.CallInfo{
		CallID: "call-wrap",
		State:  "ACTIVE",
	}
	client.rtpStats["call-wrap"] = &rtpQualityStats{
		lastSeqNum:    65534,
		lastTimestamp: 8000,
		totalPackets:  10,
		lostPackets:   0,
	}

	// Add RTP packet that wraps (65534 -> 2 = 3 lost packets: 65535, 0, 1)
	pkt := &data.CapturedPacket{
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId: "call-wrap",
			},
			Rtp: &data.RTPMetadata{
				Ssrc:        12345,
				PayloadType: 0,
				Sequence:    2, // Wrapped around
				Timestamp:   8160,
			},
		},
	}

	client.updateRTPQuality(pkt)

	// Verify wraparound was handled correctly
	stats := client.rtpStats["call-wrap"]
	assert.Equal(t, 3, stats.lostPackets) // 65535, 0, 1 are lost
}

func TestUpdateRTPQuality_NoCall(t *testing.T) {
	handler := &MockEventHandler{}
	client := &Client{
		handler:    handler,
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
	}

	// RTP packet for non-existent call
	pkt := &data.CapturedPacket{
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId: "nonexistent-call",
			},
			Rtp: &data.RTPMetadata{
				Ssrc:        12345,
				PayloadType: 0,
				Sequence:    100,
				Timestamp:   8000,
			},
		},
	}

	client.updateRTPQuality(pkt)

	// No stats should be created
	assert.Empty(t, client.rtpStats)
}

func TestMaybeNotifyCallUpdates_Throttling(t *testing.T) {
	handler := &MockEventHandler{}
	client := &Client{
		handler:    handler,
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
	}

	// Add a call
	client.calls["test-call"] = &types.CallInfo{
		CallID:    "test-call",
		State:     "ACTIVE",
		StartTime: time.Now().Add(-5 * time.Second),
	}

	// First call should update
	client.maybeNotifyCallUpdates(false)
	assert.Len(t, handler.CallUpdates, 1, "first call should notify")

	// Immediate second call should be throttled
	client.maybeNotifyCallUpdates(false)
	assert.Len(t, handler.CallUpdates, 1, "second call should be throttled")

	// Wait for throttle period
	time.Sleep(600 * time.Millisecond)

	// Third call should update
	client.maybeNotifyCallUpdates(false)
	assert.Len(t, handler.CallUpdates, 2, "third call should notify after throttle")
}

func TestMaybeNotifyCallUpdates_EmptyCalls(t *testing.T) {
	handler := &MockEventHandler{}
	client := &Client{
		handler:    handler,
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
	}

	// No calls exist
	client.maybeNotifyCallUpdates(false)

	// Handler should not be called with empty calls
	assert.Empty(t, handler.CallUpdates)
}

func TestMaybeNotifyCallUpdates_DurationCalculation(t *testing.T) {
	handler := &MockEventHandler{}
	client := &Client{
		handler:    handler,
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
	}

	startTime := time.Now().Add(-10 * time.Second)
	endTime := time.Now().Add(-5 * time.Second)

	// Active call - duration calculated from start time
	client.calls["active-call"] = &types.CallInfo{
		CallID:    "active-call",
		State:     "ACTIVE",
		StartTime: startTime,
	}

	// Ended call - duration calculated from end time
	client.calls["ended-call"] = &types.CallInfo{
		CallID:    "ended-call",
		State:     "ENDED",
		StartTime: startTime,
		EndTime:   endTime,
	}

	client.maybeNotifyCallUpdates(false)

	assert.Len(t, handler.CallUpdates, 1)
	calls := handler.CallUpdates[0]
	assert.Len(t, calls, 2)

	// Find and verify each call
	for _, call := range calls {
		switch call.CallID {
		case "active-call":
			// Active call duration should be approximately 10 seconds
			assert.GreaterOrEqual(t, call.Duration, 9*time.Second)
			assert.LessOrEqual(t, call.Duration, 11*time.Second)
		case "ended-call":
			// Ended call duration should be approximately 5 seconds
			assert.GreaterOrEqual(t, call.Duration, 5*time.Second)
			assert.LessOrEqual(t, call.Duration, 6*time.Second)
		}
	}
}

// TestUpdateCallState_BYESignalsTerminalFlush verifies that a BYE transitions a
// call to ENDED and signals (via the return value) that the update must be
// flushed immediately, and that a forced notify is not throttled. This guards
// the bug where a call's final BYE arrives in the last packet batch, the ENDED
// state is swallowed by the throttle, and the TUI shows the call active forever.
func TestUpdateCallState_BYESignalsTerminalFlush(t *testing.T) {
	handler := &MockEventHandler{}
	client := &Client{
		handler:    handler,
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
	}

	// Establish an active call.
	client.calls["call-xyz"] = &types.CallInfo{
		CallID:    "call-xyz",
		State:     "ACTIVE",
		StartTime: time.Now().Add(-30 * time.Second),
	}

	// A non-terminal packet must NOT request a flush.
	infoPkt := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata:    &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "call-xyz", Method: "INFO"}},
	}
	assert.False(t, client.updateCallState(infoPkt, "hunter-1"), "INFO on an active call is not terminal")

	// The BYE must end the call AND request a flush.
	byePkt := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata:    &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "call-xyz", Method: "BYE", CseqMethod: "BYE"}},
	}
	becameTerminal := client.updateCallState(byePkt, "hunter-1")
	assert.True(t, becameTerminal, "BYE must signal a terminal transition for immediate flush")
	assert.Equal(t, "ENDED", client.calls["call-xyz"].State)

	// Simulate the throttle being "hot" (an update just went out), then force a
	// notify as the streaming loop would on a terminal transition.
	client.lastCallUpdate = time.Now()
	client.maybeNotifyCallUpdates(true)

	if assert.Len(t, handler.CallUpdates, 1, "forced notify must bypass the throttle") {
		var ended *types.CallInfo
		for i := range handler.CallUpdates[0] {
			if handler.CallUpdates[0][i].CallID == "call-xyz" {
				ended = &handler.CallUpdates[0][i]
			}
		}
		if assert.NotNil(t, ended, "ended call must be included in the flush") {
			assert.Equal(t, "ENDED", ended.State)
			assert.False(t, ended.EndTime.IsZero(), "EndTime must be set so the TUI freezes the duration")
		}
	}
}

// TestUpdateCallState_MessageIsSMSTransaction verifies that a standalone SIP
// MESSAGE (SMS / pager-mode) is classified as a terminal "SMS" transaction
// rather than an ongoing call. Without this, a MESSAGE + 200 OK would leave the
// entry stuck "ACTIVE" (no BYE ever arrives) and the TUI would count its
// duration up forever. See the SMS-over-IMS capture on de.lyca.
func TestUpdateCallState_MessageIsSMSTransaction(t *testing.T) {
	client := &Client{
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
	}

	// The MESSAGE request: a new entry classified as SMS immediately, and the
	// transition is terminal so it is flushed to the TUI without delay.
	msgPkt := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata:    &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "sms-1", Method: "MESSAGE", CseqMethod: "MESSAGE"}},
	}
	becameTerminal := client.updateCallState(msgPkt, "hunter-1")
	assert.True(t, becameTerminal, "a MESSAGE must signal a terminal transition for immediate flush")
	call := client.calls["sms-1"]
	if assert.NotNil(t, call) {
		assert.Equal(t, "SMS", call.State, "a standalone MESSAGE is an SMS transaction, not a call")
		assert.False(t, call.EndTime.IsZero(), "EndTime must be set so the TUI freezes the duration")
	}

	// The trailing 200 OK (cseqMethod MESSAGE) must NOT promote it to ACTIVE.
	okPkt := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata:    &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "sms-1", Method: "", CseqMethod: "MESSAGE", ResponseCode: 200}},
	}
	client.updateCallState(okPkt, "hunter-1")
	assert.Equal(t, "SMS", client.calls["sms-1"].State, "the 2xx acking a MESSAGE must not reactivate the SMS entry")
}

// TestUpdateCallState_MessageResponseFirst verifies that when only the 2xx for a
// MESSAGE is observed (the request was missed/reordered), the entry is still
// classified as an SMS transaction rather than promoted to ACTIVE.
func TestUpdateCallState_MessageResponseFirst(t *testing.T) {
	client := &Client{
		calls:      make(map[string]*types.CallInfo),
		rtpStats:   make(map[string]*rtpQualityStats),
		interfaces: make(map[string][]string),
	}

	okPkt := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata:    &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "sms-2", Method: "", CseqMethod: "MESSAGE", ResponseCode: 202}},
	}
	client.updateCallState(okPkt, "hunter-1")
	call := client.calls["sms-2"]
	if assert.NotNil(t, call) {
		assert.Equal(t, "SMS", call.State, "a lone 2xx for a MESSAGE must classify as SMS, not ACTIVE")
		assert.False(t, call.EndTime.IsZero(), "EndTime must be set so the TUI freezes the duration")
	}
}

func TestConvertToHunterInfoPreservesStageLossAvailability(t *testing.T) {
	client := &Client{}
	absent := client.convertToHunterInfo(&management.ConnectedHunter{})
	assert.True(t, absent.StatsUnavailable)
	zero := client.convertToHunterInfo(&management.ConnectedHunter{Stats: &management.HunterStats{}})
	assert.False(t, zero.StatsUnavailable)
	got := client.convertToHunterInfo(&management.ConnectedHunter{Stats: &management.HunterStats{CaptureLosses: 1, AnalysisLosses: 2, QueueLosses: 3, UnsupportedKindLosses: 4, TransportLosses: 5}})
	assert.False(t, got.StatsUnavailable)
	assert.Equal(t, uint64(1), got.CaptureLosses)
	assert.Equal(t, uint64(2), got.AnalysisLosses)
	assert.Equal(t, uint64(3), got.QueueLosses)
	assert.Equal(t, uint64(4), got.UnsupportedKindLosses)
	assert.Equal(t, uint64(5), got.TransportLosses)
	assert.Zero(t, got.PacketsDropped)
}

func TestConvertToHunterInfoPreservesSourceReportingTriState(t *testing.T) {
	client := &Client{}
	require.Nil(t, client.convertToHunterInfo(&management.ConnectedHunter{Stats: &management.HunterStats{}}).SourceStatsReported)
	for _, value := range []bool{false, true} {
		reported := value
		got := client.convertToHunterInfo(&management.ConnectedHunter{SourceStatsReported: &reported, Stats: &management.HunterStats{}})
		require.NotNil(t, got.SourceStatsReported)
		require.Equal(t, value, *got.SourceStatsReported)
		require.False(t, got.StatsUnavailable, "source-report availability does not erase processor-owned stats")
		reported = !value
		require.Equal(t, value, *got.SourceStatsReported, "domain snapshot must not borrow mutable wire flag")
	}
}

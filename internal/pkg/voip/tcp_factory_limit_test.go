package voip

import (
	"context"
	"sync"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSipStreamFactory_MaxStreamsCap verifies voip.max_streams rejects new
// streams once the cap is reached, instead of spawning goroutines without bound.
func TestSipStreamFactory_MaxStreamsCap(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxStreams = 1
	SetConfig(cfg)
	t.Cleanup(ResetConfigCache)

	factory := NewSipStreamFactory(context.Background(), NewLocalFileHandler(TestCallTracker(t))).(*sipStreamFactory)
	defer factory.Shutdown()
	require.Equal(t, 1, factory.config.MaxStreams)

	netFlow, _ := gopacket.FlowFromEndpoints(
		layers.NewIPEndpoint([]byte{10, 0, 0, 1}), layers.NewIPEndpoint([]byte{10, 0, 0, 2}))
	transportFlow, _ := gopacket.FlowFromEndpoints(
		layers.NewTCPPortEndpoint(5060), layers.NewTCPPortEndpoint(5060))

	first := factory.New(netFlow, transportFlow, &layers.TCP{}, nil)
	assert.IsType(t, &bufferedSIPStream{}, first, "first stream is under the cap")

	second := factory.New(netFlow, transportFlow, &layers.TCP{}, nil)
	assert.Nil(t, second, "stream past the cap is refused without a pool entry")
}

func TestSipStreamFactory_MaxStreamsCapIsAtomicAcrossShards(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxStreams = 2
	SetConfig(cfg)
	t.Cleanup(ResetConfigCache)

	factory := NewSipStreamFactory(context.Background(), NewLocalFileHandler(TestCallTracker(t))).(*sipStreamFactory)
	defer factory.Shutdown()

	netFlow, _ := gopacket.FlowFromEndpoints(
		layers.NewIPEndpoint([]byte{10, 0, 0, 1}), layers.NewIPEndpoint([]byte{10, 0, 0, 2}))
	transportFlow, _ := gopacket.FlowFromEndpoints(
		layers.NewTCPPortEndpoint(5060), layers.NewTCPPortEndpoint(5060))

	const attempts = 32
	start := make(chan struct{})
	results := make(chan reassembly.Stream, attempts)
	var wg sync.WaitGroup
	for range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- factory.New(netFlow, transportFlow, &layers.TCP{}, nil)
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	accepted := 0
	for stream := range results {
		if _, ok := stream.(*bufferedSIPStream); ok {
			accepted++
		}
	}
	assert.Equal(t, cfg.MaxStreams, accepted)
	assert.Equal(t, int64(cfg.MaxStreams), factory.GetActiveGoroutines())
}

func tcpStreamLimitTestNetwork(t *testing.T) gopacket.Flow {
	t.Helper()
	flow, err := gopacket.FlowFromEndpoints(
		layers.NewIPEndpoint([]byte{192, 0, 2, 1}), layers.NewIPEndpoint([]byte{192, 0, 2, 2}))
	require.NoError(t, err)
	return flow
}

func TestSipStreamFactory_SharedLimitIsAtomicAcrossFactories(t *testing.T) {
	cfg := *DefaultConfig()
	cfg.MaxStreams = 2
	cfg = WithSharedTCPStreamLimit(WithSIPRetention(cfg))
	first := NewSipStreamFactoryWithConfig(t.Context(), NewLocalFileHandler(TestCallTracker(t)), cfg, nil).(*sipStreamFactory)
	second := NewSipStreamFactoryWithConfig(t.Context(), NewLocalFileHandler(TestCallTracker(t)), cfg, nil).(*sipStreamFactory)
	t.Cleanup(func() { require.NoError(t, first.Shutdown()); require.NoError(t, second.Shutdown()) })

	network := tcpStreamLimitTestNetwork(t)
	transport, _ := gopacket.FlowFromEndpoints(layers.NewTCPPortEndpoint(15060), layers.NewTCPPortEndpoint(5060))
	const attempts = 32
	start := make(chan struct{})
	results := make(chan reassembly.Stream, attempts)
	for i := range attempts {
		factory := []*sipStreamFactory{first, second}[i%2]
		go func() {
			<-start
			results <- factory.New(network, transport, &layers.TCP{}, nil)
		}()
	}
	close(start)
	var accepted []reassembly.Stream
	for range attempts {
		if stream := <-results; stream != nil {
			accepted = append(accepted, stream)
		}
	}
	for _, stream := range accepted {
		defer stream.ReassemblyComplete(nil)
	}
	require.Len(t, accepted, cfg.MaxStreams)
	require.EqualValues(t, cfg.MaxStreams, first.GetActiveGoroutines()+second.GetActiveGoroutines())
}

func TestSipStreamFactory_SharedLimitReleasesOnlyAfterBothDirections(t *testing.T) {
	cfg := *DefaultConfig()
	cfg.MaxStreams = 1
	cfg = WithSharedTCPStreamLimit(WithSIPRetention(cfg))
	first := NewSipStreamFactoryWithConfig(t.Context(), NewLocalFileHandler(TestCallTracker(t)), cfg, nil).(*sipStreamFactory)
	second := NewSipStreamFactoryWithConfig(t.Context(), NewLocalFileHandler(TestCallTracker(t)), cfg, nil).(*sipStreamFactory)
	t.Cleanup(func() { require.NoError(t, first.Shutdown()); require.NoError(t, second.Shutdown()) })
	network := tcpStreamLimitTestNetwork(t)
	transport, _ := gopacket.FlowFromEndpoints(layers.NewTCPPortEndpoint(15060), layers.NewTCPPortEndpoint(5060))
	left := first.New(network, transport, &layers.TCP{}, nil).(*bufferedSIPStream)
	defer left.ReassemblyComplete(nil)
	left.cancel()
	<-left.workerDone
	require.EqualValues(t, 1, first.GetActiveGoroutines())
	require.Zero(t, second.GetActiveGoroutines())
	require.Nil(t, second.New(network, transport, &layers.TCP{}, nil))

	left.reverse.cancel()
	<-left.reverse.workerDone
	require.Zero(t, first.GetActiveGoroutines())
	right := second.New(network, transport, &layers.TCP{}, nil).(*bufferedSIPStream)
	require.EqualValues(t, 1, second.GetActiveGoroutines())
	require.False(t, left.rearm(), "an idle connection cannot rearm while another domain has the slot")
	require.Zero(t, first.GetActiveGoroutines())
	right.ReassemblyComplete(nil)
	<-right.workerDone
	<-right.reverse.workerDone
	require.True(t, left.rearm())
	require.EqualValues(t, 1, first.GetActiveGoroutines())
}

func TestSipStreamFactory_SharedLimitRollsBackRetentionRefusal(t *testing.T) {
	cfg := *DefaultConfig()
	cfg.MaxStreams = 1
	cfg = WithSharedTCPStreamLimit(cfg)
	second := NewSipStreamFactoryWithConfig(t.Context(), NewLocalFileHandler(TestCallTracker(t)), cfg, nil).(*sipStreamFactory)
	t.Cleanup(func() { require.NoError(t, second.Shutdown()) })
	network := tcpStreamLimitTestNetwork(t)
	transport, _ := gopacket.FlowFromEndpoints(layers.NewTCPPortEndpoint(15060), layers.NewTCPPortEndpoint(5060))
	cfg.SIPRetention = sipretention.New(1, 1)
	var admitted reassembly.Stream
	cfg.OnSIPRetentionError = func(err error) {
		require.Error(t, err)
		admitted = second.New(network, transport, &layers.TCP{}, nil)
	}
	first := NewSipStreamFactoryWithConfig(t.Context(), NewLocalFileHandler(TestCallTracker(t)), cfg, nil).(*sipStreamFactory)
	t.Cleanup(func() { require.NoError(t, first.Shutdown()) })
	require.Nil(t, first.New(network, transport, &layers.TCP{}, nil))
	require.Zero(t, first.GetActiveGoroutines())
	require.NotNil(t, admitted, "retention refusal returns the shared slot before diagnostics")
	admitted.ReassemblyComplete(nil)
}

// TestSipStreamFactory_UnlimitedByDefault verifies the cap is opt-in.
func TestSipStreamFactory_UnlimitedByDefault(t *testing.T) {
	ResetConfigCache()
	factory := NewSipStreamFactory(context.Background(), NewLocalFileHandler(TestCallTracker(t))).(*sipStreamFactory)
	defer factory.Shutdown()

	assert.Zero(t, factory.config.MaxStreams)
}

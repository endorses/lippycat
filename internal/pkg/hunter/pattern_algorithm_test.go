//go:build all

package hunter

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/ahocorasick"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func TestHunterPatternAlgorithmRejectedBeforeProviderOrStores(t *testing.T) {
	root := filepath.Join(t.TempDir(), "uncreated")
	called := false
	config := Config{HunterID: "pattern", ProcessorAddr: "processor:55555", PatternAlgorithm: "PRIVATE-wrong", EventSpoolDir: root}
	config.CaptureInterfaces = emptyPathCaptureInterfaces(t)
	original := config.CaptureInterfaces
	config.CaptureInterfaces = func() []pcaptypes.PcapInterface { called = true; return original() }
	h, err := New(config)
	require.Nil(t, h)
	require.ErrorContains(t, err, "voip.pattern_algorithm")
	require.NotContains(t, err.Error(), "PRIVATE")
	require.False(t, called)
	_, err = os.Stat(root)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestHunterStartupUsesConfiguredPatternAlgorithm(t *testing.T) {
	for _, accelerated := range []bool{false, true} {
		for _, algorithm := range []gpuaccel.PatternAlgorithm{gpuaccel.PatternAlgorithmAuto, gpuaccel.PatternAlgorithmLinear, gpuaccel.PatternAlgorithmAhoCorasick} {
			name := string(algorithm) + "/cpu"
			if accelerated {
				name += "-simd"
			}
			t.Run(name, func(t *testing.T) {
				peer := &initializationBarrierPeer{registration: make(chan struct{}, 1), accept: make(chan struct{}), packets: make(chan *data.PacketBatch, 1)}
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				server := grpc.NewServer()
				management.RegisterManagementServiceServer(server, peer)
				data.RegisterDataServiceServer(server, peer)
				served := make(chan error, 1)
				go func() { served <- server.Serve(listener) }()
				t.Cleanup(func() { server.Stop(); require.NoError(t, <-served) })
				h, err := New(Config{HunterID: "pattern", ProcessorAddr: listener.Addr().String(), CaptureInterfaces: emptyPathCaptureInterfaces(t), PatternAlgorithm: algorithm, EnableVoIPFilter: accelerated, GPUBackend: "cpu-simd", GPUBatchSize: 8})
				require.NoError(t, err)
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan error, 1)
				go func() { done <- h.Start(ctx) }()
				t.Cleanup(func() {
					cancel()
					result := <-done
					require.ErrorIs(t, result, huntershutdown.ErrIncompleteDelivery, "the registration barrier deliberately never accepts transport")
					require.ErrorIs(t, result, forwarding.ErrDeliveryIncomplete)
					var outcome *huntershutdown.Error
					require.ErrorAs(t, result, &outcome)
					require.True(t, outcome.OwnerJoined)
					require.NoError(t, h.terminalError())
					require.NoError(t, h.Close())
				})
				select {
				case <-peer.registration:
				case <-time.After(5 * time.Second):
					t.Fatal("hunter did not install its matcher before registration")
				}
				af := h.applicationFilter
				require.NotNil(t, af)
				require.Equal(t, accelerated, af.enabled)
				for _, pattern := range []string{"alice", "bob"} {
					require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "selected", Enabled: true, Type: management.FilterType_FILTER_SIP_USER, Pattern: pattern}}))
					expected := ahocorasick.Algorithm(algorithm)
					selected := expected
					if expected == ahocorasick.AlgorithmAuto {
						selected = ahocorasick.AlgorithmLinear
					}
					for _, matcher := range []*ahocorasick.BufferedMatcher{af.acMatcher, af.phoneACMatcher, af.sipURIMatcher} {
						require.Equal(t, expected, matcher.GetAlgorithm())
					}
					require.Equal(t, selected, af.acMatcher.GetSelectedAlgorithm())
					require.True(t, af.MatchPacket(matcherSnapshotSIPPacket(t, pattern)))
				}
			})
		}
	}
}

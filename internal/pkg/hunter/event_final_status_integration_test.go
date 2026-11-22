//go:build all

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/stretchr/testify/require"
)

// This runs the actual Hunter.Start lifetime and real registered processor.
// The failed final event has no later event to carry its exact loss metadata.
func TestActualRunPublishesSettledTerminalLossBeforeControlRetires(t *testing.T) {
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	receiver := startFailoverProcessor(t, processor.Config{ProcessorID: "loss-status-receiver", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(t.TempDir(), "managed", "filters.yaml"), TLSEnabled: true, TLSClientAuth: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, EventIngressProfile: "memory_only", EventQueueSize: 32, GracefulShutdownTimeout: 100 * time.Millisecond}, pair, roots, events.KindDNS)
	directory := filepath.Join(t.TempDir(), "sender")
	h, err := New(Config{CaptureInterfaces: emptyPathCaptureInterfaces(t), HunterID: "terminal-loss-edge", ProcessorAddr: receiver.address, ForwardMode: "events", EventDeliveryProfile: "memory_only", EventSpoolDir: directory, BufferSize: 8, BatchSize: 1, NoFilterPolicy: "allow", SendTimeout: time.Second, TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, Failover: failover.Config{AttemptTimeout: time.Second, RetryInitial: time.Millisecond, RetryMax: time.Millisecond}})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Start(ctx) }()
	var result error
	joined := false
	stop := sync.OnceFunc(func() {
		cancel()
		if !joined {
			select {
			case result = <-done:
				joined = true
			case <-time.After(10 * time.Second):
				t.Error("terminal hunter did not join")
			}
		}
		require.NoError(t, h.Close())
	})
	t.Cleanup(stop)
	require.Eventually(t, func() bool { return h.statsCollector.ToProto(0).GetProcessorSelection().GetState() == "connected" }, 5*time.Second, time.Millisecond)
	// Registration/ingress readiness precedes the heartbeat worker's lane
	// installation. This scenario requires an acknowledged control owner before
	// fault injection; freezing an absent lane is valid but cannot publish status.
	heartbeatContext, heartbeatCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer heartbeatCancel()
	require.NoError(t, h.connectionManager.PublishHeartbeat(heartbeatContext))
	// Keep the spool's actual lock/FD ownership intact while making a new record
	// impossible to create. This is a real uncommitted storage failure.
	require.NoError(t, os.Rename(directory, directory+"-unavailable"))
	h.eventMu.RLock()
	dispatcher := h.eventDispatcher
	h.eventMu.RUnlock()
	require.True(t, dispatcher.Enqueue(terminalFaultDNSEvent("last-failed-event.test")))
	select {
	case result = <-done:
		joined = true
	case <-time.After(10 * time.Second):
		t.Fatal("terminal source cancellation did not settle and publish")
	}
	require.ErrorIs(t, result, os.ErrNotExist)
	require.ErrorIs(t, result, h.terminalError(), "typed shutdown outcome must retain the first source cause")
	require.NoError(t, ctx.Err(), "terminal producer cancellation is separate from caller/control cancellation")
	status, err := receiver.client.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: h.config.HunterID})
	require.NoError(t, err)
	require.Len(t, status.Hunters, 1)
	remote := status.Hunters[0].Stats.EventLossStatus
	require.NotNil(t, remote, "final actual registration heartbeat must reach processor status")
	require.EqualValues(t, 1, remote.Version)
	require.Equal(t, h.config.HunterID, remote.SourceNodeId)
	require.NotNil(t, remote.Producer)
	require.True(t, remote.Producer.Terminal)
	require.Len(t, remote.Producer.LocalPending, 1)
	require.EqualValues(t, 1, remote.Producer.LocalPending[0].ExactEvents)
	require.Zero(t, remote.Producer.LocalPending[0].CountOnly)
	require.False(t, remote.Producer.Spool.Closed, "final report precedes ownership release")
	select {
	case event := <-receiver.sink.received:
		t.Fatalf("uncommitted failed event was delivered: %v", event)
	default:
	}
}

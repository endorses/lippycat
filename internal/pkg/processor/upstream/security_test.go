package upstream

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
)

func TestUpstreamSecurityRejectsBeforeEndpointCallbackAndPool(t *testing.T) {
	for _, production := range []string{"TRUE", " TrUe ", "SECRET-invalid"} {
		t.Run(production, func(t *testing.T) {
			t.Setenv("LIPPYCAT_PRODUCTION", "")
			var callbacks atomic.Int32
			manager := NewManager(Config{Address: "127.0.0.1:1", OnEndpoint: func(context.Context, failover.Endpoint) error { callbacks.Add(1); return nil }}, nil)
			t.Cleanup(manager.Disconnect)
			t.Setenv("LIPPYCAT_PRODUCTION", production)
			for _, connect := range []func() error{manager.Start, manager.connectAndRegister, manager.connectNext} {
				err := connect()
				require.ErrorContains(t, err, "LIPPYCAT_PRODUCTION")
				require.NotContains(t, err.Error(), "SECRET")
			}
			require.Zero(t, callbacks.Load())
			require.Zero(t, manager.GetPoolStats().TotalConnections)
			require.False(t, manager.IsConnected())
		})
	}
}

func TestUpstreamSecurityRechecksQueuedPacketSend(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	manager := NewManager(Config{}, nil)
	t.Cleanup(manager.Disconnect)
	stream := &detectingStream{}
	generation := startTestGeneration(manager, stream, 1)
	t.Setenv("LIPPYCAT_PRODUCTION", "TRUE")
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}}}}
	require.False(t, manager.TryForward(batch))
	// This represents a batch already admitted before a policy change. The
	// sender must check again rather than trusting queue admission.
	generation.queue <- batch
	select {
	case <-generation.ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("rejected generation was not cancelled")
	}
	generation.wg.Wait()
	require.Zero(t, stream.sends.Load())
	require.Equal(t, uint64(2), manager.DroppedPackets())
}

func TestUpstreamSecurityEventRecoveryRejectsBeforeSpoolEffects(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	manager := NewManager(Config{ForwardMode: "events"}, nil)
	t.Cleanup(manager.Disconnect)
	root := filepath.Join(privateUpstreamSpoolRoot(t), "must-not-exist")
	t.Setenv("LIPPYCAT_PRODUCTION", "TRUE")
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: root, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY})
	require.Nil(t, router)
	require.ErrorContains(t, err, "plaintext")
	_, err = os.Stat(root)
	require.ErrorIs(t, err, os.ErrNotExist)

	// A real recovered producer spool is left untouched: opening it would
	// normalize/validate its files and could change custody state.
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	root = privateUpstreamSpoolRoot(t)
	router, err = NewEventRouter(manager, EventRouterConfig{SpoolDirectory: root, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY})
	require.NoError(t, err)
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS("node", "30313233343536373839616263646566", 1)))
	require.NoError(t, router.Close(context.Background()))
	records, err := filepath.Glob(filepath.Join(root, "*", "*", "*.eventbatch"))
	require.NoError(t, err)
	require.Len(t, records, 1)
	require.NoError(t, os.WriteFile(records[0], []byte("SECRET-corrupt-record"), 0600))
	before, err := os.ReadFile(records[0])
	require.NoError(t, err)
	t.Setenv("LIPPYCAT_PRODUCTION", "TRUE")
	router, err = NewEventRouter(manager, EventRouterConfig{SpoolDirectory: root, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY})
	require.Nil(t, router)
	require.ErrorContains(t, err, "plaintext", "policy must precede even corrupt recovered spool parsing")
	after, err := os.ReadFile(records[0])
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestUpstreamSecurityStopsFutureEventRouteCreation(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	manager := NewManager(Config{ForwardMode: "events"}, nil)
	t.Cleanup(manager.Disconnect)
	root := filepath.Join(privateUpstreamSpoolRoot(t), "must-not-exist")
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: root, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	before := destinationOwnerTree(t, root)
	t.Setenv("LIPPYCAT_PRODUCTION", "TRUE")
	require.ErrorContains(t, router.HandleEvent(context.Background(), routedDNS("node", "30313233343536373839616263646566", 1)), "plaintext")
	require.Empty(t, router.routes)
	require.Equal(t, before, destinationOwnerTree(t, root), "transport rejection must not create producer children or mutate owner metadata")
}

func TestUpstreamSecurityDoesNotRequireClientCertificate(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "TRUE")
	manager := NewManager(Config{TLSEnabled: true}, nil)
	t.Cleanup(manager.Disconnect)
	require.NoError(t, manager.validateConfiguredTransport())
}

func TestUpstreamConfiguredErrorPrecedesEventSpoolRecovery(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	manager := NewManager(Config{ForwardMode: "events", Endpoints: []failover.Endpoint{{Address: "127.0.0.1:55555", TLSServerName: "processor.example"}}}, nil)
	t.Cleanup(manager.Disconnect)
	require.ErrorContains(t, manager.configErr, "tls_server_name requires TLS")

	missing := filepath.Join(privateUpstreamSpoolRoot(t), "must-not-exist")
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: missing})
	require.Nil(t, router)
	require.ErrorIs(t, err, manager.configErr)
	_, err = os.Stat(missing)
	require.ErrorIs(t, err, os.ErrNotExist)

	// Keep an existing session spool locked. Entering recovery would attempt
	// another Open and fail on its lock instead of returning the config error.
	root := privateUpstreamSpoolRoot(t)
	directory := filepath.Join(root, "node", "session")
	spool, err := eventspool.Open(eventspool.Config{Directory: directory})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	beforeStatus := spool.Status()
	beforeFiles, err := os.ReadDir(directory)
	require.NoError(t, err)
	router, err = NewEventRouter(manager, EventRouterConfig{SpoolDirectory: root, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY})
	require.Nil(t, router)
	require.ErrorIs(t, err, manager.configErr)
	require.Equal(t, beforeStatus, spool.Status())
	afterFiles, err := os.ReadDir(directory)
	require.NoError(t, err)
	require.Equal(t, beforeFiles, afterFiles)
}

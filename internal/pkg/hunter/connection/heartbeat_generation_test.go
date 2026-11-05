//go:build hunter || all

package connection

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

func TestHeartbeatGenerationRegistrationNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version uint32
		size    int
		valid   bool
	}{
		{"legacy", 0, 0, true},
		{"v1", heartbeat.Version, heartbeat.GenerationSize, true},
		{"legacy_nonce", 0, heartbeat.GenerationSize, false},
		{"missing_nonce", heartbeat.Version, 0, false},
		{"short_nonce", heartbeat.Version, heartbeat.GenerationSize - 1, false},
		{"long_nonce", heartbeat.Version, heartbeat.GenerationSize + 1, false},
		{"unknown_version", heartbeat.Version + 1, heartbeat.GenerationSize, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, client := newLegacyProcessorManager("packets", false)
			client.response.HeartbeatGenerationVersion = tc.version
			client.response.HeartbeatGeneration = bytes.Repeat([]byte{0x42}, tc.size)
			// Failed renegotiation must not leave a prior successful token ready.
			m.registration = &management.RegistrationResponse{Accepted: true}
			m.heartbeatGeneration = bytes.Repeat([]byte{0x21}, heartbeat.GenerationSize)
			err := m.register()
			require.Equal(t, heartbeat.Version, client.request.HeartbeatGenerationVersion)
			if !tc.valid {
				require.ErrorContains(t, err, "heartbeat generation selection")
				require.Nil(t, m.registration)
				require.Empty(t, m.heartbeatGeneration)
				require.Empty(t, m.modeReady, "invalid tuple must not activate ingress")
				return
			}
			require.NoError(t, err)
			want := bytes.Clone(client.response.HeartbeatGeneration)
			if len(want) > 0 {
				client.response.HeartbeatGeneration[0] ^= 0xff
			}
			require.True(t, bytes.Equal(want, m.heartbeatGeneration), "registration response buffer must not remain borrowed")
		})
	}
}

type generationHeartbeatPeer struct {
	management.UnimplementedManagementServiceServer
	reports chan *management.HunterHeartbeat
}

func (p *generationHeartbeatPeer) Heartbeat(stream management.ManagementService_HeartbeatServer) error {
	for {
		hb, err := stream.Recv()
		if err != nil {
			return err
		}
		select {
		case p.reports <- proto.Clone(hb).(*management.HunterHeartbeat):
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
		if err := stream.Send(&management.ProcessorHeartbeat{TimestampNs: hb.TimestampNs}); err != nil {
			return err
		}
	}
}

func TestHeartbeatWorkerRetainsRegistrationOwnerAndCleanupResets(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	peer := &generationHeartbeatPeer{reports: make(chan *management.HunterHeartbeat, 2)}
	server := grpc.NewServer()
	management.RegisterManagementServiceServer(server, peer)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-served) })
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ticks := make(chan time.Time)
	original := bytes.Repeat([]byte{0x34}, heartbeat.GenerationSize)
	m := &Manager{ctx: ctx, connCtx: ctx, connCancel: cancel, config: Config{HunterID: "registered-owner"},
		statsCollector: &mockStatsCollector{}, filterManager: &mockFilterManager{},
		mgmtClient: management.NewManagementServiceClient(conn), heartbeatTicks: ticks,
		registration: &management.RegistrationResponse{Accepted: true}, heartbeatGeneration: bytes.Clone(original)}
	m.generation.Store(7)
	m.setSelection("connected", "", "")
	owner := m.snapshotHeartbeatOwner()
	// Replacement fields may change before the old goroutine is scheduled.
	// The worker must never send another registration's identity or client.
	m.heartbeatGeneration[0] ^= 0xff
	m.config.HunterID = "successor-owner"
	m.mgmtClient = nil
	m.generation.Store(8)
	m.connWg.Add(1)
	go m.sendHeartbeatsFor(owner)
	t.Cleanup(func() { cancel(); m.connWg.Wait() })
	for range 2 {
		select {
		case ticks <- time.Now():
		case <-time.After(3 * time.Second):
			t.Fatal("worker did not accept tick")
		}
		select {
		case hb := <-peer.reports:
			require.Equal(t, "registered-owner", hb.HunterId)
			require.Equal(t, original, hb.HeartbeatGeneration)
		case <-time.After(3 * time.Second):
			t.Fatal("heartbeat not received")
		}
	}
	// An old worker failure must not disconnect the successor generation.
	m.markGenerationDisconnected(owner.generation)
	require.NoError(t, ctx.Err())
	require.False(t, m.reconnecting)
	cancel()
	m.cleanup()
	require.Nil(t, m.registration)
	require.Empty(t, m.heartbeatGeneration)
}

func TestRejectedRegistrationClearsHeartbeatGeneration(t *testing.T) {
	m, client := newLegacyProcessorManager("packets", false)
	client.response.Accepted = false
	m.heartbeatGeneration = bytes.Repeat([]byte{1}, heartbeat.GenerationSize)
	require.Error(t, m.register())
	require.Empty(t, m.heartbeatGeneration)
}

// Keep the frozen owner's context independent of a later stored context too.
func TestHeartbeatOwnerContextIsDetachedFromSuccessor(t *testing.T) {
	old, cancelOld := context.WithCancel(context.Background())
	defer cancelOld()
	m := &Manager{connCtx: old}
	owner := m.snapshotHeartbeatOwner()
	next, cancelNext := context.WithCancel(context.Background())
	defer cancelNext()
	m.connCtx = next
	cancelOld()
	require.ErrorIs(t, owner.ctx.Err(), context.Canceled)
	require.NoError(t, m.connCtx.Err())
}

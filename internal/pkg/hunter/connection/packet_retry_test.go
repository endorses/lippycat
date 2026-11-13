//go:build hunter || all

package connection

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func retirementRetryConfig(c *Config) {
	c.PacketPassRetryAllowed = func() bool { return true }
	c.PacketPassRetryTimeout = time.Second
}

func TestRetiringPacketRetryJoinsPayloadAndPreservesOriginalAuthority(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var once sync.Once
	m, peer := finitePassConnection(t, func(*data.StreamControl) { once.Do(func() { close(entered); <-release }) }, &allowed, retirementRetryConfig)
	old := m.GetForwardingManager()
	pass := m.packetPassSnapshot()
	generation := m.generation.Load()
	registration := m.registration
	source := m.sourceContext()
	_, err := old.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte{1}})
	require.NoError(t, err)
	old.SendBatch()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("receiver callback not entered")
	}
	allowed.Store(false)
	m.markPacketPassDisconnected(pass, generation)
	require.Error(t, pass.ctx.Err())
	require.Same(t, old, m.GetForwardingManager(), "retry must join old callback before successor publication")
	require.EqualValues(t, 1, peer.probes.Load())
	unblock()
	require.Eventually(t, func() bool { return m.GetForwardingManager() != old }, time.Second, time.Millisecond)
	require.Same(t, registration, m.registration)
	require.Same(t, source, m.sourceContext())
	require.NoError(t, source.Err())
	require.Equal(t, generation, m.generation.Load())
	require.EqualValues(t, 1, peer.registrations.Load())
	require.EqualValues(t, 2, peer.probes.Load())
	require.False(t, allowed.Load(), "payload recovery cannot refresh capture authority")
	// Stale old controls cannot cancel or replace their successor.
	next := m.packetPassSnapshot()
	m.markPacketPassDisconnected(pass, generation)
	require.Same(t, next, m.packetPassSnapshot())
	require.NoError(t, next.ctx.Err())
}

func TestRetiringPacketRetryHonorsSetupDeadlineWithoutRenewingRegistration(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	var opens atomic.Uint32
	setupEntered, setupJoined := make(chan struct{}), make(chan struct{})
	m, peer := finitePassConnection(t, nil, &allowed, func(c *Config) {
		retirementRetryConfig(c)
		c.PacketPassRetryTimeout = 50 * time.Millisecond
		c.OpenPacketStream = func(lifetime, setup context.Context, conn grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
			if opens.Add(1) == 1 {
				return data.NewDataServiceClient(conn).StreamPackets(lifetime)
			}
			close(setupEntered)
			<-setup.Done()
			close(setupJoined)
			return nil, setup.Err()
		}
	})
	m.markPacketPassDisconnected(m.packetPassSnapshot(), m.generation.Load())
	select {
	case <-setupEntered:
	case <-time.After(time.Second):
		t.Fatal("replacement setup not entered")
	}
	select {
	case <-setupJoined:
	case <-time.After(time.Second):
		t.Fatal("replacement ignored operation deadline")
	}
	require.Eventually(t, func() bool { return m.Status().State == "terminal" || m.Status().State == "stopped" }, time.Second, time.Millisecond)
	require.EqualValues(t, 1, peer.registrations.Load())
	require.EqualValues(t, 1, peer.probes.Load(), "failed setup cannot admit a successor")
}

func TestFinitePacketSettlementAllowsSameRegistrationPayloadRetry(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	m, peer := finitePassConnection(t, nil, &allowed, retirementRetryConfig)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	rotated := false
	_, err := m.ReplacePacketPass(ctx, func(ctx context.Context, old *forwarding.Manager) error {
		m.markPacketPassDisconnected(m.packetPassSnapshot(), m.generation.Load())
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for m.GetForwardingManager() == old {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
			}
		}
		return nil
	}, func(context.Context) error { rotated = true; return nil })
	require.NoError(t, err)
	require.True(t, rotated)
	require.EqualValues(t, 1, peer.registrations.Load())
	require.EqualValues(t, 3, peer.probes.Load(), "original, same-identity retry, next capture identity")
}

func TestFinitePacketFailureAfterSettlementFreezesTransition(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	m, peer := finitePassConnection(t, nil, &allowed)
	m.packetOperationMu.Lock()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	settled := false
	_, err := m.ReplacePacketPass(ctx, func(context.Context, *forwarding.Manager) error { settled = true; return nil }, func(context.Context) error { t.Error("rotation passed blocked replacement boundary"); return nil })
	m.packetOperationMu.Unlock()
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.True(t, settled)
	require.Equal(t, "terminal", m.Status().State)
	require.EqualValues(t, 1, peer.registrations.Load())
}

func TestFinitePacketSettlementRejectsChangedRegistration(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	m, peer := finitePassConnection(t, nil, &allowed)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := m.ReplacePacketPass(ctx, func(context.Context, *forwarding.Manager) error { m.generation.Add(1); return nil }, func(context.Context) error { t.Error("rotation adopted changed registration"); return nil })
	require.ErrorContains(t, err, "registration changed")
	require.Equal(t, "terminal", m.Status().State)
	require.EqualValues(t, 1, peer.registrations.Load())
}

func TestSealedPacketSharedControlFailureIsTerminalWithoutRegistrationRenewal(t *testing.T) {
	var allowed, sealed atomic.Bool
	allowed.Store(true)
	m, peer := finitePassConnection(t, nil, &allowed, func(c *Config) { retirementRetryConfig(c); c.PacketPassRetryAllowed = sealed.Load })
	generation := m.generation.Load()
	sealed.Store(true)
	m.markGenerationDisconnected(generation - 1)
	require.Equal(t, "connected", m.Status().State, "stale control cannot terminate current registration")
	m.markGenerationDisconnected(generation)
	require.Equal(t, "terminal", m.Status().State)
	require.EqualValues(t, 1, peer.registrations.Load())
}

func TestUnsealedPacketSharedControlFailureRetainsOrdinaryReconnect(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	m, peer := finitePassConnection(t, nil, &allowed, func(c *Config) { c.PacketPassRetryAllowed = func() bool { return false } })
	generation := m.generation.Load()
	m.markGenerationDisconnected(generation)
	require.Eventually(t, func() bool { return peer.registrations.Load() == 2 && m.Status().State == "connected" }, 2*time.Second, time.Millisecond)
	require.Greater(t, m.generation.Load(), generation)
}

func TestFailedSuccessorCleanupJoinsCallbackOutsidePolicyGate(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	entered, release, callbackJoined := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var m *Manager
	var callbackErr error
	m, _ = finitePassConnection(t, func(*data.StreamControl) {
		close(entered)
		<-release
		_, callbackErr = m.WithForwardingManager(func(context.Context, *forwarding.Manager) error { return nil })
		close(callbackJoined)
	}, &allowed)
	previous := m.GetForwardingManager()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	next, err := m.ReplacePacketPass(ctx, func(context.Context, *forwarding.Manager) error { return nil }, func(context.Context) error { return nil })
	require.NoError(t, err)
	_, err = next.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte{1}})
	require.NoError(t, err)
	next.SendBatch()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("successor callback did not enter")
	}
	cleaned := make(chan error, 1)
	go func() {
		m.packetOperationMu.Lock()
		defer m.packetOperationMu.Unlock()
		cleaned <- m.closeFailedPacketPass(previous)
	}()
	require.Eventually(t, func() bool { return m.packetPassSnapshot().ctx.Err() != nil }, time.Second, time.Millisecond)
	select {
	case <-cleaned:
		t.Fatal("cleanup overtook active successor callback")
	default:
	}
	unblock()
	select {
	case err := <-cleaned:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("failed successor cleanup deadlocked its policy callback")
	}
	<-callbackJoined
	require.NoError(t, callbackErr)
}

func TestSealDuringEndpointSetupRefusesRegistrationRenewal(t *testing.T) {
	var allowed, sealed atomic.Bool
	allowed.Store(true)
	var attempts atomic.Uint32
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	m, peer := finitePassConnection(t, nil, &allowed, func(c *Config) {
		c.PacketPassRetryAllowed = sealed.Load
		c.OnEndpoint = func(ctx context.Context, _ failover.Endpoint) error {
			if attempts.Add(1) == 2 {
				close(entered)
				select {
				case <-release:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		}
	})
	m.markGenerationDisconnected(m.generation.Load())
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("second endpoint setup did not enter")
	}
	require.NoError(t, m.WithPacketRetirementSeal(t.Context(), func() error { sealed.Store(true); return nil }))
	unblock()
	require.Eventually(t, func() bool { return m.Status().State == "terminal" }, time.Second, time.Millisecond)
	require.EqualValues(t, 1, peer.registrations.Load(), "seal during setup must prevent the actual registration RPC")
}

type heldRegistrationClient struct {
	management.ManagementServiceClient
	entered chan struct{}
	release chan struct{}
}

func (c *heldRegistrationClient) RegisterHunter(ctx context.Context, _ *management.HunterRegistration, _ ...grpc.CallOption) (*management.RegistrationResponse, error) {
	close(c.entered)
	select {
	case <-c.release:
		return nil, status.Error(codes.Unavailable, "registration test release")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestDurableSealAndActualRegistrationRPCShareAdmissionGate(t *testing.T) {
	client := &heldRegistrationClient{entered: make(chan struct{}), release: make(chan struct{})}
	m := New(Config{HunterID: "registration-gate"}, stats.New(), &mockFilterManager{}, nil, nil, nil)
	m.ctx = t.Context()
	m.mgmtClient = client
	result := make(chan error, 1)
	go func() { result <- m.register() }()
	select {
	case <-client.entered:
	case <-time.After(time.Second):
		t.Fatal("registration RPC did not enter")
	}
	if m.registrationAdmissionMu.TryLock() {
		m.registrationAdmissionMu.Unlock()
		t.Fatal("actual registration RPC released retirement admission gate")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	sealed := false
	require.ErrorIs(t, m.WithPacketRetirementSeal(ctx, func() error { sealed = true; return nil }), context.Canceled)
	require.False(t, sealed)
	close(client.release)
	require.Error(t, <-result)
	require.NoError(t, m.WithPacketRetirementSeal(t.Context(), func() error { sealed = true; return nil }))
	require.True(t, sealed)
}

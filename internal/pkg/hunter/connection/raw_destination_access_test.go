//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func rawAccessFixture(t *testing.T, attempt PacketAccessAttempt) (*Manager, context.Context) {
	t.Helper()
	m := New(Config{}, nil, nil, nil, nil, nil)
	m.ctx, m.cancel = context.WithCancel(t.Context())
	m.connCtx, m.connCancel = context.WithCancel(m.ctx)
	m.generation.Store(1)
	m.packetContext()
	m.stream = &widthProbeStream{control: &data.StreamControl{}}
	m.packetStreamOwner = &packetStreamOwner{}
	m.config.PreparePacketAccess = func(data.DataService_StreamPacketsClient) (PacketAccessAttempt, error) { return attempt, nil }
	setup, cancel := context.WithTimeout(m.ctx, time.Second)
	t.Cleanup(func() { cancel(); m.connCancel(); m.cancel() })
	return m, setup
}

func TestRawAccessRejectsStaleOwnershipWithoutCommit(t *testing.T) {
	for _, changed := range []string{"generation", "connection", "pass", "stream", "cancel", "reconnecting"} {
		t.Run(changed, func(t *testing.T) {
			commits := 0
			m, setup := rawAccessFixture(t, PacketAccessAttempt{
				Authenticate: func(context.Context, grpc.ClientConnInterface) (destinationaccess.Reason, error) { return "", nil },
				Accepted:     func() error { commits++; return nil },
				Rejected:     func(destinationaccess.Reason) error { commits++; return nil },
			})
			owner, err := m.preparePacketAccess(setup, nil)
			require.NoError(t, err)
			switch changed {
			case "generation":
				m.generation.Add(1)
			case "connection":
				m.connCtx = context.WithValue(m.connCtx, struct{}{}, "replacement")
			case "pass":
				ctx, cancel := context.WithCancel(m.connCtx)
				defer cancel()
				m.packetPass = &packetPass{ctx: ctx, cancel: cancel}
			case "stream":
				m.packetStreamOwner = &packetStreamOwner{}
			case "cancel":
				m.cancelPacketPass(owner.pass)
			case "reconnecting":
				m.reconnecting = true
			}
			require.ErrorIs(t, m.authenticatePacketAccess(setup, owner), context.Canceled)
			require.Zero(t, commits)
		})
	}
}

func TestRawAccessCommitPinsAllOwnersAndRejectCancelsBeforeCallback(t *testing.T) {
	for _, reason := range []destinationaccess.Reason{"", destinationaccess.ReasonPermissionDenied, destinationaccess.ReasonAuthenticationRejected} {
		t.Run(string(reason), func(t *testing.T) {
			var m *Manager
			called := false
			commit := func(denied bool) error {
				called = true
				require.False(t, m.reconnectMu.TryLock(), "generation replacement must serialize with commit")
				require.False(t, m.packetMu.TryLock(), "pass retirement must serialize with commit")
				require.False(t, m.streamMu.TryLock(), "stream replacement must serialize with commit")
				if denied {
					require.ErrorIs(t, m.packetPass.ctx.Err(), context.Canceled)
				} else {
					require.NoError(t, m.packetPass.ctx.Err())
				}
				return nil
			}
			var setup context.Context
			m, setup = rawAccessFixture(t, PacketAccessAttempt{
				Authenticate: func(context.Context, grpc.ClientConnInterface) (destinationaccess.Reason, error) {
					// Network work must not hold publication locks.
					require.True(t, m.reconnectMu.TryLock())
					m.reconnectMu.Unlock()
					require.True(t, m.packetMu.TryLock())
					m.packetMu.Unlock()
					require.True(t, m.streamMu.TryLock())
					m.streamMu.Unlock()
					return reason, nil
				},
				Accepted: func() error { return commit(false) },
				Rejected: func(got destinationaccess.Reason) error { require.Equal(t, reason, got); return commit(true) },
			})
			owner, err := m.preparePacketAccess(setup, nil)
			require.NoError(t, err)
			err = m.authenticatePacketAccess(setup, owner)
			if reason == "" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, errPacketAccessRejected)
			}
			require.True(t, called)
		})
	}
}

func TestRawAccessErrorsNeverBecomeAuthenticatedDenials(t *testing.T) {
	for _, failure := range []string{"network", "invalid_reason", "operator_reason", "cancel", "deadline"} {
		t.Run(failure, func(t *testing.T) {
			called := false
			m, setup := rawAccessFixture(t, PacketAccessAttempt{Accepted: func() error { called = true; return nil }, Rejected: func(destinationaccess.Reason) error { called = true; return nil }})
			var cancel context.CancelFunc
			if failure == "deadline" {
				setup, cancel = context.WithTimeout(setup, time.Nanosecond)
				defer cancel()
			}
			m.config.PreparePacketAccess = func(data.DataService_StreamPacketsClient) (PacketAccessAttempt, error) {
				return PacketAccessAttempt{
					Authenticate: func(ctx context.Context, _ grpc.ClientConnInterface) (destinationaccess.Reason, error) {
						switch failure {
						case "network":
							return "", errors.New("transport failure")
						case "invalid_reason":
							return "untrusted", nil
						case "operator_reason":
							return destinationaccess.ReasonOperatorBlock, nil
						case "cancel":
							m.connCancel()
							return destinationaccess.ReasonPermissionDenied, nil
						default:
							<-ctx.Done()
							return "", nil
						}
					},
					Accepted: func() error { called = true; return nil },
					Rejected: func(destinationaccess.Reason) error { called = true; return nil },
				}, nil
			}
			owner, err := m.preparePacketAccess(setup, nil)
			if err == nil {
				err = m.authenticatePacketAccess(setup, owner)
			}
			require.Error(t, err)
			require.False(t, called)
		})
	}
}

func TestRawAccessRequiresBoundedSetupAndAuthenticator(t *testing.T) {
	m, setup := rawAccessFixture(t, PacketAccessAttempt{})
	_, err := m.preparePacketAccess(context.Background(), nil)
	require.ErrorContains(t, err, "bounded setup")
	_, err = m.preparePacketAccess(setup, nil)
	require.ErrorContains(t, err, "requires authentication")
	m.config.PreparePacketAccess = nil
	owner, err := m.preparePacketAccess(context.Background(), nil)
	require.NoError(t, err)
	require.Nil(t, owner, "nil hook preserves existing packet clients")
}

func TestRawAccessRunsAfterReadinessOnInitialReplacementAndSealedRetry(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	var prepared, authenticated, accepted atomic.Int32
	m, peer := finitePassConnection(t, nil, &allowed, func(c *Config) {
		retirementRetryConfig(c)
		c.PreparePacketAccess = func(stream data.DataService_StreamPacketsClient) (PacketAccessAttempt, error) {
			prepared.Add(1)
			return PacketAccessAttempt{
				Authenticate: func(ctx context.Context, conn grpc.ClientConnInterface) (destinationaccess.Reason, error) {
					_, bounded := ctx.Deadline()
					require.True(t, bounded)
					require.NotNil(t, conn)
					require.NoError(t, stream.Context().Err())
					authenticated.Add(1)
					return "", nil
				},
				Accepted: func() error { accepted.Add(1); return nil },
			}, nil
		}
	})
	require.EqualValues(t, 1, prepared.Load())
	require.EqualValues(t, 1, accepted.Load())
	require.EqualValues(t, 1, peer.probes.Load())
	operation, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := m.ReplacePacketPass(operation, func(context.Context, *forwarding.Manager) error { return nil }, func(context.Context) error { return nil })
	require.NoError(t, err)
	require.EqualValues(t, 2, accepted.Load())
	old := m.packetPassSnapshot()
	m.markPacketPassDisconnected(old, m.generation.Load())
	require.Eventually(t, func() bool { return accepted.Load() == 3 }, time.Second, time.Millisecond)
	require.EqualValues(t, 3, prepared.Load())
	require.EqualValues(t, 3, authenticated.Load())
	require.EqualValues(t, 3, peer.probes.Load())
	require.EqualValues(t, 1, peer.registrations.Load())
	require.Equal(t, management.ForwardingMode_FORWARDING_MODE_PACKETS, m.acceptedMode)
}

type rawAccessProbeStream struct {
	widthProbeStream
	readiness func()
}

func (s *rawAccessProbeStream) Recv() (*data.StreamControl, error) {
	s.readiness()
	return s.widthProbeStream.Recv()
}

func TestRawAccessFactoryPrecedesReadinessAndAuthenticationFollowsIt(t *testing.T) {
	for _, valid := range []bool{true, false} {
		t.Run(map[bool]string{true: "accepted", false: "invalid_readiness"}[valid], func(t *testing.T) {
			m, setup := rawAccessFixture(t, PacketAccessAttempt{})
			stage := 0
			stream := &rawAccessProbeStream{widthProbeStream: widthProbeStream{control: &data.StreamControl{}}, readiness: func() { require.Equal(t, 1, stage); stage = 2 }}
			if !valid {
				stream.control.Error = "not ready"
			}
			m.config.OpenPacketStream = func(context.Context, context.Context, grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
				return stream, nil
			}
			m.config.PreparePacketAccess = func(got data.DataService_StreamPacketsClient) (PacketAccessAttempt, error) {
				require.Same(t, stream, got)
				require.Empty(t, stream.sent)
				require.Zero(t, stage)
				stage = 1
				return PacketAccessAttempt{
					Authenticate: func(context.Context, grpc.ClientConnInterface) (destinationaccess.Reason, error) {
						require.Equal(t, 2, stage)
						stage = 3
						return "", nil
					},
					Accepted: func() error { require.Equal(t, 3, stage); stage = 4; return nil },
				}, nil
			}
			err := m.startStreamingWithSetup(setup)
			if valid {
				require.NoError(t, err)
				require.Equal(t, 4, stage)
			} else {
				require.Error(t, err)
				require.Equal(t, 2, stage)
			}
		})
	}
}

func TestRawAccessDelayedReadinessCannotAuthenticateAfterSetupRetires(t *testing.T) {
	m, parent := rawAccessFixture(t, PacketAccessAttempt{})
	entered, release := make(chan struct{}), make(chan struct{})
	var authenticated atomic.Int32
	stream := &rawAccessProbeStream{widthProbeStream: widthProbeStream{control: &data.StreamControl{}}, readiness: func() { close(entered); <-release }}
	m.config.OpenPacketStream = func(context.Context, context.Context, grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
		return stream, nil
	}
	m.config.PreparePacketAccess = func(data.DataService_StreamPacketsClient) (PacketAccessAttempt, error) {
		return PacketAccessAttempt{Authenticate: func(context.Context, grpc.ClientConnInterface) (destinationaccess.Reason, error) {
			authenticated.Add(1)
			return "", nil
		}}, nil
	}
	setup, cancel := context.WithTimeout(parent, 100*time.Millisecond)
	defer cancel()
	m.setupCtx = setup
	result := make(chan error, 1)
	go func() { result <- m.startStreaming() }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("readiness did not start")
	}
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(time.Second):
		t.Fatal("setup did not honor deadline")
	}
	// Mirror controller cleanup before it joins a delayed setup worker. The worker
	// must use its captured setup/transport, never these now-retired manager fields.
	m.setupCtx = nil
	m.dataConn = nil
	close(release)
	m.sourceWg.Wait()
	require.Zero(t, authenticated.Load())
	require.Nil(t, m.firstControl)
}

func TestRawAccessOutstandingResponseCannotMutateSuccessor(t *testing.T) {
	for _, reason := range []destinationaccess.Reason{"", destinationaccess.ReasonPermissionDenied, destinationaccess.ReasonAuthenticationRejected} {
		for _, replacement := range []string{"generation", "pass", "stream"} {
			t.Run(string(reason)+"/"+replacement, func(t *testing.T) {
				entered, release := make(chan struct{}), make(chan struct{})
				var commits atomic.Int32
				m, setup := rawAccessFixture(t, PacketAccessAttempt{
					Authenticate: func(context.Context, grpc.ClientConnInterface) (destinationaccess.Reason, error) {
						close(entered)
						<-release
						return reason, nil
					},
					Accepted: func() error { commits.Add(1); return nil },
					Rejected: func(destinationaccess.Reason) error { commits.Add(1); return nil },
				})
				owner, err := m.preparePacketAccess(setup, nil)
				require.NoError(t, err)
				result := make(chan error, 1)
				go func() { result <- m.authenticatePacketAccess(setup, owner) }()
				select {
				case <-entered:
				case <-time.After(time.Second):
					t.Fatal("authentication did not start")
				}
				// Use the publication locks, rather than pre-invalidating the attempt:
				// the first pin succeeded and the response must fail the second pin.
				m.reconnectMu.Lock()
				m.packetMu.Lock()
				m.streamMu.Lock()
				switch replacement {
				case "generation":
					m.generation.Add(1)
				case "pass":
					ctx, cancel := context.WithCancel(m.connCtx)
					defer cancel()
					m.packetPass = &packetPass{ctx: ctx, cancel: cancel}
				case "stream":
					m.stream = &widthProbeStream{control: &data.StreamControl{}}
					m.packetStreamOwner = &packetStreamOwner{}
				}
				successor := m.packetPass
				m.streamMu.Unlock()
				m.packetMu.Unlock()
				m.reconnectMu.Unlock()
				close(release)
				select {
				case err := <-result:
					require.ErrorIs(t, err, context.Canceled)
				case <-time.After(time.Second):
					t.Fatal("retired authentication did not return")
				}
				require.Zero(t, commits.Load())
				require.NoError(t, successor.ctx.Err(), "late signed denial must not cancel the current pass")
			})
		}
	}
}

func TestRawAccessCallbackErrorsPreserveCause(t *testing.T) {
	for _, callback := range []string{"factory", "accepted", "rejected"} {
		t.Run(callback, func(t *testing.T) {
			cause := errors.New("injected access publication failure")
			m, setup := rawAccessFixture(t, PacketAccessAttempt{})
			m.config.PreparePacketAccess = func(data.DataService_StreamPacketsClient) (PacketAccessAttempt, error) {
				if callback == "factory" {
					return PacketAccessAttempt{}, cause
				}
				return PacketAccessAttempt{
					Authenticate: func(context.Context, grpc.ClientConnInterface) (destinationaccess.Reason, error) {
						if callback == "rejected" {
							return destinationaccess.ReasonPermissionDenied, nil
						}
						return "", nil
					},
					Accepted: func() error { return cause },
					Rejected: func(destinationaccess.Reason) error { return cause },
				}, nil
			}
			owner, err := m.preparePacketAccess(setup, nil)
			if err == nil {
				err = m.authenticatePacketAccess(setup, owner)
			}
			require.ErrorIs(t, err, cause)
			if callback == "rejected" {
				require.ErrorIs(t, err, errPacketAccessRejected)
				require.ErrorIs(t, m.packetPass.ctx.Err(), context.Canceled)
			} else {
				require.NoError(t, m.packetPass.ctx.Err())
			}
		})
	}
}

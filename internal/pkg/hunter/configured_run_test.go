//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/stretchr/testify/require"
)

func configuredTestSpool(t *testing.T) packetspool.Config {
	t.Helper()
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(config))
	return config
}

func configuredStoreLocked(t *testing.T, config packetspool.Config) {
	t.Helper()
	other, err := packetspool.Open(config)
	if other != nil {
		require.NoError(t, other.Close())
	}
	require.ErrorIs(t, err, securestore.ErrLocked)
}

func configuredDeadlineResult(t *testing.T, result <-chan error) {
	t.Helper()
	select {
	case err := <-result:
		var outcome *huntershutdown.Error
		require.ErrorAs(t, err, &outcome)
		require.Equal(t, huntershutdown.DeadlineExceeded, outcome.Outcome)
		require.False(t, outcome.OwnerJoined)
		require.GreaterOrEqual(t, len(outcome.Responsibilities), 2)
		require.NotEmpty(t, outcome.Responsibilities[0], "deadline identifies the active cleanup phase")
		require.Contains(t, outcome.Responsibilities, "exclusive resource ownership retained until actual completion")
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("configured total deadline did not return")
	}
}

func TestConfiguredRunPreconstructionRetainsActualOwnerAfterDeadline(t *testing.T) {
	clock := manualclock.New()
	spoolConfig := configuredTestSpool(t)
	request, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered, release, cleaned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var lifetime context.Context
	var setups, runs atomic.Int32
	result := make(chan error, 1)
	go func() {
		result <- runConfigured(request, Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:1"}, Preparation{
			BeforeNew: func(setup, accepted context.Context, _ *Config) (func() error, error) {
				spool, err := packetspool.Open(spoolConfig)
				if err != nil {
					return nil, err
				}
				lifetime = accepted
				close(entered)
				<-release // contextless initialization cannot be forcibly joined
				return func() error { defer close(cleaned); return spool.Close() }, setup.Err()
			},
			Setup: func(context.Context, context.Context, *Hunter) (func() error, error) { setups.Add(1); return nil, nil },
			Run:   func(context.Context, *Hunter) error { runs.Add(1); return nil },
		}, clock)
	}()
	shutdownTestWait(t, entered)
	cancel()
	shutdownTestTimers(t, clock)
	clock.Advance(5*time.Second - time.Nanosecond)
	require.NoError(t, lifetime.Err())
	configuredStoreLocked(t, spoolConfig)
	clock.Advance(time.Nanosecond)
	shutdownTestWait(t, lifetime.Done())
	cancel() // repeated stop cannot allocate another budget
	clock.Advance(5 * time.Second)
	configuredDeadlineResult(t, result)
	configuredStoreLocked(t, spoolConfig)
	select {
	case <-cleaned:
		t.Fatal("deadline ran cleanup under active setup")
	default:
	}
	unblock()
	shutdownTestWait(t, cleaned)
	reopened, err := packetspool.Open(spoolConfig)
	require.NoError(t, err)
	require.NoError(t, reopened.Close())
	require.Zero(t, setups.Load(), "late initialization must not admit setup")
	require.Zero(t, runs.Load(), "late initialization must not admit capture")
}

func TestConfiguredRunConstructorDeadlineKeepsLifecycleAndStoreOwnership(t *testing.T) {
	clock := manualclock.New()
	spoolConfig := configuredTestSpool(t)
	request, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var owner *Hunter
	var factoryContext context.Context
	var setups, runs atomic.Int32
	config := Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:1", HTTPPacketProcessorFactory: func(ctx context.Context, h *Hunter) (*httpcapture.HTTPPacketProcessor, error) {
		spool, err := packetspool.Open(spoolConfig)
		if err != nil {
			return nil, err
		}
		h.packetSpool = spool
		owner, factoryContext = h, ctx
		close(entered)
		<-release
		return nil, ctx.Err()
	}}
	result := make(chan error, 1)
	go func() {
		result <- runConfigured(request, config, Preparation{
			Setup: func(context.Context, context.Context, *Hunter) (func() error, error) { setups.Add(1); return nil, nil },
			Run:   func(context.Context, *Hunter) error { runs.Add(1); return nil },
		}, clock)
	}()
	shutdownTestWait(t, entered)
	require.ErrorIs(t, owner.Close(), ErrHunterRunning, "constructor already belongs to the run")
	cancel()
	shutdownTestTimers(t, clock)
	shutdownTestWait(t, factoryContext.Done())
	require.NoError(t, owner.ctx.Err(), "unfinished factory cancellation is separate from accepted lifetime")
	clock.Advance(10 * time.Second)
	configuredDeadlineResult(t, result)
	require.ErrorIs(t, owner.Close(), ErrHunterRunning)
	configuredStoreLocked(t, spoolConfig)
	select {
	case <-owner.RunDone():
		t.Fatal("deadline claimed constructor joined")
	default:
	}
	unblock()
	shutdownTestWait(t, owner.RunDone())
	require.NoError(t, owner.Close())
	reopened, err := packetspool.Open(spoolConfig)
	require.NoError(t, err)
	require.NoError(t, reopened.Close())
	require.Zero(t, setups.Load())
	require.Zero(t, runs.Load())
}

func TestConfiguredRunPartialPreparationErrorsAndCleanupRemainJoined(t *testing.T) {
	first, setupCleanup, beforeCleanup := errors.New("setup failed"), errors.New("setup cleanup failed"), errors.New("session cleanup failed")
	var order []string
	err := RunConfigured(t.Context(), Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:1"}, Preparation{
		BeforeNew: func(context.Context, context.Context, *Config) (func() error, error) {
			return func() error { order = append(order, "session"); return beforeCleanup }, nil
		},
		Setup: func(context.Context, context.Context, *Hunter) (func() error, error) {
			return func() error { order = append(order, "setup"); return setupCleanup }, first
		},
		Run: func(context.Context, *Hunter) error { t.Error("failed setup entered run"); return nil },
	})
	require.ErrorIs(t, err, first)
	require.ErrorIs(t, err, setupCleanup)
	require.ErrorIs(t, err, beforeCleanup)
	require.ErrorIs(t, err, huntershutdown.ErrCleanupFailure)
	require.Equal(t, []string{"setup", "session"}, order)
}

func TestConfiguredRunPreparationCannotRenewShutdownLimits(t *testing.T) {
	var run atomic.Bool
	err := RunConfigured(t.Context(), Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:1"}, Preparation{
		BeforeNew: func(_ context.Context, _ context.Context, c *Config) (func() error, error) {
			c.ShutdownTimeout = time.Hour
			return nil, nil
		},
		Run: func(context.Context, *Hunter) error { run.Store(true); return nil },
	})
	require.ErrorContains(t, err, "cannot change")
	require.False(t, run.Load())
}

func TestConfiguredRunFailedSetupClosesMediaBeforeSession(t *testing.T) {
	failed := errors.New("preparation failed")
	var owner *Hunter
	var storeClosed bool
	err := RunConfigured(t.Context(), Config{
		HunterID: "edge", ProcessorAddr: "127.0.0.1:1", VoIPMode: true,
		VoIPMediaPolicy: "processor", MediaRules: mediarules.Settings{ProcessorID: "receiver"},
		TLSEnabled: true, TLSCertFile: "../../../test/testcerts/hunter-cert.pem", TLSKeyFile: "../../../test/testcerts/hunter-key.pem",
	}, Preparation{
		BeforeNew: func(context.Context, context.Context, *Config) (func() error, error) {
			return func() error {
				sub, err := owner.mediaRules.store.Core().Subscribe()
				if sub != nil {
					sub.Close()
				}
				storeClosed = errors.Is(err, learnedrules.ErrClosed)
				return nil
			}, nil
		},
		Setup: func(_ context.Context, _ context.Context, h *Hunter) (func() error, error) {
			owner = h
			return nil, failed
		},
	})
	require.ErrorIs(t, err, failed)
	require.True(t, storeClosed, "media observers must retire before their admission session")
	require.NoError(t, owner.Close())
}

func TestHunterCloseBeforeStartRetiresMediaStore(t *testing.T) {
	h, err := New(Config{
		HunterID: "edge", ProcessorAddr: "127.0.0.1:1", VoIPMode: true,
		VoIPMediaPolicy: "processor", MediaRules: mediarules.Settings{ProcessorID: "receiver"},
		TLSEnabled: true, TLSCertFile: "../../../test/testcerts/hunter-cert.pem", TLSKeyFile: "../../../test/testcerts/hunter-key.pem",
	})
	require.NoError(t, err)
	require.NoError(t, h.Close())
	sub, err := h.mediaRules.store.Core().Subscribe()
	if sub != nil {
		sub.Close()
	}
	require.ErrorIs(t, err, learnedrules.ErrClosed)
}

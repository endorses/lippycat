//go:build hunter || all

package hunt

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/endorses/lippycat/internal/pkg/signals"
)

// hunterRuntimeHooks describes analyzer setup surrounding the common hunter
// lifecycle. Protocol identity and capabilities come only from the catalog.
type hunterRuntimeHooks struct {
	setup       func(context.Context, *hunter.Hunter) (func(), error)
	capturePass hunter.CaptureProtocolPassFactory
	start       func(context.Context, *hunter.Hunter) error
}

func runHunterRuntime(config hunter.Config, protocol protocolcatalog.Spec, hooks hunterRuntimeHooks) error {
	return runHunterRuntimeWithContext(context.Background(), config, protocol, hooks)
}

func runHunterRuntimeWithContext(parent context.Context, config hunter.Config, protocol protocolcatalog.Spec, hooks hunterRuntimeHooks) (runErr error) {
	if err := validateHunterForwardingConfig(config); err != nil {
		return err
	}
	if protocol.Name == "" || protocol.Analyzer == "" {
		return fmt.Errorf("protocol catalog specification is incomplete")
	}
	h, err := hunter.New(config)
	if err != nil {
		return fmt.Errorf("failed to create hunter: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	cleanupSignals := signals.SetupHandler(ctx, cancel)
	defer cleanupSignals()
	accepted := h.PrepareRunContext(ctx)
	var protocolCleanup func()
	passConfigured := false
	defer func() {
		cancel()
		runErr = errors.Join(runErr, retireHunterRuntime(h, protocolCleanup, passConfigured))
	}()

	if hooks.setup != nil {
		cleanup, err := hooks.setup(accepted, h)
		if err != nil {
			return fmt.Errorf("failed to initialize %s hunter: %w", protocol.Name, err)
		}
		if cleanup != nil {
			protocolCleanup = sync.OnceFunc(cleanup)
			if err := h.ConfigureRunCleanup(func() error { protocolCleanup(); return nil }); err != nil {
				return fmt.Errorf("configure %s hunter cleanup: %w", protocol.Name, err)
			}
		}
	}

	if hooks.capturePass != nil {
		if err := h.ConfigureCaptureProtocolPass(ctx, hooks.capturePass); err != nil {
			return fmt.Errorf("initialize %s capture protocol pass: %w", protocol.Name, err)
		}
		passConfigured = true
	}

	start := hooks.start
	if start == nil {
		start = func(ctx context.Context, h *hunter.Hunter) error { return h.Start(ctx) }
	}
	result := make(chan error, 1)
	go func() {
		result <- start(ctx, h)
	}()

	select {
	case runErr = <-result:
		cancel()
	case <-ctx.Done():
		logger.Info("Shutdown signal received, stopping hunter...", "protocol", protocol.Name)
		// Protocol cleanup and persistent-store release must follow the actual
		// owner, including ordinary capture without media admission. Keep its
		// error when cancellation and a failed run become ready together.
		runErr = <-result
	}
	if runErr != nil {
		return fmt.Errorf("hunter error: %w", runErr)
	}
	return nil
}

type hunterRuntimeCleanupOwner interface {
	CancelAcceptedWork()
	RunDone() <-chan struct{}
	CloseCaptureProtocolPass() error
	Close() error
}

// retireHunterRuntime retains cleanup ownership when Start has returned its
// deadline result before joining. A background join never changes that result.
func retireHunterRuntime(owner hunterRuntimeCleanupOwner, protocolCleanup func(), passConfigured bool) error {
	owner.CancelAcceptedWork()
	runDone := owner.RunDone()
	cleanup := func() error {
		if protocolCleanup != nil {
			protocolCleanup()
		}
		var cleanupErr error
		// A real run already retired native workers and cached its resource
		// cleanup result inside the total budget. Only setup/no-run paths own
		// a direct native close here; retrying after RunDone can block again.
		if passConfigured && runDone == nil {
			cleanupErr = owner.CloseCaptureProtocolPass()
		}
		if err := owner.Close(); err != nil {
			logger.Error("Failed to release hunter persistent stores", "error", err)
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("release hunter resources: %w", err))
		}
		return cleanupErr
	}
	if runDone != nil {
		select {
		case <-runDone:
		default:
			go func() {
				<-runDone
				if err := cleanup(); err != nil {
					logger.Error("Deferred hunter cleanup failed after owner joined", "error", err)
				}
			}()
			return nil
		}
	}
	return cleanup()
}

func runCatalogHunterRuntime(config hunter.Config, name string, hooks hunterRuntimeHooks) error {
	return runHunterRuntime(config, protocolcatalog.MustLookup(name), hooks)
}

//go:build hunter || all

package hunt

import (
	"context"
	"errors"
	"fmt"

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
	defer func() {
		if err := h.Close(); err != nil {
			logger.Error("Failed to release hunter persistent stores", "error", err)
			runErr = errors.Join(runErr, fmt.Errorf("release hunter resources: %w", err))
		}
	}()

	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	cleanupSignals := signals.SetupHandler(ctx, cancel)
	defer cleanupSignals()

	if hooks.setup != nil {
		cleanup, err := hooks.setup(ctx, h)
		if err != nil {
			return fmt.Errorf("failed to initialize %s hunter: %w", protocol.Name, err)
		}
		if cleanup != nil {
			defer cleanup()
		}
	}

	if hooks.capturePass != nil {
		if err := h.ConfigureCaptureProtocolPass(ctx, hooks.capturePass); err != nil {
			return fmt.Errorf("initialize %s capture protocol pass: %w", protocol.Name, err)
		}
		defer func() { runErr = errors.Join(runErr, h.CloseCaptureProtocolPass()) }()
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

func runCatalogHunterRuntime(config hunter.Config, name string, hooks hunterRuntimeHooks) error {
	return runHunterRuntime(config, protocolcatalog.MustLookup(name), hooks)
}

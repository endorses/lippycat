//go:build hunter || all

package hunt

import (
	"context"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/endorses/lippycat/internal/pkg/signals"
)

// hunterRuntimeHooks describes analyzer setup within the common hunter owner.
// Protocol identity and capabilities come only from the catalog. Setup contexts
// bound construction; lifetime contexts own successfully installed workers.
type hunterRuntimeHooks struct {
	beforeNew   func(setup, lifetime context.Context, config *hunter.Config) (func() error, error)
	setup       func(setup, lifetime context.Context, h *hunter.Hunter) (func() error, error)
	capturePass hunter.CaptureProtocolPassFactory
	start       func(context.Context, *hunter.Hunter) error
}

func runHunterRuntime(config hunter.Config, protocol protocolcatalog.Spec, hooks hunterRuntimeHooks) error {
	return runHunterRuntimeWithContext(context.Background(), config, protocol, hooks)
}

func runHunterRuntimeWithContext(parent context.Context, config hunter.Config, protocol protocolcatalog.Spec, hooks hunterRuntimeHooks) error {
	if err := validateHunterForwardingConfig(config); err != nil {
		return err
	}
	if protocol.Name == "" || protocol.Analyzer == "" {
		return fmt.Errorf("protocol catalog specification is incomplete")
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	cleanupSignals := signals.SetupHandler(ctx, cancel)
	defer cleanupSignals()

	// RunConfigured owns construction, preparation and all teardown through one
	// first-stop budget. Returning its deadline result never transfers cleanup
	// to this stack: setup/native workers may still hold these resources.
	err := hunter.RunConfigured(ctx, config, hunter.Preparation{
		BeforeNew: hooks.beforeNew,
		Setup: func(setup, lifetime context.Context, h *hunter.Hunter) (func() error, error) {
			var cleanup func() error
			if hooks.setup != nil {
				var err error
				cleanup, err = hooks.setup(setup, lifetime, h)
				if err != nil {
					return cleanup, fmt.Errorf("failed to initialize %s hunter: %w", protocol.Name, err)
				}
			}
			if hooks.capturePass != nil {
				if err := h.ConfigureCaptureProtocolPass(setup, hooks.capturePass); err != nil {
					return cleanup, fmt.Errorf("initialize %s capture protocol pass: %w", protocol.Name, err)
				}
			}
			return cleanup, nil
		},
		Run: hooks.start,
	})
	if err != nil {
		return fmt.Errorf("hunter error: %w", err)
	}
	return nil
}

func runCatalogHunterRuntime(config hunter.Config, name string, hooks hunterRuntimeHooks) error {
	return runHunterRuntime(config, protocolcatalog.MustLookup(name), hooks)
}

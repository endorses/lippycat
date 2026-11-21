//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/hunter/pacing"
)

// Preparation runs resourceful command setup inside the hunter's actual owner.
// Setup cancellation stops unfinished construction immediately; lifetime remains
// valid for accepted workers until the shared drain boundary. Returned cleanup
// is retained even with an error and runs in reverse order after native joins.
// Run is optional; an override must join its workers and must not call Start.
type Preparation struct {
	BeforeNew func(setup, lifetime context.Context, config *Config) (func() error, error)
	Setup     func(setup, lifetime context.Context, h *Hunter) (func() error, error)
	Run       func(context.Context, *Hunter) error
}

// RunConfigured includes resourceful construction, preparation and final cleanup
// in one shutdown budget. A deadline result never transfers their ownership.
func RunConfigured(ctx context.Context, config Config, preparation Preparation) error {
	return runConfigured(ctx, config, preparation, nil)
}

func runConfigured(ctx context.Context, config Config, preparation Preparation, clock pacing.Clock) error {
	config, limits, err := normalizeHunterConstruction(config)
	if err != nil {
		return err
	}
	state, err := newHunterShutdownState(ctx, config, clock, nil, nil)
	if err != nil {
		return err
	}
	originalDrain, originalTotal := config.ShutdownDrainTimeout, config.ShutdownTimeout
	return state.execute(func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if preparation.BeforeNew != nil {
			state.phase("command preconstruction")
			cleanup, err := preparation.BeforeNew(ctx, state.accepted, &config)
			if cleanup != nil {
				state.preparationCleanup = append(state.preparationCleanup, cleanup)
			}
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			config, limits, err = normalizeHunterConstruction(config)
			if err != nil {
				return err
			}
			if config.ShutdownDrainTimeout != originalDrain || config.ShutdownTimeout != originalTotal {
				return errors.New("preparation cannot change the hunter shutdown budgets")
			}
		}
		state.phase("hunter construction")
		h, err := newPreparedHunter(config, limits, state)
		if err != nil {
			return fmt.Errorf("create hunter: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if preparation.Setup != nil {
			state.phase("command and native setup")
			cleanup, err := preparation.Setup(ctx, state.accepted, h)
			if cleanup != nil {
				state.preparationCleanup = append(state.preparationCleanup, cleanup)
			}
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if state.coordinator.Stopped() {
			return context.Canceled
		}
		state.phase("run initialization or packet processing")
		if preparation.Run != nil {
			return preparation.Run(ctx, h)
		}
		return h.run(ctx)
	})
}

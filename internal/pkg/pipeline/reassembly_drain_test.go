package pipeline

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

type drainingReassemblyFactory struct {
	testReassemblyFactory
	drains   atomic.Int32
	drainErr error
}

func (f *drainingReassemblyFactory) DrainCapture(ctx context.Context) error {
	f.drains.Add(1)
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.drainErr
}
func TestReassemblyEngineNonterminalDrainRequiresFactoryContract(t *testing.T) {
	legacy := NewReassemblyEngine(&testReassemblyFactory{}, DefaultReassemblyConfig())
	require.ErrorIs(t, legacy.DrainCapture(t.Context()), ErrReassemblyDrainUnsupported)
	require.NoError(t, legacy.Close())
	sentinel := errors.New("drain failed")
	factory := &drainingReassemblyFactory{drainErr: sentinel}
	engine := NewReassemblyEngine(factory, DefaultReassemblyConfig())
	require.ErrorIs(t, engine.DrainCapture(t.Context()), sentinel)
	require.EqualValues(t, 1, factory.drains.Load())
	require.Zero(t, factory.completed.Load())
	require.Zero(t, factory.shutdowns.Load())
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, engine.DrainCapture(canceled), context.Canceled)
	require.EqualValues(t, 1, factory.drains.Load())
	require.NoError(t, engine.Close())
	require.ErrorIs(t, engine.DrainCapture(t.Context()), ErrReassemblyClosed)
}

//go:build hunter || all

package forwarding

import (
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestFinitePassFreezeRejectsUnjoinedProducerWithoutMutatingItsAuthority(t *testing.T) {
	m := New(Config{BatchSize: 1, BatchSink: func(*pipeline.PacketBatch) error { return nil }}, stats.New(), nil, t.Context(), nil)
	require.ErrorContains(t, m.FreezeFinitePass(t.Context()), "production has not joined")
	require.NoError(t, m.WithCaptureBoundary(func() error { return nil }))
	require.NoError(t, m.Close())
}
func TestFinitePassFreezeFencesExternalCallbacksWithoutChangingPolicyOrPacer(t *testing.T) {
	m := New(Config{ExternalProducer: true, BatchSize: 1, InitialCapturePolicy: []byte("unchanged-authority"), BatchSink: func(*pipeline.PacketBatch) error { return nil }}, stats.New(), nil, t.Context(), nil)
	beforePolicy := append([]byte(nil), m.capturePolicy...)
	beforeGeneration, beforePacer := m.captureGeneration, m.pacer
	require.NoError(t, m.FreezeFinitePass(t.Context()))
	require.NoError(t, m.FreezeFinitePass(t.Context()))
	require.Error(t, m.WithCaptureBoundary(func() error { t.Error("retired callback ran"); return nil }))
	require.Equal(t, beforePolicy, m.capturePolicy)
	require.Equal(t, beforeGeneration, m.captureGeneration)
	require.Same(t, beforePacer, m.pacer)
	require.NoError(t, m.Close())
}

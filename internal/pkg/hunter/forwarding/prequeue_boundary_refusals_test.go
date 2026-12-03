//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"testing"
	"time"

	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestPrequeueBoundaryRefusesConcreteEnvelopeBeforeStaging(t *testing.T) {
	collector := hunterstats.New()
	allowed, evidenceValid := true, true
	var batches []*pipeline.PacketBatch
	manager := New(Config{BatchSize: 1, RequireCaptureProvenance: true,
		CaptureAllowed:           func(time.Time) bool { return allowed },
		ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return evidenceValid },
		BatchSink: func(batch *pipeline.PacketBatch) error {
			batches = append(batches, batch)
			return nil
		}}, collector, nil, t.Context(), nil)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	validPacket := func() *pipeline.PacketEnvelope {
		envelope := packet()
		envelope.Source.CapturePolicyGeneration = manager.captureGeneration
		return envelope
	}
	send := func() {
		full, err := manager.AddObservedPacket(validPacket())
		require.NoError(t, err)
		require.True(t, full)
		manager.SendBatch()
	}
	send()
	require.Len(t, batches, 1)
	require.True(t, batches[0].Stats.PrequeueBoundaryRefusedPacketProductsKnown)
	require.Zero(t, batches[0].Stats.PrequeueBoundaryRefusedPacketProducts)
	_, err := manager.AddObservedPacket(nil)
	require.ErrorIs(t, err, ErrCaptureProvenance)
	require.False(t, manager.AddPacketToBatch(nil))
	require.Zero(t, collector.GetPrequeueBoundaryRefusedPacketProducts())

	var releases int
	for i, tc := range []struct {
		name   string
		mutate func(*pipeline.PacketEnvelope)
	}{
		{"generation", func(env *pipeline.PacketEnvelope) { env.Source.CapturePolicyGeneration = 0 }},
		{"authority", func(*pipeline.PacketEnvelope) { allowed = false }},
		{"association", func(env *pipeline.PacketEnvelope) { env.CurrentCaptureAssociation = func() bool { return false } }},
		{"selection", func(env *pipeline.PacketEnvelope) { env.CurrentCaptureSelection = func() bool { return false } }},
		{"evidence", func(*pipeline.PacketEnvelope) { evidenceValid = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := validPacket()
			tc.mutate(env)
			env.ReleaseCaptureSelection = func() { releases++ }
			full, err := manager.AddObservedPacket(env)
			require.ErrorIs(t, err, ErrCaptureProvenance)
			require.False(t, full)
			env.ReleaseLocalSelection()
			require.Equal(t, i+1, releases)
			require.Equal(t, uint64(i+1), collector.GetPrequeueBoundaryRefusedPacketProducts())
			allowed, evidenceValid = true, true
		})
	}
	direct := validPacket()
	direct.CurrentCaptureAssociation = func() bool { return false }
	require.False(t, manager.AddPacketToBatch(direct))
	require.False(t, manager.WithObservedCaptureBoundary(0, func() bool {
		t.Fatal("an unstamped callback crossed the observed capture boundary")
		return false
	}))
	require.Zero(t, collector.GetQueuedBoundaryRefusedPacketProducts())
	require.Zero(t, collector.GetSelectionRevalidationRejectedPacketProducts())
	require.EqualValues(t, 1, collector.GetObservedCaptureBoundaryRefusedAttempts())

	send()
	require.Len(t, batches, 2)
	require.Zero(t, batches[0].Stats.PrequeueBoundaryRefusedPacketProducts)
	stats := batches[1].Stats
	heartbeat := collector.ToProto(0)
	require.True(t, stats.PrequeueBoundaryRefusedPacketProductsKnown)
	require.EqualValues(t, 6, stats.PrequeueBoundaryRefusedPacketProducts)
	require.EqualValues(t, 7, stats.BatchChannelDrops)
	require.Equal(t, heartbeat.GetPrequeueBoundaryRefusedPacketProducts(), stats.PrequeueBoundaryRefusedPacketProducts)
	require.Equal(t, heartbeat.PacketsDropped, stats.Dropped)
	require.Equal(t, heartbeat.CounterEpoch, stats.CounterEpoch)
	require.Equal(t, heartbeat.GetCountersSaturated(), stats.CountersSaturated)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = manager.tryPublishDetachedRetainedPacket(ctx, validPacket(), nil, false)
	require.ErrorIs(t, err, context.Canceled)
	require.NoError(t, manager.Close())
	_, err = manager.AddObservedPacket(validPacket())
	require.ErrorIs(t, err, ErrCaptureProvenance)
	require.EqualValues(t, 6, collector.GetPrequeueBoundaryRefusedPacketProducts())
}

func TestPublishedPolicyFaultCountsConcretePrequeueRefusals(t *testing.T) {
	for _, policy := range []struct {
		name  string
		apply func(*Manager, func() error) error
	}{
		{"capture", func(m *Manager, publish func() error) error {
			return m.ApplyCapturePolicy([]byte("next"), publish)
		}},
		{"selection", (*Manager).ApplySelectionPolicy},
	} {
		t.Run(policy.name, func(t *testing.T) {
			collector := hunterstats.New()
			var batches []*pipeline.PacketBatch
			config := Config{BatchSize: 1, InitialCapturePolicy: []byte("current"), BatchSink: func(batch *pipeline.PacketBatch) error {
				batches = append(batches, batch)
				return nil
			}}
			newProducer := func() *Manager {
				m := New(config, collector, nil, t.Context(), nil)
				t.Cleanup(func() { require.NoError(t, m.Close()) })
				return m
			}
			send := func(m *Manager) {
				full, err := m.AddObservedPacket(packet())
				require.NoError(t, err)
				require.True(t, full)
				m.SendBatch()
			}
			producer := newProducer()
			send(producer)
			require.Len(t, batches, 1)
			prefix := batches[0].Stats

			cause := errors.New("publication failed after the policy changed")
			require.ErrorIs(t, policy.apply(producer, func() error {
				return &sharedfilter.PolicyPublicationError{Err: cause}
			}), cause)
			_, err := producer.AddObservedPacket(nil)
			require.ErrorIs(t, err, ErrCaptureProvenance)
			require.False(t, producer.AddPacketToBatch(nil))
			require.Zero(t, collector.GetPrequeueBoundaryRefusedPacketProducts())

			releases := 0
			observed, direct := packet(), packet()
			observed.ReleaseCaptureSelection = func() { releases++ }
			direct.ReleaseCaptureSelection = func() { releases++ }
			full, err := producer.AddObservedPacket(observed)
			require.ErrorIs(t, err, ErrCaptureProvenance)
			require.False(t, full)
			require.False(t, producer.AddPacketToBatch(direct))
			observed.ReleaseLocalSelection()
			direct.ReleaseLocalSelection()
			require.Equal(t, 2, releases)
			producer.SendBatch()
			require.Len(t, batches, 1)

			status := collector.ToProto(0)
			require.EqualValues(t, 2, status.GetPrequeueBoundaryRefusedPacketProducts())
			require.EqualValues(t, 2, status.GetBatchChannelDrops())
			require.Equal(t, status.GetBatchChannelDrops(), status.GetPacketsDropped())
			require.Zero(t, status.GetShutdownDiscardedPacketProducts())
			require.Zero(t, status.GetManagerRetirementDiscardedPacketProducts())
			require.Zero(t, status.GetRetirementDiscards())
			require.Zero(t, status.GetBatchQueueRefusedPacketProducts())
			require.Zero(t, status.GetQueuedBoundaryRefusedPacketProducts())
			require.Zero(t, status.GetSelectionRevalidationRejectedPacketProducts())

			require.NoError(t, producer.Close())
			_, err = producer.AddObservedPacket(packet())
			require.ErrorIs(t, err, ErrCaptureProvenance)
			retired := collector.ToProto(0)
			require.EqualValues(t, 1, retired.GetManagerRetirementDiscardedPacketProducts())
			require.EqualValues(t, 3, retired.GetBatchChannelDrops())
			require.EqualValues(t, 2, retired.GetPrequeueBoundaryRefusedPacketProducts())
			send(newProducer())
			require.Len(t, batches, 2)
			require.True(t, prefix.PrequeueBoundaryRefusedPacketProductsKnown)
			require.Zero(t, prefix.PrequeueBoundaryRefusedPacketProducts)
			next := batches[1].Stats
			require.True(t, next.PrequeueBoundaryRefusedPacketProductsKnown)
			require.Equal(t, retired.GetPrequeueBoundaryRefusedPacketProducts(), next.PrequeueBoundaryRefusedPacketProducts)
			require.Equal(t, retired.GetBatchChannelDrops(), next.BatchChannelDrops)
			require.Equal(t, retired.GetCounterEpoch(), next.CounterEpoch)
		})
	}
}

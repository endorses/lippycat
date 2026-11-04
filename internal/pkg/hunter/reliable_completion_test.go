//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func finiteCompletionSpool(t *testing.T, policy packetspool.ExhaustionPolicy) *packetspool.Spool {
	t.Helper()
	cfg := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "finite", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private, MaxRecords: 1, Policy: policy}
	require.NoError(t, packetspool.Initialize(cfg))
	s, err := packetspool.Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}
func TestReliableFiniteDeliveryWaitsForCustodyAndExactLossCoverage(t *testing.T) {
	for _, policy := range []packetspool.ExhaustionPolicy{packetspool.DropNew, packetspool.DropOldest} {
		t.Run(string(policy), func(t *testing.T) {
			s := finiteCompletionSpool(t, policy)
			for i := 0; i < 2; i++ {
				_, err := s.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{byte(i)}}}})
				require.NoError(t, err)
			}
			h := &Hunter{packetSpool: s}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- h.waitReliablePacketDelivery(ctx, 2) }()
			losses, err := s.PendingLosses()
			require.NoError(t, err)
			id := s.Identity()
			if policy == packetspool.DropNew {
				require.NoError(t, s.Ack(id.SourceID, id.SessionID, id.DestinationID, id.AckScope, 1))
			}
			select {
			case err := <-done:
				t.Fatalf("unconfirmed losses completed finite delivery: %v", err)
			default:
			}
			require.NoError(t, s.AckLossCoverage(id.SourceID, id.SessionID, id.DestinationID, id.AckScope, losses))
			if policy == packetspool.DropOldest {
				select {
				case err := <-done:
					t.Fatalf("unreceived retained payload completed delivery: %v", err)
				default:
				}
				require.NoError(t, s.Ack(id.SourceID, id.SessionID, id.DestinationID, id.AckScope, 2))
			}
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(time.Second):
				t.Fatal("confirmed final frontier did not complete")
			}
			require.NoError(t, ctx.Err(), "delivery completion does not cancel transport")
		})
	}
}
func TestReliableFiniteDeliveryCancellationFaultAndClosedStore(t *testing.T) {
	s := finiteCompletionSpool(t, packetspool.DropNew)
	_, err := s.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}}}})
	require.NoError(t, err)
	h := &Hunter{packetSpool: s}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, h.waitReliablePacketDelivery(ctx, 1), context.Canceled)
	cause := errors.New("first storage fault")
	h.failTerminal(cause)
	require.ErrorIs(t, h.waitReliablePacketDelivery(ctx, 1), cause)
	h = &Hunter{packetSpool: s}
	require.NoError(t, s.Close())
	require.ErrorIs(t, h.waitReliablePacketDelivery(t.Context(), 1), packetspool.ErrClosed)
}
func TestReliableFiniteDeliveryRefusesUnsealedTarget(t *testing.T) {
	s := finiteCompletionSpool(t, packetspool.DropNew)
	_, err := s.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}}}})
	require.NoError(t, err)
	h := &Hunter{packetSpool: s}
	require.ErrorContains(t, h.waitReliablePacketDelivery(t.Context(), 0), "production changed")
	require.ErrorIs(t, reliablePacketCompletionError(packetspool.Status{DurabilityUncertain: true}), packetspool.ErrUncertain)
	require.ErrorIs(t, reliablePacketCompletionError(packetspool.Status{CleanupError: "private backend cause"}), packetspool.ErrCleanup)
}

type reliableFiniteBuffer struct{ buffer *capture.PacketBuffer }

func (p reliableFiniteBuffer) GetPacketBuffer() *capture.PacketBuffer { return p.buffer }

func TestReliableFiniteProductionFreezesOnlyAfterFinalSeal(t *testing.T) {
	spool := finiteCompletionSpool(t, packetspool.DropNew)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	buffer := capture.NewPacketBuffer(ctx, 1)
	defer buffer.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	m := forwarding.New(forwarding.Config{BatchSize: 10, BatchTimeout: time.Hour, FinishCapture: func(bool) { close(entered); <-release }, BatchSink: func(*pipeline.PacketBatch) error {
		_, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}}}})
		return err
	}}, stats.New(), reliableFiniteBuffer{buffer: buffer}, ctx, nil)
	defer func() { require.NoError(t, m.Close()) }()
	_, err := m.AddObservedPacket(&pipeline.PacketEnvelope{})
	require.NoError(t, err)
	h := &Hunter{packetSpool: spool, packetProducer: m}
	var wg sync.WaitGroup
	wg.Add(1)
	go m.ForwardPackets(&wg)
	buffer.CloseInputs()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("source finalization not reached")
	}
	require.Zero(t, spool.Status().LastSequence)
	canceled, stop := context.WithCancel(t.Context())
	stop()
	_, err = h.waitReliablePacketProduction(canceled)
	require.ErrorIs(t, err, context.Canceled)
	unblock()
	target, err := h.waitReliablePacketProduction(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 1, target)
	require.EqualValues(t, 1, spool.Status().PendingRecords, "production completion is not remote custody")
	require.NoError(t, ctx.Err())
	wg.Wait()
}

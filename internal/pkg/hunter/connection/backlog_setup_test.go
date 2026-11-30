//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type backlogSetupStream struct {
	data.DataService_StreamPacketsClient
	ctx      context.Context
	sent     chan *data.PacketBatch
	controls chan *data.StreamControl
}

func (s *backlogSetupStream) Send(batch *data.PacketBatch) error {
	select {
	case s.sent <- batch:
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

func (s *backlogSetupStream) Recv() (*data.StreamControl, error) {
	select {
	case control := <-s.controls:
		return control, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

func (*backlogSetupStream) CloseSend() error { return nil }

func TestPacketPassSetupFailurePreservesBacklogAdmission(t *testing.T) {
	for _, failure := range []string{"attach", "ingress", "forwarder"} {
		t.Run(failure, func(t *testing.T) {
			attachErr := errors.New("packet stream attachment failed")
			factoryErr := errors.New("packet forwarding manager refused")
			queue := make(chan *pipeline.PacketBatch, 1)
			queue <- &pipeline.PacketBatch{Sequence: 7, Packets: []*pipeline.PacketEnvelope{{Data: []byte("memory")}}}
			counters := stats.New()
			diskDir := t.TempDir()
			var stream *backlogSetupStream
			var refused *forwarding.Manager
			recovered := false
			factory := &checkedRouteFactory{create: func(ctx context.Context, stream data.DataService_StreamPacketsClient) (*forwarding.Manager, error) {
				owner, err := forwarding.NewChecked(forwarding.Config{
					BatchSize: 1, DeferAdmission: true, ExternalProducer: true,
					DiskBufferEnabled: true, DiskBufferDir: diskDir, DiskBufferMaxSize: 1 << 20,
				}, counters, nil, ctx, queue)
				require.NoError(t, err)
				owner.SetStream(stream)
				payload := "disk"
				if !recovered {
					payload = "refused disk"
				}
				_, err = owner.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte(payload)})
				require.NoError(t, err)
				owner.SendBatch()
				require.EqualValues(t, 1, owner.GetDiskBufferMetrics().PendingBatches)
				if !recovered {
					refused = owner
					return owner, factoryErr
				}
				return owner, nil
			}}
			manager := New(Config{
				HunterID: "edge",
				OpenPacketStream: func(lifetime, _ context.Context, _ grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
					if !recovered && failure == "attach" {
						return nil, attachErr
					}
					stream = &backlogSetupStream{
						ctx: lifetime, sent: make(chan *data.PacketBatch, 4), controls: make(chan *data.StreamControl, 1),
					}
					first := &data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE}
					if !recovered && failure == "ingress" {
						first.Error = "ingress refused"
					}
					stream.controls <- first
					return stream, nil
				},
			}, counters, &mockFilterManager{}, nil, factory, nil)
			manager.ctx = t.Context()
			manager.connCtx, manager.connCancel = context.WithCancel(manager.ctx)
			manager.registration = &management.RegistrationResponse{}
			t.Cleanup(manager.cleanup)

			setup, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			install := func() (*forwarding.Manager, error) {
				manager.packetOperationMu.Lock()
				defer manager.packetOperationMu.Unlock()
				manager.forwardingPolicyMu.Lock()
				defer manager.forwardingPolicyMu.Unlock()
				return manager.installPacketPass(setup, false)
			}
			read := func() *data.PacketBatch {
				t.Helper()
				select {
				case batch := <-stream.sent:
					return batch
				case <-setup.Done():
					t.Fatal("packet stream did not send the expected message")
					return nil
				}
			}
			checkProbe := func(batch *data.PacketBatch) {
				t.Helper()
				require.Equal(t, "edge", batch.HunterId)
				require.Zero(t, batch.Sequence)
				require.Empty(t, batch.Packets)
			}

			owner, err := install()
			require.Nil(t, owner)
			wantRetirement := uint64(0)
			switch failure {
			case "attach":
				require.ErrorIs(t, err, attachErr)
				require.Nil(t, stream)
			case "ingress":
				require.ErrorContains(t, err, "processor rejected packet ingress")
				checkProbe(read())
				require.Empty(t, stream.sent)
			case "forwarder":
				require.ErrorIs(t, err, factoryErr)
				checkProbe(read())
				require.Empty(t, stream.sent)
				require.Zero(t, refused.GetDiskBufferMetrics().PendingBatches)
				wantRetirement = 1
			}
			manager.packetOperationMu.Lock()
			cleanupErr := manager.closeFailedPacketPass(nil)
			manager.packetOperationMu.Unlock()
			require.NoError(t, cleanupErr)
			require.ErrorIs(t, manager.packetPassSnapshot().ctx.Err(), context.Canceled)
			require.Nil(t, manager.GetForwardingManager())
			require.Zero(t, counters.GetForwarded())
			require.Len(t, queue, 1, "the refused route must leave the shared batch queued")
			require.Equal(t, wantRetirement, counters.GetRetirementDiscards(), "joined route explicitly settles its disk product")
			require.Equal(t, wantRetirement, counters.GetDropped())

			recovered = true
			owner, err = install()
			require.NoError(t, err)
			checkProbe(read())
			require.True(t, owner.IsPaused())
			require.Len(t, queue, 1)
			require.EqualValues(t, 1, owner.GetDiskBufferMetrics().PendingBatches)
			require.Empty(t, stream.sent)
			stream.controls <- &data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME}
			require.NoError(t, owner.WaitDelivery(setup))
			for _, want := range []struct {
				seq     uint64
				payload string
			}{{7, "memory"}, {1, "disk"}} {
				batch := read()
				require.Equal(t, want.seq, batch.Sequence)
				require.Len(t, batch.Packets, 1)
				require.Equal(t, want.payload, string(batch.Packets[0].Data))
			}
			require.Empty(t, stream.sent)
			require.Empty(t, queue)
			require.Zero(t, owner.GetDiskBufferMetrics().PendingBatches)
			require.EqualValues(t, 2, counters.GetForwarded())
			require.Equal(t, wantRetirement, counters.GetDropped())
		})
	}
}

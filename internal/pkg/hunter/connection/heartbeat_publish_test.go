//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

type controlledHeartbeatClient struct {
	management.ManagementServiceClient
	stream *controlledHeartbeatStream
	opened chan struct{}
}

func (c *controlledHeartbeatClient) Heartbeat(ctx context.Context, _ ...grpc.CallOption) (management.ManagementService_HeartbeatClient, error) {
	c.stream.ctx = ctx
	close(c.opened)
	return c.stream, nil
}

type controlledHeartbeatStream struct {
	grpc.ClientStream
	ctx            context.Context
	reports        chan *management.HunterHeartbeat
	replies        chan heartbeatReply
	blocked        bool
	receiverExited chan struct{}
	exitOnce       sync.Once
	sends          atomic.Int32
	maxSends       atomic.Int32
}

func (s *controlledHeartbeatStream) Send(hb *management.HunterHeartbeat) error {
	n := s.sends.Add(1)
	defer s.sends.Add(-1)
	for old := s.maxSends.Load(); n > old; old = s.maxSends.Load() {
		if s.maxSends.CompareAndSwap(old, n) {
			break
		}
	}
	select {
	case s.reports <- proto.Clone(hb).(*management.HunterHeartbeat):
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
	if s.blocked {
		<-s.ctx.Done()
		return s.ctx.Err()
	}
	return nil
}
func (s *controlledHeartbeatStream) Recv() (*management.ProcessorHeartbeat, error) {
	select {
	case reply := <-s.replies:
		if reply.err != nil {
			s.exitOnce.Do(func() { close(s.receiverExited) })
		}
		return reply.report, reply.err
	case <-s.ctx.Done():
		s.exitOnce.Do(func() { close(s.receiverExited) })
		return nil, s.ctx.Err()
	}
}
func startControlledHeartbeat(t *testing.T, blocked bool) (*Manager, *controlledHeartbeatStream, chan time.Time) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := &controlledHeartbeatStream{reports: make(chan *management.HunterHeartbeat, 4), replies: make(chan heartbeatReply), blocked: blocked, receiverExited: make(chan struct{})}
	client := &controlledHeartbeatClient{stream: s, opened: make(chan struct{})}
	ticks := make(chan time.Time)
	collector := stats.New()
	for range 3 {
		collector.IncrementCaptured()
	}
	m := &Manager{ctx: ctx, connCtx: ctx, connCancel: cancel, config: Config{HunterID: "edge"}, mgmtClient: client, statsCollector: collector, filterManager: &mockFilterManager{}, heartbeatTicks: ticks}
	m.generation.Store(1)
	m.setSelection("connected", "", "")
	m.connWg.Add(1)
	go m.sendHeartbeatsFor(m.snapshotHeartbeatOwner())
	select {
	case <-client.opened:
	case <-time.After(3 * time.Second):
		t.Fatal("stream not opened")
	}
	t.Cleanup(func() { cancel(); m.connWg.Wait() })
	return m, s, ticks
}
func receiveHeartbeat(t *testing.T, s *controlledHeartbeatStream) *management.HunterHeartbeat {
	t.Helper()
	select {
	case hb := <-s.reports:
		return hb
	case <-time.After(3 * time.Second):
		t.Fatal("report not sent")
		return nil
	}
}
func acknowledgeHeartbeat(t *testing.T, s *controlledHeartbeatStream, stamp int64) {
	t.Helper()
	select {
	case s.replies <- heartbeatReply{report: &management.ProcessorHeartbeat{TimestampNs: stamp}}:
	case <-time.After(3 * time.Second):
		t.Fatal("receiver not accepting ACK")
	}
}
func publishResult(t *testing.T, m *Manager, ctx context.Context) <-chan error {
	t.Helper()
	result := make(chan error, 1)
	go func() { result <- m.PublishHeartbeat(ctx) }()
	return result
}
func awaitHeartbeatResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("publication did not finish")
		return nil
	}
}
func TestPublishHeartbeatBeforeFirstTickAndCompletionPrecedence(t *testing.T) {
	m, s, _ := startControlledHeartbeat(t, false)
	m.config.CaptureCompleted = func() bool { return true }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := publishResult(t, m, ctx)
	hb := receiveHeartbeat(t, s)
	require.Equal(t, management.HunterStatus_STATUS_STOPPING, hb.Status)
	require.Equal(t, uint64(3), hb.Stats.PacketsCaptured)
	acknowledgeHeartbeat(t, s, hb.TimestampNs)
	require.NoError(t, awaitHeartbeatResult(t, result))
	require.Equal(t, int32(1), s.maxSends.Load())
	m.config.HasSourceFault = func() bool { return true }
	require.Equal(t, management.HunterStatus_STATUS_ERROR, m.calculateStatus())
	m.config.HasSourceFault = nil
	m.config.HasTerminalFault = func() bool { return true }
	require.Equal(t, management.HunterStatus_STATUS_ERROR, m.calculateStatus())
}
func TestPublishHeartbeatCannotUseEarlierPeriodicAcknowledgement(t *testing.T) {
	m, s, ticks := startControlledHeartbeat(t, false)
	ticks <- time.Now()
	periodic := receiveHeartbeat(t, s)
	m.statsCollector.(*stats.Collector).IncrementCaptured()
	result := publishResult(t, m, context.Background())
	// The periodic report must settle before a requested snapshot is admitted.
	acknowledgeHeartbeat(t, s, periodic.TimestampNs)
	final := receiveHeartbeat(t, s)
	require.Greater(t, final.TimestampNs, periodic.TimestampNs)
	require.Equal(t, uint64(3), periodic.Stats.PacketsCaptured)
	require.Equal(t, uint64(4), final.Stats.PacketsCaptured, "snapshot must be sampled at sender admission")
	select {
	case err := <-result:
		t.Fatalf("earlier report acknowledged final publication: %v", err)
	default:
	}
	acknowledgeHeartbeat(t, s, final.TimestampNs)
	require.NoError(t, awaitHeartbeatResult(t, result))
	require.Equal(t, int32(1), s.maxSends.Load())
}
func TestPublishHeartbeatCancellationJoinsBlockedSendAndReceiver(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel", true: "deadline"}[deadline], func(t *testing.T) {
			m, s, _ := startControlledHeartbeat(t, true)
			var ctx context.Context
			var cancel context.CancelFunc
			if deadline {
				ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
			} else {
				ctx, cancel = context.WithCancel(context.Background())
			}
			defer cancel()
			result := publishResult(t, m, ctx)
			receiveHeartbeat(t, s)
			if !deadline {
				cancel()
			}
			err := awaitHeartbeatResult(t, result)
			require.ErrorIs(t, err, ctx.Err())
			select {
			case <-s.receiverExited:
			default:
				t.Fatal("publication returned before receiver exit")
			}
			require.Zero(t, s.sends.Load(), "blocked send must be joined")
		})
	}
}
func TestPublishHeartbeatStreamErrorAndStaleOwnerCannotAcknowledgeSuccessor(t *testing.T) {
	m, s, _ := startControlledHeartbeat(t, false)
	result := publishResult(t, m, context.Background())
	receiveHeartbeat(t, s)
	// Replacement bookkeeping must not let this old worker cancel a successor.
	m.generation.Store(2)
	sentinel := errors.New("peer heartbeat failure")
	s.replies <- heartbeatReply{err: sentinel}
	require.ErrorIs(t, awaitHeartbeatResult(t, result), sentinel)
	require.False(t, m.reconnecting)
	require.NoError(t, m.connCtx.Err())
	select {
	case <-s.receiverExited:
	default:
		t.Fatal("receiver not joined")
	}
}
func TestPublishHeartbeatPreAdmissionCancellationLeavesPeriodicOwner(t *testing.T) {
	m, s, ticks := startControlledHeartbeat(t, false)
	ticks <- time.Now()
	hb := receiveHeartbeat(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, m.PublishHeartbeat(ctx), context.Canceled)
	require.NoError(t, s.ctx.Err())
	acknowledgeHeartbeat(t, s, hb.TimestampNs)
}

func TestPublishHeartbeatInvalidAcknowledgementRetiresStream(t *testing.T) {
	for _, kind := range []string{"zero", "wrong", "nil"} {
		t.Run(kind, func(t *testing.T) {
			m, s, _ := startControlledHeartbeat(t, false)
			result := publishResult(t, m, context.Background())
			hb := receiveHeartbeat(t, s)
			var report *management.ProcessorHeartbeat
			if kind != "nil" {
				report = &management.ProcessorHeartbeat{}
				if kind == "wrong" {
					report.TimestampNs = hb.TimestampNs + 1
				}
			}
			s.replies <- heartbeatReply{report: report}
			require.ErrorContains(t, awaitHeartbeatResult(t, result), "invalid heartbeat acknowledgement")
			select {
			case <-s.receiverExited:
			default:
				t.Fatal("invalid ACK returned before receiver join")
			}
		})
	}
}

func TestPublishHeartbeatOwnerEndsWithoutAcknowledgement(t *testing.T) {
	m, s, _ := startControlledHeartbeat(t, false)
	result := publishResult(t, m, context.Background())
	receiveHeartbeat(t, s)
	m.connCancel()
	require.Error(t, awaitHeartbeatResult(t, result))
	select {
	case <-s.receiverExited:
	default:
		t.Fatal("owner-ended receiver not joined")
	}
}

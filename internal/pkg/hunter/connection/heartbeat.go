//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
)

var ErrHeartbeatUnavailable = errors.New("heartbeat generation unavailable")

type heartbeatRequest struct {
	ctx    context.Context
	result chan error
}

type heartbeatLane struct {
	generation uint64
	requests   chan *heartbeatRequest
	done       chan struct{}
	cancel     context.CancelFunc
	err        error // Written before done closes; immutable afterward.
}

// PublishHeartbeat submits a current snapshot to the sole heartbeat sender and
// waits for that report's exact timestamp acknowledgement. It does not replay a
// request onto a successor connection. The caller owns its deadline; no default
// timeout is added. Cancellation after admission retires and joins the affected
// stream before returning so a blocked Send cannot outlive this request.
func (m *Manager) PublishHeartbeat(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.heartbeatMu.Lock()
	if m.heartbeatChanged == nil {
		m.heartbeatChanged = make(chan struct{})
	}
	for m.heartbeatLane == nil {
		changed := m.heartbeatChanged
		m.heartbeatMu.Unlock()
		var ownerDone <-chan struct{}
		if m.ctx != nil {
			ownerDone = m.ctx.Done()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ownerDone:
			if err := ctx.Err(); err != nil {
				return err
			}
			return ErrHeartbeatUnavailable
		case <-changed:
		}
		m.heartbeatMu.Lock()
	}
	lane := m.heartbeatLane
	m.heartbeatMu.Unlock()
	return publishHeartbeatOnLane(ctx, lane)
}

func publishHeartbeatOnLane(ctx context.Context, lane *heartbeatLane) error {
	req := &heartbeatRequest{ctx: ctx, result: make(chan error, 1)}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-lane.done:
		if err := ctx.Err(); err != nil {
			return err
		}
		return lane.err
	case lane.requests <- req:
	}
	select {
	case err := <-req.result:
		if ctx.Err() == nil {
			return err
		}
		lane.cancel()
		<-lane.done
		return ctx.Err()
	case <-ctx.Done():
		lane.cancel()
		<-lane.done
		return ctx.Err()
	case <-lane.done:
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A matching ACK linearized before stream retirement remains valid.
		select {
		case err := <-req.result:
			return err
		default:
		}
		return lane.err
	}
}

func (m *Manager) installHeartbeatLane(lane *heartbeatLane) {
	m.heartbeatMu.Lock()
	defer m.heartbeatMu.Unlock()
	m.heartbeatLane = lane
	m.activeHeartbeat.Store(lane)
	if m.heartbeatChanged != nil {
		close(m.heartbeatChanged)
	}
	m.heartbeatChanged = make(chan struct{})
}

func (m *Manager) retireHeartbeatLane(lane *heartbeatLane, err error) {
	m.heartbeatMu.Lock()
	defer m.heartbeatMu.Unlock()
	lane.err = err
	m.activeHeartbeat.CompareAndSwap(lane, nil)
	if m.heartbeatLane == lane {
		m.heartbeatLane = nil
	}
	close(lane.done)
}

type heartbeatReply struct {
	report *management.ProcessorHeartbeat
	err    error
}

func (m *Manager) sendHeartbeatsFor(owner heartbeatOwner) {
	ctx, cancel := context.WithCancel(owner.ctx)
	lane := &heartbeatLane{generation: owner.generation, requests: make(chan *heartbeatRequest), done: make(chan struct{}), cancel: cancel}
	m.installHeartbeatLane(lane)
	var receiverDone chan struct{}
	var stopRequest func()
	var request *heartbeatRequest
	result := error(ErrHeartbeatUnavailable)
	defer func() {
		if stopRequest != nil {
			stopRequest()
		}
		cancel()
		if receiverDone != nil {
			<-receiverDone
		}
		if owner.ctx.Err() == nil {
			if result != ErrHeartbeatUnavailable && (request == nil || request.ctx.Err() == nil) {
				logger.Error("Heartbeat stream failed", "hunter_id", owner.hunterID, "error", result)
			}
			m.markGenerationDisconnected(owner.generation)
		}
		m.retireHeartbeatLane(lane, result)
		// Retirement publishes the final lane result and clears its owner.
		// A connection join must include that last mutation, not only its RPCs.
		m.connWg.Done()
	}()
	stream, err := owner.client.Heartbeat(ctx)
	if err != nil {
		result = fmt.Errorf("open heartbeat stream: %w", err)
		return
	}
	replies := make(chan heartbeatReply, 1)
	receiverDone = make(chan struct{})
	go func() {
		defer close(receiverDone)
		for {
			report, err := stream.Recv()
			select {
			case replies <- heartbeatReply{report, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				cancel()
				return
			}
		}
	}()
	ticks := m.heartbeatTicks
	if ticks == nil {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		ticks = ticker.C
	}
	var pending *management.HunterHeartbeat
	var lastStamp int64
	for {
		requestCh := lane.requests
		tickCh := ticks
		if pending != nil {
			requestCh = nil
			tickCh = nil
		}
		select {
		case <-ctx.Done():
			select {
			case reply := <-replies:
				if reply.err != nil {
					result = fmt.Errorf("receive heartbeat acknowledgement: %w", reply.err)
				}
			default:
			}
			return
		case reply := <-replies:
			if reply.err != nil {
				result = fmt.Errorf("receive heartbeat acknowledgement: %w", reply.err)
				return
			}
			if pending == nil || reply.report == nil || reply.report.TimestampNs != pending.TimestampNs {
				result = errors.New("invalid heartbeat acknowledgement timestamp")
				return
			}
			logger.Debug("Heartbeat acknowledged", "processor_status", reply.report.Status, "hunters_connected", reply.report.HuntersConnected)
			if request != nil {
				stopRequest()
				stopRequest = nil
				request.result <- nil
				request = nil
			}
			pending = nil
			continue
		case request = <-requestCh:
			if request.ctx.Err() != nil {
				request.result <- request.ctx.Err()
				request = nil
				continue
			}
			// Only this frozen child stream can be canceled by the admitted request.
			callbackDone := make(chan struct{})
			stop := context.AfterFunc(request.ctx, func() { cancel(); close(callbackDone) })
			stopRequest = func() {
				if !stop() {
					<-callbackDone
				}
			}
		case <-tickCh:
		}
		stamp := time.Now().UnixNano()
		if stamp <= lastStamp {
			if lastStamp == math.MaxInt64 {
				result = errors.New("heartbeat timestamp identity exhausted")
				return
			}
			stamp = lastStamp + 1
		}
		lastStamp = stamp
		pending = m.heartbeatReport(owner, stamp)
		if err := stream.Send(pending); err != nil {
			result = fmt.Errorf("send heartbeat: %w", err)
			return
		}
	}
}

// heartbeatReport samples only when the sole sender admits a new report.
func (m *Manager) heartbeatReport(owner heartbeatOwner, stamp int64) *management.HunterHeartbeat {
	activeFilters := uint32(m.filterManager.GetFilterCount()) // #nosec G115 - bounded filter collection.
	var observation capture.BufferObservation
	if m.captureManager != nil {
		observation = capture.ObserveBufferFor(m.statsCollector, m.captureManager.GetPacketBuffer)
	}
	var stats *management.HunterStats
	if sampled, ok := m.statsCollector.(interface {
		ToProtoWithCapture(uint32, capture.PacketBufferSnapshot) *management.HunterStats
	}); ok {
		stats = sampled.ToProtoWithCapture(activeFilters, observation.Queue)
		if m.captureManager != nil {
			// The collector already published cumulative capture counters from
			// its barrier. Only apply the queue gauges from the earlier sample.
			applyCaptureBufferGauges(stats, observation.Queue)
		}
	} else {
		stats = m.statsCollector.ToProto(activeFilters)
		if m.captureManager != nil {
			applyCaptureBufferObservation(stats, observation)
		}
	}
	report := &management.HunterHeartbeat{HunterId: owner.hunterID, HeartbeatGeneration: owner.token, TimestampNs: stamp, Status: m.calculateStatus(), Stats: stats}
	logger.Debug("Sending heartbeat",
		"hunter_id", owner.hunterID,
		"active_filters", activeFilters,
		"packets_captured", stats.PacketsCaptured,
		"packets_forwarded", stats.PacketsForwarded,
		"packets_dropped", stats.PacketsDropped,
		"capture_buffer_regular_drops", stats.CaptureBufferRegularDrops,
		"capture_buffer_sip_drops", stats.CaptureBufferSipDrops,
		"capture_buffer_sip_demotions", stats.CaptureBufferSipDemotions,
		"capture_buffer_regular_len", stats.CaptureBufferRegularLen,
		"capture_buffer_regular_capacity", stats.CaptureBufferRegularCapacity,
		"capture_buffer_sip_len", stats.CaptureBufferSipLen,
		"capture_buffer_sip_capacity", stats.CaptureBufferSipCapacity,
		"capture_buffer_output_len", stats.CaptureBufferOutputLen,
		"capture_buffer_output_capacity", stats.CaptureBufferOutputCapacity,
		"batch_channel_drops", stats.BatchChannelDrops,
		"drop_warning_basis", "cumulative reported drops / original capture records (heuristic)",
		"status", report.Status)
	return report
}

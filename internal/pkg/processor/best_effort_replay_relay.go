//go:build processor || tap || all

package processor

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// Keep the newest pass's route across payload RPC reopens. An upstream
// registration replacement cannot inherit a prefix that it never accepted.
type bestEffortReplayRelayRegistry struct {
	mu     sync.Mutex
	passes map[string]*bestEffortReplayRelayPass
}

type bestEffortReplayRelayPass struct {
	identity, previous  packetwire.BestEffortReplayIdentity
	registration        <-chan struct{}
	fragments, recipe   uint32
	offlineTCPOriginals uint32
	route               upstream.ReplayRelayRoute
	attached            bool
}

func (p *Processor) supportsBestEffortReplayRelay() bool {
	return p.supportsLiveFragmentIngress() || p.supportsLiveFragmentPacketRelay()
}

func (p *Processor) attachBestEffortReplayRoute(ctx context.Context, open *data.BestEffortReplayRelayOpen, id packetwire.BestEffortReplayIdentity, registration <-chan struct{}) (*bestEffortReplayRelayPass, func(), error) {
	if registration == nil {
		return nil, nil, status.Error(codes.FailedPrecondition, "best-effort replay relay requires versioned registration")
	}
	owners := &p.bestEffortReplayRoutes
	owners.mu.Lock()
	defer owners.mu.Unlock()
	select {
	case <-registration:
		return nil, nil, packetRegistrationRetired(ctx)
	default:
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, status.FromContextError(err).Err()
	}
	previous := owners.passes[open.Origin]
	if previous != nil {
		if previous.attached {
			return nil, nil, status.Error(codes.Aborted, "best-effort replay origin already has an active relay stream")
		}
		if previous.previous == id {
			return nil, nil, status.Error(codes.FailedPrecondition, "best-effort replay relay pass is retired")
		}
		if previous.identity == id && (previous.registration != registration || previous.fragments != open.FragmentOriginalsVersion ||
			previous.recipe != open.FragmentViewRecipeVersion || previous.offlineTCPOriginals != open.OfflineTcpOriginalsVersion) {
			return nil, nil, status.Error(codes.FailedPrecondition, "best-effort replay relay pass registration or profile changed")
		}
	}
	pass := previous
	if previous == nil || previous.identity != id {
		limit := p.config.MaxHunters
		if limit <= 0 {
			limit = constants.DefaultMaxHunters
		}
		if previous == nil && len(owners.passes) >= limit {
			for origin, candidate := range owners.passes {
				if candidate.attached {
					continue
				}
				select {
				case <-candidate.registration:
					delete(owners.passes, origin)
				default:
				}
			}
			if len(owners.passes) >= limit {
				return nil, nil, status.Error(codes.ResourceExhausted, "best-effort replay relay capacity unavailable")
			}
		}
		pass = &bestEffortReplayRelayPass{
			identity: id, registration: registration, fragments: open.FragmentOriginalsVersion, recipe: open.FragmentViewRecipeVersion,
			offlineTCPOriginals: open.OfflineTcpOriginalsVersion,
		}
		if previous != nil {
			pass.previous = previous.identity
		}
		if owners.passes == nil {
			owners.passes = make(map[string]*bestEffortReplayRelayPass)
		}
		owners.passes[open.Origin] = pass
	}
	pass.attached = true
	return pass, func() {
		owners.mu.Lock()
		defer owners.mu.Unlock()
		pass.attached = false
	}, nil
}

// relayBestEffortReplay carries flow-only controls while the input is idle.
// The terminal owns acknowledged output and the deliberate half-close barrier.
func relayBestEffortReplay[M any](p *Processor, stream grpc.BidiStreamingServer[M, data.StreamControl], open *data.BestEffortReplayRelayOpen, bits, widthOffer uint32, retired <-chan struct{}, unwrap func(*M) (*data.PacketBatch, error), record func(*data.PacketBatch, time.Time) error) error {
	ctx := stream.Context()
	id, err := packetwire.ValidateBestEffortReplayRelayOpen(open)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if !p.supportsLiveFragmentPacketRelay() {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineProvenanceUnsupported.Error())
	}
	if version := open.OfflineTcpOriginalsVersion; version != 0 && !p.upstreamManager.SupportsOfflineTCPOriginalsVersion(version) {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	pass, detach, err := p.attachBestEffortReplayRoute(ctx, open, id, retired)
	if err != nil {
		return err
	}
	defer detach()
	lifetime, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		select {
		case <-lifetime.Done():
		case <-retired:
			cancel(packetRegistrationRetired(ctx))
		}
	}()
	route, ready, err := p.upstreamManager.OpenBestEffortReplayRelay(lifetime, open, pass.route)
	if err != nil {
		return replayRelayStatus(lifetime, err)
	}
	defer func() {
		if err := route.Close(); err != nil {
			logger.Error("Close upstream best-effort replay stream", "origin", open.Origin, "error", err)
		}
	}()
	go func() {
		select {
		case <-lifetime.Done():
		case <-route.RouteDone():
			cancel(status.Error(codes.Unavailable, "best-effort replay relay registration retired"))
		}
	}()
	if ready.GetOfflineTcpOriginalsVersion() != open.OfflineTcpOriginalsVersion {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	selected, err := packetwire.NormalizeLinkTypeBits(ready.RawLinkTypeBits)
	if err != nil || selected < bits {
		return status.Error(codes.FailedPrecondition, "best-effort replay relay cannot preserve the registered link code width")
	}
	pass.route = route.Route()
	if err := checkReplayRelayLifetime(lifetime, retired, route.RouteDone()); err != nil {
		return err
	}
	if err := confirmPacketStream(stream); err != nil {
		return err
	}
	send, stopSend := registrationSend(lifetime, retired, packetRegistrationRetired(ctx), stream.Send)
	defer stopSend()
	readiness := proto.CloneOf(ready)
	readiness.RawLinkTypeBits = packetwire.WireLinkTypeSelection(widthOffer, bits)
	if err := send(readiness); err != nil {
		return replayRelayStatus(lifetime, err)
	}

	read, stopRead := registrationIO(lifetime, retired, packetRegistrationRetired(ctx), func(struct{}) (*M, error) { return stream.Recv() })
	defer stopRead()
	var halfClosing atomic.Bool
	inputDone := make(chan error, 1)
	workerDone := make(chan struct{})
	defer func() { cancel(nil); <-workerDone }()
	go func() {
		defer close(workerDone)
		var last uint64
		for {
			message, err := read(struct{}{})
			if errors.Is(err, io.EOF) {
				halfClosing.Store(true)
				err = route.CloseSend()
				inputDone <- err
				if err != nil && !errors.Is(err, io.EOF) {
					cancel(err)
				}
				return
			}
			if err == nil {
				wire, unwrapErr := unwrap(message)
				err = unwrapErr
				if err == nil {
					err = p.forwardBestEffortReplayBatch(lifetime, route, open, id, bits, last, wire, record)
					if err == nil {
						last = wire.Sequence
					}
				}
			}
			if err != nil {
				// gRPC can report EOF on Send before Recv returns the actual
				// downstream status. Leave that status to the sole reader.
				if !errors.Is(err, io.EOF) {
					cancel(err)
				}
				inputDone <- err
				return
			}
		}
	}()
	for {
		control, err := route.Recv()
		if lifetime.Err() != nil {
			return replayRelayStatus(lifetime, err)
		}
		if errors.Is(err, io.EOF) {
			if !halfClosing.Load() {
				return status.Error(codes.Unavailable, "best-effort replay relay ended before the origin half-closed")
			}
			if err := <-inputDone; err != nil {
				return replayRelayStatus(lifetime, err)
			}
			return checkReplayRelayLifetime(lifetime, retired, route.RouteDone())
		}
		if err != nil {
			return replayRelayStatus(lifetime, err)
		}
		if err := send(control); err != nil {
			return replayRelayStatus(lifetime, err)
		}
	}
}

func (p *Processor) forwardBestEffortReplayBatch(ctx context.Context, route upstream.BestEffortReplayRelay, open *data.BestEffortReplayRelayOpen, id packetwire.BestEffortReplayIdentity, bits uint32, last uint64, wire *data.PacketBatch, record func(*data.PacketBatch, time.Time) error) error {
	if p.filterProcessingBlocked() {
		return status.Error(codes.Unavailable, "filter policy is faulted; packet processing blocked")
	}
	if err := id.ValidateBatch(open.Origin, wire); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if wire.Sequence <= last {
		return status.Error(codes.FailedPrecondition, "best-effort replay sequence did not increase on the relay stream")
	}
	if version := open.OfflineTcpOriginalsVersion; version != 0 {
		if err := checkOfflineTCPReplayBatch(wire, bits); err != nil {
			return err
		}
		if err := grpcadapter.VerifyPacketBatchWithOfflineTCPOriginalsForVersion(wire, version); err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
	} else {
		if err := p.checkReliableFragmentCustodyPolicy(wire); err != nil {
			return status.Error(codes.PermissionDenied, err.Error())
		}
		if _, err := decodeBestEffortReplayBatch(wire, bits, open.FragmentOriginalsVersion, open.FragmentViewRecipeVersion); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return replayRelayStatus(ctx, err)
	}
	if err := record(wire, time.Now()); err != nil {
		return err
	}
	return route.Send(wire)
}

func checkReplayRelayLifetime(ctx context.Context, retired, routeDone <-chan struct{}) error {
	select {
	case <-retired:
		return packetRegistrationRetired(ctx)
	case <-routeDone:
		return status.Error(codes.Unavailable, "best-effort replay relay registration retired")
	default:
		return replayRelayStatus(ctx, ctx.Err())
	}
}

func replayRelayStatus(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); cause != nil {
		err = cause
	}
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return status.FromContextError(err).Err()
	}
	if errors.Is(err, packetwire.ErrOfflineProvenanceUnsupported) || errors.Is(err, packetwire.ErrFragmentOriginalsUnsupported) ||
		errors.Is(err, packetwire.ErrFragmentViewRecipeUnsupported) || errors.Is(err, packetwire.ErrOfflineTCPOriginalsUnsupported) {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	return err
}

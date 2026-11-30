package capture

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
)

// RunOfflineSourceOrderStream reads one finite pass in argument order, including
// repeated paths and backward timestamps. Only one source is open at a time.
// The unbuffered handoff bounds read-ahead; the consumer must honor cancellation
// and finish when its input closes. Source faults close input without canceling
// work already handed off to the consumer.
// It owns neither the caller's context nor any persistent backing registry.
func RunOfflineSourceOrderStream(ctx context.Context, paths []string, filter string, options CaptureOptions, consumer func(context.Context, <-chan PacketInfo) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(paths) == 0 {
		return errors.New("at least one offline source is required")
	}
	if cfg, ok := ctx.Value(offlineBackingsKey{}).(offlineBackingsConfig); ok && cfg.registry != nil {
		return errors.New("finite offline source runner does not support backing registry contexts")
	}
	if consumer == nil {
		return errors.New("offline consumer is required")
	}
	var err error
	ctx, err = withOfflineReaderOptions(ctx, options)
	if err != nil {
		return err
	}
	maxFiles := offlineFileLimitFromContext(ctx)
	if uint64(len(paths)) > uint64(maxFiles) {
		return fmt.Errorf("offline capture supports at most %d sources (got %d)", maxFiles, len(paths))
	}
	options = options.Clone()
	predicate, err := offlinePredicate(filter, options)
	if err != nil {
		return err
	}
	if options.LivePredicate != nil || options.FilterInstaller != nil || options.Promiscuous != nil || options.Snaplen != 0 || options.ReassembleIPFragmentsWhen != nil {
		return errors.New("offline source runner does not support live socket or dynamic capture options")
	}
	if options.OnCaptureActivation != nil && options.SourceNodeID == "" {
		return errors.New("capture activation callback requires source node identity")
	}
	devices := make([]pcaptypes.PcapInterface, len(paths))
	for i, path := range paths {
		if path == "" {
			return errors.New("offline source path is empty")
		}
		devices[i] = pcaptypes.CreateOfflinePathInterface(path)
	}
	scopes, err := prepareObservationSources(devices, options.SourceNodeID, rand.Reader)
	if err != nil {
		return err
	}
	if options.IPv4Defrag != (IPv4DefragConfig{}) {
		ctx = WithIPv4DefragConfig(ctx, options.IPv4Defrag)
	}
	if options.IPv6Defrag != (IPv6DefragConfig{}) {
		ctx = WithIPv6DefragConfig(ctx, options.IPv6Defrag)
	}
	esp := options.ESPConfig
	if esp == nil {
		cfg := offlineESPConfigFromContext(ctx)
		esp = &cfg
	}
	if err := esp.Validate(); err != nil {
		return err
	}
	ctx = WithOfflineESPConfig(ctx, *esp)
	ctx, err = withOfflineFragmentPools(ctx)
	if err != nil {
		return err
	}
	// Header/filter readiness is all-or-none. Close each preflight cursor before
	// opening the next; execution must match these retained metadata baselines.
	baselines := make([]os.FileInfo, len(devices))
	for i, dev := range devices {
		cursor, err := newOfflinePredicateCursor(ctx, dev, uint32(i), predicate)
		if err != nil {
			return err
		}
		baselines[i] = cursor.inputGuard.original
		if err := errors.Join(cursor.inputGuard.Validate(), closeOfflineCursor(cursor)); err != nil {
			return err
		}
	}
	if options.OnCaptureActivation != nil {
		if err := options.OnCaptureActivation(scopes[0].CaptureEpoch()); err != nil {
			return err
		}
	}
	ctx, finishFragments := beginOfflineFragmentPass(ctx, options.OnOfflineFragmentDiagnostics)
	defer finishFragments()
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var terminalErr error
	reportRuntime := func(err error) {
		if err == nil || terminalErr != nil || allPacketReadCauses(err, func(cause error) bool {
			return errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded)
		}) {
			return
		}
		terminalErr = err
		if options.OnRuntimeError != nil {
			options.OnRuntimeError(err)
		}
	}
	packets := make(chan PacketInfo)
	done := make(chan error, 1)
	go func() { err := consumer(ctx, packets); cancel(); done <- err }()
	var producerErr error
	var highWater offlineObservationClock
	var acceptedHighWater offlineObservationClock
	var originals *fragmentOriginalBudget
	if options.RetainFragmentOriginals && options.ReassembleIPFragments {
		originals = &fragmentOriginalBudget{limit: maxFragmentOriginalBytes}
	}
	abandonedPending := false
	pacer := newOfflinePacer(ctx, options.OfflinePace)
	for i, dev := range devices {
		if err := ctx.Err(); err != nil {
			producerErr = err
			break
		}
		inputCtx := context.WithValue(ctx, offlineInputBaselineKey{}, baselines[i])
		inputCtx = context.WithValue(inputCtx, offlineRuntimeErrorKey{}, reportRuntime)
		cursor, err := newOfflinePredicateCursor(inputCtx, dev, uint32(i), predicate)
		if err != nil {
			reportRuntime(err)
			producerErr = err
			break
		}
		cursor.allowRegression = true
		cursor.originalBudget = originals
		cursor.preserveFragments = !options.ReassembleIPFragments
		cursor.onOriginalRecord = options.OnOriginalRecord
		cursor.highWater = &highWater
		if scopes != nil {
			cursor.sourceScope = scopes[i]
		}
		for {
			var packet PacketInfo
			packet, err = cursor.Next(ctx)
			if err != nil {
				break
			}
			if err = pacer.wait(ctx, packet); err != nil {
				abandonedPending = true
				break
			}
			observePacket(&packet)
			select {
			case packets <- packet:
				pacer.accepted(packet)
				acceptedHighWater = highWater
			case <-ctx.Done():
				err = ctx.Err()
				abandonedPending = true
			}
			if err != nil {
				break
			}
		}
		if packetReadEOF(err) {
			err = nil
		}
		reportRuntime(err)
		closeErr := closeOfflineCursor(cursor)
		reportRuntime(closeErr)
		producerErr = errors.Join(err, closeErr)
		if producerErr != nil {
			break
		}
	}
	if options.OnOfflineObservationComplete != nil {
		// A pending paced or blocked-send record never entered analysis. Preserve
		// only the accepted prefix if that record is abandoned. Actual EOF and
		// reader faults still publish valid BPF-excluded trailing progress.
		if abandonedPending {
			highWater = acceptedHighWater
		}
		options.OnOfflineObservationComplete(highWater.high, highWater.seen)
	}
	close(packets)
	// A source failure ends input, but does not revoke an already handed-off
	// record. Let the consumer finish that prefix and observe channel closure.
	// Parent cancellation and consumer failure still cancel the shared context.
	consumerErr := <-done
	if consumerErr != nil {
		return errors.Join(producerErr, fmt.Errorf("offline consumer: %w", consumerErr))
	}
	if producerErr != nil {
		if allPacketReadCauses(producerErr, func(cause error) bool { return errors.Is(cause, context.Canceled) }) && parent.Err() == nil {
			return errors.Join(producerErr, ErrOfflineConsumerStopped)
		}
		return producerErr
	}
	return parent.Err()
}

type offlineInputBaselineKey struct{}
type offlineRuntimeErrorKey struct{}

// A zero time is a valid supplied timestamp, so availability is explicit.
type offlineObservationClock struct {
	high time.Time
	seen bool
}

func (c *offlineObservationClock) advance(at time.Time) {
	if !c.seen || at.After(c.high) {
		c.high, c.seen = at, true
	}
}

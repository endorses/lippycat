//go:build tap || all

package tap

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip"
	voipadmission "github.com/endorses/lippycat/internal/pkg/voip/admission"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
)

// Each domain owns its registry and TCP stream identity. Raw Call-ID remains
// visible to central output, whose historical grouping is not local authority.
type tapVoIPRouting struct {
	stopParent     func() bool
	workerCtx      context.Context
	cancelWorkers  context.CancelFunc
	lifecycleMu    sync.RWMutex
	transitionMu   sync.Mutex
	paused         bool
	abortRequested atomic.Bool
	started        bool
	newGeneration  map[mediaadmission.DomainID]func(context.Context) (*voip.TapTCPHandler, *pipeline.ReassemblyEngine, error)
	runWG          sync.WaitGroup
	finishing      bool
	finishOnce     sync.Once
	finishErr      error
	closeOnce      sync.Once
	config         mediaadmission.Config
	adapter        *voipprocessor.SourceAdapter
	children       map[mediaadmission.DomainID]*voipprocessor.SourceAdapter
	engines        map[mediaadmission.DomainID]*pipeline.ReassemblyEngine
	handlers       []*voip.TapTCPHandler
	bridges        []*voipadmission.Bridge
	injection      chan source.InjectedPacket
	shards         int
	retention      *sipretention.Owner
	tcpOriginals   *sipretention.Owner
	retentionError func(error)
	singleFile     bool
}

type tapVoIPSourcePolicy struct {
	Policies           voip.CapturePolicies
	Resolver           voip.RemoteMediaResolver
	InterfaceDomains   map[string]mediaadmission.DomainID
	RetainTCPOriginals bool
	SingleReplayFile   bool
}

// newTapVoIPCapturePass installs fresh native protocol state at a joined source
// boundary. Shared authority, retention and output owners are borrowed by the
// routing children and remain owned by the command for the whole run.
func newTapVoIPCapturePass(ctx context.Context, localSource *source.LocalSource, procConfig voipprocessor.Config, streamConfig voip.Config, shards int, session *admissionintegration.Session, grace time.Duration, interfaces []string, policies tapVoIPSourcePolicy) (tapCapturePass, error) {
	streamConfig.TCPDiagnostics = localSource.EnsureTCPDiagnostics()
	procConfig.ObservationClock = localSource.ProtocolObservationClock()
	procConfig.FileCorrelationIsolation = localSource.IsFiniteReplay()
	procConfig.LiveCorrelationIsolation = !localSource.IsFiniteReplay()
	procConfig.CheckedFileCorrelationIsolation = procConfig.FileCorrelationIsolation && procConfig.CheckedFileCorrelationIsolation
	routing, err := newTapVoIPRouting(procConfig, streamConfig, shards, session, grace, interfaces, policies)
	if err != nil {
		return tapCapturePass{}, err
	}
	if err := localSource.SetLocalSIPSelectionRequired(procConfig.LocalSIPSelector.Configured()); err != nil {
		routing.Close()
		return tapCapturePass{}, err
	}
	localSource.SetVoIPProcessor(routing.adapter)
	localSource.SetTCPInjectionChannel(routing.injection)
	localSource.SetTCPAssembler(routing)
	return tapCapturePass{
		Start: func() { routing.Start(ctx) },
		Close: func() error { routing.Close(); return nil },
	}, nil
}

func newTapVoIPRouting(procConfig voipprocessor.Config, streamConfig voip.Config, shards int, session *admissionintegration.Session, grace time.Duration, interfaces []string, policyOptions ...tapVoIPSourcePolicy) (_ *tapVoIPRouting, err error) {
	streamConfig = voip.WithSIPRetention(streamConfig)
	procConfig.SIPRetention = streamConfig.SIPRetention
	procConfig.OnSIPRetentionError = streamConfig.OnSIPRetentionError
	policies := tapVoIPSourcePolicy{}
	if len(policyOptions) > 0 {
		policies = policyOptions[0]
	}
	normalized, policyErr := policies.Policies.Normalize()
	if policyErr != nil {
		return nil, policyErr
	}
	policies.Policies = normalized
	grace = effectiveTapVoIPGrace(grace)
	cfg := mediaadmission.DefaultConfig()
	if session != nil {
		cfg = session.Config
	} else if procConfig.MaxCalls <= 0 {
		// Disabled admission preserves the processor's historical default
		// substitution before partitioning its process budget.
		procConfig.MaxCalls = voipprocessor.DefaultConfig().MaxCalls
	}
	if len(policies.InterfaceDomains) > 0 {
		if session != nil {
			for iface, domain := range policies.InterfaceDomains {
				if cfg.DomainForInterface(iface) != domain {
					return nil, fmt.Errorf("tap interface domain for %s conflicts with RTP admission", iface)
				}
			}
		} else {
			cfg.InterfaceDomains = policies.InterfaceDomains
		}
	}
	domains := cfg.Domains()
	// Limits are process budgets. Partition them deterministically instead of
	// multiplying each configured cap by the number of observation domains.
	if procConfig.MaxCalls < len(domains) || (procConfig.MaxEndpointAssociations > 0 && procConfig.MaxEndpointAssociations < len(domains)) || (streamConfig.MaxStreams > 0 && streamConfig.MaxStreams < len(domains)) {
		return nil, fmt.Errorf("VoIP call/endpoint/positive TCP stream limit must accommodate %d observation domains", len(domains))
	}
	workerCtx, cancelWorkers := context.WithCancel(context.Background())
	r := &tapVoIPRouting{retention: streamConfig.SIPRetention, workerCtx: workerCtx, cancelWorkers: cancelWorkers, config: cfg, children: make(map[mediaadmission.DomainID]*voipprocessor.SourceAdapter), engines: make(map[mediaadmission.DomainID]*pipeline.ReassemblyEngine), injection: make(chan source.InjectedPacket, 1000), shards: shards, newGeneration: make(map[mediaadmission.DomainID]func(context.Context) (*voip.TapTCPHandler, *pipeline.ReassemblyEngine, error))}
	if policies.RetainTCPOriginals {
		r.tcpOriginals, r.retentionError = streamConfig.SIPRetention, streamConfig.OnSIPRetentionError
		r.singleFile = policies.SingleReplayFile
	}
	defer func() {
		if err != nil {
			r.Close()
		}
	}()
	for i, domain := range domains {
		childConfig := procConfig
		childConfig.DeferSDPAssociations = childConfig.DeferSDPAssociations || policies.Policies.Media == voip.MediaProcessor
		childConfig.MaxCalls = partitionTapLimit(procConfig.MaxCalls, len(domains), i)
		childConfig.MaxEndpointAssociations = partitionTapLimit(procConfig.MaxEndpointAssociations, len(domains), i)
		childStreams := streamConfig
		childStreams.MaxStreams = partitionTapLimit(streamConfig.MaxStreams, len(domains), i)
		proc := voipprocessor.New(childConfig)
		adapter := voipprocessor.NewSourceAdapter(proc)
		r.children[domain] = adapter
		var bridge *voipadmission.Bridge
		if session != nil && policies.Policies.Media != voip.MediaProcessor {
			nativeMode := voipadmission.NativeCorrelationDisabled
			if procConfig.LiveCorrelationIsolation {
				nativeMode = voipadmission.NativeCorrelationTap
			}
			bridge, err = voipadmission.New(voipadmission.Config{
				NativeCorrelation: nativeMode, ProofNow: session.BindLiveProofClock(childConfig.ObservationClock),
				RetirementGrace: grace, Domain: domain, Limits: cfg, Registry: proc.CallRegistry(),
				Controller: session.Controller, Metadata: session.Metadata, Diagnostics: session,
				OnError: func(err error) { logger.Error("Tap media admission update failed", "domain", domain, "error", err) },
			})
			if err != nil {
				return nil, err
			}
			r.bridges = append(r.bridges, bridge)
			if err = proc.SetMetadataObserver(bridge); err != nil {
				return nil, err
			}
			adapter.SetMediaObserver(bridge)
		}
		var handler *voip.TapTCPHandler
		r.newGeneration[domain] = func(ctx context.Context) (*voip.TapTCPHandler, *pipeline.ReassemblyEngine, error) {
			if handler != nil {
				handler.RestartCapture(ctx)
			} else {
				handler = voip.NewTapTCPHandlerWithContext(ctx, r.injection)
				if err := handler.SetSIPRetention(childStreams.SIPRetention); err != nil {
					return nil, nil, err
				}
				if err := handler.SetSIPRetentionErrorHandler(childStreams.OnSIPRetentionError); err != nil {
					return nil, nil, err
				}

				handler.SetApplicationFilter(procConfig.ApplicationFilter)
				if err := handler.SetLocalSIPSelector(procConfig.LocalSIPSelector); err != nil {
					return nil, nil, err
				}
				handler.SetCallRegistry(proc)
				if err := handler.SetLiveCorrelationIsolation(procConfig.LiveCorrelationIsolation); err != nil {
					return nil, nil, err
				}
				if err := handler.SetFileCorrelationIsolation(procConfig.FileCorrelationIsolation); err != nil {
					return nil, nil, err
				}
				if err := handler.SetCheckedFileCorrelation(procConfig.CheckedFileCorrelationIsolation); err != nil {
					return nil, nil, err
				}
				if err := handler.SetSingleReplayPCAPLayout(r.singleFile); err != nil {
					return nil, nil, err
				}
				if session != nil || len(domains) != 1 {
					if err := handler.SetFileCorrelationDomain(uint32(domain)); err != nil {
						return nil, nil, err
					}
				}
				// Policies were normalized above, before any workers were created.
				if policyErr := handler.SetCapturePolicies(policies.Policies, policies.Resolver); policyErr != nil {
					return nil, nil, policyErr
				}
				if bridge != nil {
					handler.SetMetadataObserver(bridge)
				}
			}
			var factory voip.SIPStreamFactory
			if procConfig.FileCorrelationIsolation || procConfig.LiveCorrelationIsolation {
				factory = voip.NewReplaySipStreamFactoryWithSourceCallActive(ctx, handler, childStreams, func(callID string, origin pipeline.SourceProvenance) bool {
					key, err := proc.SourceCorrelationKey(origin)
					if err != nil {
						return false
					}
					_, active := proc.CallScope(callID, key)
					return active
				})
			} else {
				factory = voip.NewReplaySipStreamFactoryWithConfig(ctx, handler, childStreams, func(callID string) bool { _, active := proc.Call(callID); return active })
			}
			reassemblyConfig := pipeline.DefaultReassemblyConfig()
			reassemblyConfig.ShardCount = shards
			if clock := procConfig.ObservationClock; clock != nil && !clock.Replay() {
				reassemblyConfig.Clock = pipeline.WithObservationNow(reassemblyConfig.Clock, clock.Now)
			}
			return handler, pipeline.NewReassemblyEngine(factory, reassemblyConfig), nil
		}
		handler, engine, createErr := r.newGeneration[domain](workerCtx)
		if createErr != nil {
			return nil, createErr
		}
		r.handlers = append(r.handlers, handler)
		r.engines[domain] = engine
	}
	if session == nil && len(domains) == 1 {
		r.adapter = r.children[0]
		r.adapter.SetCheckedFileCompletion(grace)
	} else {
		r.adapter, err = voipprocessor.NewScopedSourceAdapter(cfg, r.children, grace)
		if err != nil {
			return nil, err
		}
	}
	return r, nil
}

// Normalize before constructing either completion or admission: neither role
// should depend on a downstream constructor mutating shared configuration.
func effectiveTapVoIPGrace(grace time.Duration) time.Duration {
	if grace <= 0 {
		return voip.DefaultConfig().PCAPGracePeriod
	}
	return grace
}

func partitionTapLimit(limit, domains, index int) int {
	if limit == 0 {
		return 0
	}
	n := limit / domains
	if index < limit%domains {
		n++
	}
	return n
}
func (r *tapVoIPRouting) currentCancel() context.CancelFunc {
	r.lifecycleMu.RLock()
	defer r.lifecycleMu.RUnlock()
	return r.cancelWorkers
}

func (r *tapVoIPRouting) cancelCurrentWorkers() { r.currentCancel()() }

func (r *tapVoIPRouting) AssemblePacket(info capture.PacketInfo) bool {
	r.lifecycleMu.RLock()
	defer r.lifecycleMu.RUnlock()
	if r.paused || r.finishing {
		return false
	}
	engine := r.engines[r.config.DomainForInterface(info.Interface)]
	if engine == nil {
		return false
	}
	assembler := TapTCPAssembler{assembler: engine, originalsOwner: r.tcpOriginals, onRetentionError: r.retentionError, singleReplayFile: r.singleFile}
	return assembler.AssemblePacket(info)
}
func (r *tapVoIPRouting) startGeneration(ctx context.Context) {
	if r.stopParent == nil {
		r.stopParent = context.AfterFunc(ctx, r.currentCancel())
	}
	for _, engine := range r.engines {
		r.runWG.Add(1)
		go func(engine *pipeline.ReassemblyEngine) {
			defer r.runWG.Done()
			if err := engine.Run(ctx); err != nil {
				logger.Error("TCP reassembly engine stopped", "error", err)
			}
		}(engine)
	}
}
func (r *tapVoIPRouting) Start(ctx context.Context) {
	r.transitionMu.Lock()
	defer r.transitionMu.Unlock()
	if r.finishing || r.started {
		return
	}
	r.started = true
	r.startGeneration(ctx)
}

// QuiescePolicy closes old framing and joins every callback before application
// authority changes. The source continues consuming accepted injections during
// this operation; incomplete framing cannot carry into the replacement.
// The injection channel remains owned by routing across generation replacement.
func (r *tapVoIPRouting) QuiescePolicy(ctx context.Context) error {
	r.transitionMu.Lock()
	defer r.transitionMu.Unlock()
	r.lifecycleMu.Lock()
	r.paused = true
	r.lifecycleMu.Unlock()
	stop := context.AfterFunc(ctx, r.currentCancel())
	defer stop()
	var err error
	for _, engine := range r.engines {
		err = errors.Join(err, engine.Close())
	}
	r.runWG.Wait()
	for _, handler := range r.handlers {
		handler.Close()
	}
	r.cancelCurrentWorkers()
	if r.stopParent != nil {
		r.stopParent()
		r.stopParent = nil
	}
	if tapCancellationOnly(err) {
		err = nil
	}
	return errors.Join(err, ctx.Err())
}

// ResumePolicy starts empty framing/parser state after old output has drained.
// Surviving registry identities and selection proofs retain their lifetimes.
func (r *tapVoIPRouting) ResumePolicy(ctx context.Context) error {
	r.transitionMu.Lock()
	defer r.transitionMu.Unlock()
	if r.finishing || r.abortRequested.Load() || ctx.Err() != nil {
		return errors.Join(errors.New("tap TCP capture is stopping"), ctx.Err())
	}
	r.lifecycleMu.Lock()
	r.workerCtx, r.cancelWorkers = context.WithCancel(context.Background())
	r.handlers = nil
	for domain, create := range r.newGeneration {
		handler, engine, err := create(r.workerCtx)
		if err != nil {
			r.lifecycleMu.Unlock()
			return err
		}
		r.handlers = append(r.handlers, handler)
		r.engines[domain] = engine
	}
	r.paused = false
	r.lifecycleMu.Unlock()
	if r.started {
		r.startGeneration(ctx)
	}
	return nil
}

// AbortCapture is the source-owned cancellation boundary. Return only after
// native parser and sink callbacks have joined, even if runtime remains alive.
func (r *tapVoIPRouting) AbortCapture() {
	// Cancellation owns the complete native lifetime, including constructor-
	// started registry janitors and admission retries. Normal EOF still uses
	// FinishCapture so accepted output can settle before registry teardown.
	r.Close()
}

// FinishCapture stops native ingress, flushes EOF, joins parser and sink workers,
// then closes the routing-owned injection channel. The source must keep its
// injection consumer alive and resolve AfterProcess callbacks throughout this
// operation. Cancellation is reported after joining, not by abandoning producers.
func (r *tapVoIPRouting) FinishCapture(ctx context.Context) error {
	stop := context.AfterFunc(ctx, r.currentCancel())
	defer stop()
	r.finishOnce.Do(func() {
		r.transitionMu.Lock()
		defer r.transitionMu.Unlock()
		r.lifecycleMu.Lock()
		r.finishing = true
		r.lifecycleMu.Unlock()
		if r.abortRequested.Load() {
			r.cancelCurrentWorkers()
		}
		for _, engine := range r.engines {
			r.finishErr = errors.Join(r.finishErr, engine.Close())
		}
		r.runWG.Wait()
		for _, handler := range r.handlers {
			handler.Close()
			handler.CloseCaptureRetention()
		}
		close(r.injection)
		r.cancelCurrentWorkers()
		r.lifecycleMu.Lock()
		if r.stopParent != nil {
			r.stopParent()
		}
		r.lifecycleMu.Unlock()
	})
	return errors.Join(r.finishErr, ctx.Err())
}

// Close also releases registry/admission state after the processor has drained.
func (r *tapVoIPRouting) Close() {
	r.closeOnce.Do(func() {
		r.abortRequested.Store(true)
		r.cancelCurrentWorkers()
		if err := r.FinishCapture(context.Background()); err != nil && !tapCancellationOnly(err) {
			logger.Error("Finish tap TCP capture", "error", err)
		}
		if r.adapter != nil {
			r.adapter.Close()
		} else {
			for _, child := range r.children {
				child.Close()
			}
		}
		for _, bridge := range r.bridges {
			if err := bridge.Close(); err != nil {
				logger.Error("Close tap SIP admission bridge", "error", err)
			}
		}
	})
}

func tapCancellationOnly(err error) bool {
	if err == nil {
		return false
	}
	switch wrapped := err.(type) {
	case interface{ Unwrap() []error }:
		causes := wrapped.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !tapCancellationOnly(cause) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return tapCancellationOnly(wrapped.Unwrap())
	default:
		return err == context.Canceled || err == context.DeadlineExceeded
	}
}

// DrainCapture orders protocol progress after all earlier callbacks and SMS
// ingestion. It neither closes native streams nor completes partial messages.
func (r *tapVoIPRouting) DrainCapture(ctx context.Context) error {
	return r.drainCapture(ctx, nil)
}

// DrainReplayObservation joins idle TCP retirement and its resulting callbacks
// before the source publishes observation progress to the call and SMS owners.
func (r *tapVoIPRouting) DrainReplayObservation(ctx context.Context, at time.Time) error {
	return r.drainCapture(ctx, &at)
}

func (r *tapVoIPRouting) drainCapture(ctx context.Context, replayAt *time.Time) error {
	r.transitionMu.Lock()
	defer r.transitionMu.Unlock()
	if r.finishing || r.abortRequested.Load() {
		return errors.New("tap capture is stopping")
	}
	for _, engine := range r.engines {
		var err error
		if replayAt != nil {
			err = engine.DrainReplayObservation(ctx, *replayAt)
		} else {
			err = engine.DrainCapture(ctx)
		}
		if err != nil {
			return err
		}
	}
	for _, handler := range r.handlers {
		if err := handler.DrainSIP(ctx); err != nil {
			return err
		}
	}
	return source.DrainTCPInjection(ctx, r.injection, r.retention)
}

//go:build hunter || all

package hunt

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip"
	sipadmission "github.com/endorses/lippycat/internal/pkg/voip/admission"
)

type admissionHunterDomain struct {
	owner     *hunterVoIPCaptureOwner
	processor *voip.VoIPPacketProcessor
	tcp       *voip.HunterForwardHandler
	tracker   *voip.CallTracker
	buffer    *voip.BufferManager
	assembler *pipeline.ReassemblyEngine
	bridge    *sipadmission.Bridge
}
type admissionHunterRouter struct {
	config  mediaadmission.Config
	domains map[mediaadmission.DomainID]*admissionHunterDomain
}

func (r *admissionHunterRouter) ProcessPacket(packet capture.PacketInfo) bool {
	// Every domain belongs to this replay pass. Drain earlier accepted work in
	// all domains before the next raw record advances their retention clocks.
	if packet.ObservationTimeKnown {
		for _, domain := range r.domains {
			if domain.owner.observationClock.Replay() && !domain.owner.finitePublication {
				if err := domain.owner.AdvanceReplayObservation(packet.ObservationTime); err != nil {
					return false
				}
			}
		}
	}
	scope := r.domains[r.config.DomainForInterface(packet.Interface)]
	if scope == nil {
		return false
	}
	return scope.owner.ProcessPacket(packet)
}
func (r *admissionHunterRouter) SetApplicationFilter(filter voip.ApplicationFilter) {
	for _, scope := range r.domains {
		scope.processor.SetApplicationFilter(filter)
	}
}

func (r *admissionHunterRouter) DrainTCP(ctx context.Context) error {
	for domain, scope := range r.domains {
		if err := scope.owner.DrainTCP(ctx); err != nil {
			return fmt.Errorf("drain VoIP TCP domain %d: %w", domain, err)
		}
	}
	return nil
}

// DrainSIP joins publications in every observation domain before event rotation.
func (r *admissionHunterRouter) DrainSIP(ctx context.Context) error {
	for domain, scope := range r.domains {
		if err := scope.owner.DrainSIP(ctx); err != nil {
			return fmt.Errorf("drain VoIP domain %d: %w", domain, err)
		}
	}
	return nil
}

// SetRTPAttributionRecorder binds each fixed domain directly to the run owner.
// Binding does not replay child snapshots or aggregate them on packet reads.
func (r *admissionHunterRouter) SetRTPAttributionRecorder(record func(unresolved, ambiguous, suppressed uint64)) {
	for _, scope := range r.domains {
		scope.processor.SetRTPAttributionRecorder(record)
	}
}

func (r *admissionHunterRouter) RTPAttributionStats() voip.RTPAttributionStats {
	var result voip.RTPAttributionStats
	for _, scope := range r.domains {
		result = sumRTPAttributionStats(result, scope.processor.RTPAttributionStats())
	}
	return result
}

func sumRTPAttributionStats(left, right voip.RTPAttributionStats) voip.RTPAttributionStats {
	unresolved, unresolvedOverflow := counterutil.Sum(left.OwnershipUnresolved, right.OwnershipUnresolved)
	ambiguous, ambiguousOverflow := counterutil.Sum(left.OwnershipAmbiguous, right.OwnershipAmbiguous)
	suppressed, suppressedOverflow := counterutil.Sum(left.InheritanceSuppressed, right.InheritanceSuppressed)
	return voip.RTPAttributionStats{
		OwnershipUnresolved: unresolved, OwnershipAmbiguous: ambiguous, InheritanceSuppressed: suppressed,
		CountersSaturated: left.CountersSaturated || right.CountersSaturated || unresolvedOverflow || ambiguousOverflow || suppressedOverflow,
	}
}

func (r *admissionHunterRouter) Close() error {
	var errs []error
	for _, scope := range r.domains {
		if scope.owner != nil {
			errs = append(errs, scope.owner.Close())
		} else {
			if scope.assembler != nil {
				errs = append(errs, scope.assembler.Close())
			}
			if scope.processor != nil {
				scope.processor.Close()
			}
		}
		if scope.bridge != nil {
			errs = append(errs, scope.bridge.Close())
		}
		if scope.tracker != nil {
			scope.tracker.Shutdown()
		}
		if scope.buffer != nil {
			scope.buffer.Close()
		}
	}
	return errors.Join(errs...)
}

// admissionHunterConfigs partitions the existing process-wide hard budgets
// across domains actually captured. Duplicate interfaces in one domain share a
// single budget. Zero MaxStreams retains its existing unlimited meaning.
func admissionHunterConfigs(cfg mediaadmission.Config, interfaces []string, config voip.Config) ([]admissionHunterConfig, error) {
	names := make(map[mediaadmission.DomainID]string)
	for _, list := range interfaces {
		for _, name := range strings.Split(list, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			domain := cfg.DomainForInterface(name)
			if _, exists := names[domain]; !exists {
				names[domain] = name
			}
		}
	}
	if len(names) == 0 {
		return nil, errors.New("hunter admission requires a capture interface")
	}
	if config.MaxCalls <= 0 {
		config.MaxCalls = voip.DefaultMaxCalls
	}
	if config.MaxEndpointAssociations <= 0 {
		config.MaxEndpointAssociations = config.MaxCalls * 8
	}
	count := len(names)
	if config.MaxCalls < count || config.MaxEndpointAssociations < count || (config.MaxStreams > 0 && config.MaxStreams < count) {
		return nil, fmt.Errorf("VoIP call/endpoint/positive TCP stream limit must accommodate %d observation domains", count)
	}
	domains := make([]mediaadmission.DomainID, 0, count)
	for domain := range names {
		domains = append(domains, domain)
	}
	sort.Slice(domains, func(i, j int) bool { return domains[i] < domains[j] })
	partition := func(limit, index int) int {
		value := limit / count
		if index < limit%count {
			value++
		}
		return value
	}
	result := make([]admissionHunterConfig, 0, count)
	for index, domain := range domains {
		child := config
		child.MaxCalls = partition(config.MaxCalls, index)
		child.MaxEndpointAssociations = partition(config.MaxEndpointAssociations, index)
		child.MaxStreams = partition(config.MaxStreams, index)
		result = append(result, admissionHunterConfig{domain: domain, representative: names[domain], config: child})
	}
	return result, nil
}

type admissionHunterConfig struct {
	domain         mediaadmission.DomainID
	representative string
	config         voip.Config
}

func newAdmissionHunterRouter(ctx context.Context, h voip.PacketForwarder, session *admissionintegration.Session, interfaces []string, config voip.Config) (*admissionHunterRouter, error) {
	return newScopedHunterRouter(ctx, h, session.Config, interfaces, config, session)
}

func newScopedHunterRouter(ctx context.Context, h voip.PacketForwarder, domains mediaadmission.Config, interfaces []string, config voip.Config, session *admissionintegration.Session) (*admissionHunterRouter, error) {
	config = voip.WithSIPRetention(config)
	if config.ObservationClock == nil {
		config.ObservationClock = observationclock.NewLive(nil)
		if source, ok := h.(interface{ IsOfflineCapture() bool }); ok && source.IsOfflineCapture() {
			config.ObservationClock = observationclock.NewReplay()
		}
	}
	configs, err := admissionHunterConfigs(domains, interfaces, config)
	if err != nil {
		return nil, err
	}
	router := &admissionHunterRouter{config: domains, domains: make(map[mediaadmission.DomainID]*admissionHunterDomain)}
	for _, child := range configs {
		domain := child.domain
		// Independent async domains share pass progress, but not a mutable clock:
		// another domain must drain before its own retention can advance.
		if child.config.ObservationClock.Replay() {
			child.config.ObservationClock = observationclock.NewReplay()
		}
		scope := &admissionHunterDomain{tracker: voip.NewCallTrackerWithConfig(&child.config), buffer: voip.NewBufferManagerWithObservationClock(5*time.Second, 200, child.config.ObservationClock)}
		router.domains[domain] = scope
		if session != nil {
			retirementGrace := child.config.PCAPGracePeriod
			if retirementGrace <= 0 {
				retirementGrace = voip.DefaultConfig().PCAPGracePeriod
			}
			bridge, err := sipadmission.New(sipadmission.Config{
				NativeCorrelation: sipadmission.NativeCorrelationHunter, ProofNow: session.BindLiveProofClock(child.config.ObservationClock),
				RetirementGrace: retirementGrace, Domain: domain, Limits: session.Config, Registry: scope.tracker.AdmissionRegistry(),
				Controller: session.Controller, Metadata: session.Metadata, Diagnostics: session,
				OnError: func(err error) { logger.Error("Hunter media admission is incomplete", "domain", domain, "error", err) },
			})
			if err != nil {
				return nil, errors.Join(err, router.Close())
			}
			scope.bridge = bridge
		}
		owner := newHunterVoIPCaptureOwner(ctx, scope.tracker, h, scope.buffer, child.config)
		scope.owner = owner
		scope.tcp = owner.tcp
		scope.assembler = owner.assembler
		scope.processor = owner.VoIPPacketProcessor

		if scope.bridge != nil {
			scope.processor.SetMediaAdmission(scope.bridge, child.representative)
		}
		if err := scope.processor.SetSMSConfig(child.config.SMS); err != nil {
			return nil, errors.Join(err, router.Close())
		}
		scope.processor.SetSMSObservationDomain(uint32(domain))
	}
	return router, nil
}

// FinishCapture drains every independent observation-domain owner before seal.
func (r *admissionHunterRouter) FinishCapture(ctx context.Context) error {
	var errs []error
	for _, scope := range r.domains {
		if scope.owner != nil {
			errs = append(errs, scope.owner.FinishCapture(ctx))
		}
	}
	return errors.Join(errs...)
}

var _ forwarding.ApplicationFilterReceiver = (*admissionHunterRouter)(nil)

// SetCapturePolicies applies one authority and resolver to every observation domain.
func (r *admissionHunterRouter) SetCapturePolicies(p voip.CapturePolicies, resolver voip.RemoteMediaResolver) error {
	if _, err := p.Normalize(); err != nil {
		return err
	}
	for _, scope := range r.domains {
		if err := scope.processor.SetCapturePolicies(p, resolver); err != nil {
			return err
		}
	}
	return nil
}

// Final source high-water belongs to every domain, even one with no selected tail.
func (r *admissionHunterRouter) AdvanceReplayObservation(at time.Time) error {
	var errs []error
	for _, scope := range r.domains {
		errs = append(errs, scope.owner.AdvanceReplayObservation(at))
	}
	return errors.Join(errs...)
}

func (r *admissionHunterRouter) RecordFinalReplayObservation(at time.Time) error {
	var errs []error
	for _, scope := range r.domains {
		errs = append(errs, scope.owner.RecordFinalReplayObservation(at))
	}
	return errors.Join(errs...)
}

func (r *admissionHunterRouter) SetFinitePublication(enabled bool) {
	for _, scope := range r.domains {
		scope.owner.SetFinitePublication(enabled)
	}
}

func (r *admissionHunterRouter) PrepareFiniteReplayObservation(ctx context.Context, at time.Time) error {
	var errs []error
	for _, scope := range r.domains {
		errs = append(errs, scope.owner.PrepareFiniteReplayObservation(ctx, at))
	}
	return errors.Join(errs...)
}

func (r *admissionHunterRouter) FinitePublicationError() error {
	var errs []error
	for _, scope := range r.domains {
		errs = append(errs, scope.owner.FinitePublicationError())
	}
	return errors.Join(errs...)
}

func (r *admissionHunterRouter) CommitFiniteReplayObservation(at time.Time) error {
	var errs []error
	for _, scope := range r.domains {
		errs = append(errs, scope.owner.CommitFiniteReplayObservation(at))
	}
	return errors.Join(errs...)
}

func (r *admissionHunterRouter) DrainFinitePublication(ctx context.Context) {
	for _, scope := range r.domains {
		scope.owner.DrainFinitePublication(ctx)
	}
}

func (r *admissionHunterRouter) RetainsFiniteInput() bool {
	for _, scope := range r.domains {
		if scope.owner.RetainsFiniteInput() {
			return true
		}
	}
	return false
}

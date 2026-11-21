package admission

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/stretchr/testify/require"
)

func signalingParsedMessage(t *testing.T, headers string) pipeline.SIPResult {
	t.Helper()
	event, err := sip.Parse([]byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: signaling-counters\r\nFrom: <sip:a@example.test>;tag=from\r\nTo: <sip:b@example.test>\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=counter\r\n"+headers+"Content-Length: 0\r\n\r\n"), sip.ParseOptions{})
	require.NoError(t, err)
	return pipeline.SIPResultFromEvent(event, offer("unused").Packet)
}

func TestSignalingCountersActualHeaderBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, headers string
		counter       func(*Bridge) *uint64
		published     func(mediaadmission.UncertaintyStats) uint64
	}{
		{"identical", "CSeq: 1 INVITE\r\nCSeq: 01 INVITE\r\n", func(b *Bridge) *uint64 { return &b.identicalDuplicateGroups }, func(s mediaadmission.UncertaintyStats) uint64 { return s.IdenticalDuplicates }},
		{"conflicting", "CSeq: 1 INVITE\r\nCSeq: 2 INVITE\r\n", func(b *Bridge) *uint64 { return &b.conflictingDuplicateGroups }, func(s mediaadmission.UncertaintyStats) uint64 { return s.ConflictingDuplicates }},
		{"rseq", "CSeq: 1 INVITE\r\nRSeq: invalid\r\n", func(b *Bridge) *uint64 { return &b.malformedRSeq }, func(s mediaadmission.UncertaintyStats) uint64 { return s.MalformedRSeq }},
		{"rack", "CSeq: 1 INVITE\r\nRAck: invalid\r\n", func(b *Bridge) *uint64 { return &b.malformedRAck }, func(s mediaadmission.UncertaintyStats) uint64 { return s.MalformedRAck }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _, controller := retirementFixture(t, mediaadmission.ModeEnforce, mediaadmission.FailureClosed)
			message := signalingParsedMessage(t, tc.headers)
			before := uncertaintySnapshot(t, b, controller)
			require.NotEmpty(t, before.CounterEpoch)
			b.mu.Lock()
			*tc.counter(b) = ^uint64(0) - 1
			b.mu.Unlock()
			_ = b.ObserveValidated(message)
			exact := uncertaintySnapshot(t, b, controller)
			require.Equal(t, ^uint64(0), tc.published(exact))
			require.False(t, exact.CountersSaturated)
			_ = b.ObserveValidated(message)
			overflow := uncertaintySnapshot(t, b, controller)
			require.Equal(t, ^uint64(0), tc.published(overflow))
			require.True(t, overflow.CountersSaturated)
			require.Equal(t, before.CounterEpoch, overflow.CounterEpoch)
			require.Zero(t, overflow.UnknownCalls, "unselected metadata never creates a selected call")
			b.mu.Lock()
			b.addSignalingCounterLocked(tc.counter(b), 0)
			b.mu.Unlock()
			require.Equal(t, overflow, uncertaintySnapshot(t, b, controller))
		})
	}
}

func TestSignalingCountersReplayPressureStillProtectsAndRecovers(t *testing.T) {
	b, registry, controller, clock := observationFixture(t, mediaadmission.ModeEnforce, mediaadmission.FailureClosed, 2, 4096)
	retireObservationPair(t, b, registry, "guarded")
	b.mu.Lock()
	b.replayUnrecorded = ^uint64(0) - 1
	b.mu.Unlock()
	old, answer := retireObservationPair(t, b, registry, "overflow-exact")
	exact := uncertaintySnapshot(t, b, controller)
	require.Equal(t, ^uint64(0), exact.ReplayUnrecorded)
	require.False(t, exact.CountersSaturated)
	b.mu.Lock()
	generation := b.proofHistory.generation
	deadline := b.proofHistory.blockedUntil
	usage := b.cfg.Metadata.Stats()
	b.mu.Unlock()
	clock.set(clock.now().Add(time.Nanosecond))
	retireObservationPair(t, b, registry, "overflow-saturated")
	overflow := uncertaintySnapshot(t, b, controller)
	require.Equal(t, ^uint64(0), overflow.ReplayUnrecorded)
	require.True(t, overflow.CountersSaturated)
	require.Equal(t, exact.CounterEpoch, overflow.CounterEpoch)
	b.mu.Lock()
	require.Equal(t, generation, b.proofHistory.generation, "diagnostic overflow cannot rotate pressure authority")
	require.True(t, b.proofHistory.blockedUntil.After(deadline), "every failed reservation still extends protection")
	require.Equal(t, generation, b.proofHistory.invalidThrough, "unrecordable overflow identity still invalidates old observations")
	b.mu.Unlock()
	require.Equal(t, usage.ReplayContexts, b.cfg.Metadata.Stats().ReplayContexts)
	require.Equal(t, usage.ReplayBytes, b.cfg.Metadata.Stats().ReplayBytes)
	_ = submitDerivation(t, b, registry, old)
	_ = submitDerivation(t, b, registry, answer)
	snapshot, ok := registry.EndpointSnapshot(old.CallID)
	require.True(t, ok)
	require.Empty(t, snapshot.Endpoints, "saturated telemetry cannot turn pressure-blocked proof into authority")
	advanceObservationPressure(t, b, clock)
	require.Zero(t, b.cfg.Metadata.Stats().ReplayContexts)
	// New observations of the complete pair after the protection horizon can
	// repair the quarantined owner; the old retained observations could not.
	_ = submitDerivation(t, b, registry, old)
	require.NoError(t, submitDerivation(t, b, registry, answer))
	retirementOwns(t, registry, old.CallID, "192.0.2.1:30000", "192.0.2.2:40000")
	require.True(t, uncertaintySnapshot(t, b, controller).CountersSaturated)
}

func TestSignalingCountersRetirementAndCloseRetainLifetime(t *testing.T) {
	b, registry, controller, _ := observationFixture(t, mediaadmission.ModeEnforce, mediaadmission.FailureClosed, 2, 4096)
	message := signalingParsedMessage(t, "CSeq: 1 INVITE\r\nCSeq: 1 INVITE\r\nRSeq: invalid\r\nRAck: invalid\r\n")
	_ = b.ObserveValidated(message)
	retireObservationPair(t, b, registry, "guard")
	retireObservationPair(t, b, registry, "overflow")
	before := uncertaintySnapshot(t, b, controller)
	require.Equal(t, uint64(1), before.IdenticalDuplicates)
	require.Equal(t, uint64(1), before.MalformedRSeq)
	require.Equal(t, uint64(1), before.MalformedRAck)
	require.Equal(t, uint64(1), before.ReplayUnrecorded)
	require.Equal(t, 2, b.cfg.Metadata.Stats().ReplayContexts)
	require.NoError(t, b.Close())
	// Check the actual final publication before a Stats read can republish it.
	after := controller.Status()[0].Uncertainty
	require.Equal(t, before.CounterEpoch, after.CounterEpoch)
	require.Equal(t, before.IdenticalDuplicates, after.IdenticalDuplicates)
	require.Equal(t, before.MalformedRSeq, after.MalformedRSeq)
	require.Equal(t, before.MalformedRAck, after.MalformedRAck)
	require.Equal(t, before.ReplayUnrecorded, after.ReplayUnrecorded)
	require.Zero(t, after.ReplayGuards)
	require.Zero(t, after.ReplayGuardBytes)
	require.Zero(t, after.ReplayDegradedNanos)
	require.Zero(t, after.UnknownCalls)
	require.Zero(t, b.cfg.Metadata.Stats().ReplayContexts)
	require.Zero(t, b.cfg.Metadata.Stats().ReplayBytes)
	require.Equal(t, after, uncertaintySnapshot(t, b, controller))
	require.NoError(t, b.Close())
	require.Equal(t, after, controller.Status()[0].Uncertainty)
}

func TestSignalingCountersClosePartialReleasePreservesFailedOwnership(t *testing.T) {
	b, registry, controller, _ := observationFixture(t, mediaadmission.ModeEnforce, mediaadmission.FailureClosed, 2, 4096)
	retireObservationPair(t, b, registry, "guard")
	retireObservationPair(t, b, registry, "overflow")
	b.mu.Lock()
	// Inject an inconsistent old overflow reservation to exercise the existing
	// release error, without adding a production hook or changing store limits.
	fault := lifetimeInitiatorHash("release-fault", "")
	b.proofHistory.overflow[fault] = b.proofHistory.blockedUntil
	deadline, generation := b.proofHistory.blockedUntil, b.proofHistory.generation
	b.mu.Unlock()
	before := uncertaintySnapshot(t, b, controller)
	require.ErrorContains(t, b.Close(), "invalid replay guard reservation")
	after := controller.Status()[0].Uncertainty
	require.Equal(t, before.CounterEpoch, after.CounterEpoch)
	require.Equal(t, before.ReplayUnrecorded, after.ReplayUnrecorded)
	require.Zero(t, after.ReplayGuards, "successful exact release must be published even when overflow release fails")
	require.Zero(t, after.ReplayGuardBytes)
	require.Equal(t, 1, b.cfg.Metadata.Stats().ReplayContexts, "failed class still owns its original reservation")
	require.Equal(t, lifetimeProofEntryBytes, b.cfg.Metadata.Stats().ReplayBytes)
	b.mu.Lock()
	require.Empty(t, b.proofHistory.initiators)
	require.Len(t, b.proofHistory.overflow, 2)
	require.Equal(t, deadline, b.proofHistory.blockedUntil)
	require.Equal(t, generation, b.proofHistory.generation)
	// Remove only the injected fault; the failed real reservation can still be
	// released exactly once without attempting the already released exact pool.
	delete(b.proofHistory.overflow, fault)
	require.NoError(t, b.releaseLifetimeProofLocked())
	b.publishUncertaintyLocked()
	b.mu.Unlock()
	require.Zero(t, b.cfg.Metadata.Stats().ReplayContexts)
	require.Equal(t, before.ReplayUnrecorded, controller.Status()[0].Uncertainty.ReplayUnrecorded)
}

func TestSignalingCountersDomainsReplacementPassiveAndConcurrent(t *testing.T) {
	cfg := mediaadmission.DefaultConfig()
	cfg.Enabled, cfg.Mode, cfg.RetryInterval = true, mediaadmission.ModeEnforce, time.Hour
	cfg.InterfaceDomains = map[string]mediaadmission.DomainID{"a": 1, "b": 2}
	controller, err := mediaadmission.NewController(context.Background(), cfg, &backend{keys: make(map[mediaadmission.EndpointKey]bool)})
	require.NoError(t, err)
	store, err := mediaadmission.NewMetadataStore(cfg)
	require.NoError(t, err)
	makeBridge := func(domain mediaadmission.DomainID) *Bridge {
		registry := callregistry.New(callregistry.Config{MaxCalls: 10, MaxEndpointsPerCall: 64, MaxEndpointAssociations: 256})
		b, err := New(Config{Domain: domain, Limits: cfg, Controller: controller, Metadata: store, Registry: registry})
		require.NoError(t, err)
		t.Cleanup(func() { registry.Close(); require.NoError(t, b.Close()) })
		return b
	}
	t.Cleanup(func() { require.NoError(t, controller.Close(context.Background())) })
	a, other := makeBridge(1), makeBridge(2)
	// Use an existing controller with no constructed Bridge owner to verify
	// reading a literal never invents a signaling epoch.
	literal := &Bridge{cfg: Config{Domain: 1, Controller: controller}}
	_ = literal.Stats()
	require.Empty(t, controller.Status()[1].Uncertainty.CounterEpoch)
	require.False(t, controller.Status()[1].Uncertainty.CountersSaturated)
	fresh, _, _ := retirementConfiguredFixture(t, cfg, nil)
	require.NotEmpty(t, fresh.signalingCounterEpoch)
	require.NotEqual(t, a.signalingCounterEpoch, fresh.signalingCounterEpoch)
	message := signalingParsedMessage(t, "CSeq: 1 INVITE\r\nCSeq: 1 INVITE\r\n")
	message.Packet.Source.InterfaceName = "a"
	var workers sync.WaitGroup
	for i := 0; i < 4; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for j := 0; j < 25; j++ {
				_ = a.ObserveValidated(message)
				_ = a.Stats()
			}
		}()
	}
	workers.Wait()
	stats := uncertaintySnapshot(t, a, controller)
	require.Equal(t, uint64(100), stats.IdenticalDuplicates)
	require.False(t, stats.CountersSaturated)
	require.Zero(t, controller.Status()[2].Uncertainty.IdenticalDuplicates)
	stats.CounterEpoch = "detached"
	stats.IdenticalDuplicates = 999
	require.Equal(t, uint64(100), uncertaintySnapshot(t, a, controller).IdenticalDuplicates)
	require.Zero(t, fresh.identicalDuplicateGroups)
	require.Zero(t, other.identicalDuplicateGroups)
	for i := range 5 {
		t.Run(fmt.Sprintf("zero-%d", i), func(t *testing.T) {
			a.mu.Lock()
			values := []*uint64{&a.identicalDuplicateGroups, &a.conflictingDuplicateGroups, &a.malformedRSeq, &a.malformedRAck, &a.replayUnrecorded}
			a.addSignalingCounterLocked(values[i], 0)
			a.mu.Unlock()
			require.False(t, uncertaintySnapshot(t, a, controller).CountersSaturated)
		})
	}
}

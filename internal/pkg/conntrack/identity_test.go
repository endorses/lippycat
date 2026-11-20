package conntrack

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/flowid"
	"github.com/stretchr/testify/require"
)

func identityObservation(at time.Time, physical, uid string, scope flowid.Scope, domain clockdomain.Domain) Observation {
	env := testEnv(at, false)
	env.UID, env.CommunityID = uid, "1:community"
	env.Provenance.InterfaceName = physical
	return Observation{Envelope: env, TimestampKnown: true, AnalysisScope: "analysis", IdentityScope: scope, IdentityScopeKnown: true, ClockDomain: domain}
}

func identityTracker(t *testing.T, capacity int) *Tracker {
	t.Helper()
	tracker, err := New(Config{MaxFlows: capacity, IdleTimeout: time.Second, HalfOpenTimeout: time.Second})
	require.NoError(t, err)
	return tracker
}

func requireIdentity(t *testing.T, tracker *Tracker, o Observation, uid string, found bool) {
	t.Helper()
	identity, ok, err := tracker.LookupIdentity(o.Envelope.Flow, o.ClockDomain, o.IdentityScope)
	require.NoError(t, err)
	require.Equal(t, found, ok)
	if found {
		require.Equal(t, flowid.Identity{UID: uid, CommunityID: "1:community"}, identity)
	} else {
		require.Equal(t, flowid.Identity{}, identity)
	}
}

func TestCanonicalIdentitySharesMirrorsWithoutMergingPhysicalSummaries(t *testing.T) {
	tracker := identityTracker(t, 8)
	at := time.Unix(100, 0)
	scope := flowid.Scope{1}
	first := identityObservation(at, "mirror-a", "Cfirst", scope, clockdomain.Live)
	_, err := tracker.Observe(first)
	require.NoError(t, err)
	second := identityObservation(at.Add(time.Millisecond), "mirror-b", "Clater-cache-value", scope, clockdomain.Live)
	_, err = tracker.Observe(second)
	require.NoError(t, err)
	requireIdentity(t, tracker, second, "Cfirst", true)
	reverse := first
	reverse.Envelope = testEnv(at.Add(2*time.Millisecond), true)
	reverse.Envelope.Provenance.InterfaceName = "mirror-a"
	reverse.Envelope.UID, reverse.Envelope.CommunityID = "Canother", "1:different-candidate"
	_, err = tracker.Observe(reverse)
	require.NoError(t, err)
	requireIdentity(t, tracker, reverse, "Cfirst", true)
	require.Equal(t, 2, tracker.Stats().Depth)
	require.Equal(t, 1, tracker.Stats().IdentityGroups)
	rows := tracker.Close()
	require.Len(t, rows, 2)
	for _, row := range rows {
		require.Equal(t, "Cfirst", row.Envelope().UID)
		require.Equal(t, "1:community", row.Envelope().CommunityID)
	}
	require.Zero(t, tracker.Stats().IdentityGroups)
	requireIdentity(t, tracker, first, "", false)
}

func TestCanonicalIdentityScopesAndLegacyRowsRemainIndependent(t *testing.T) {
	tracker := identityTracker(t, 8)
	at := time.Unix(100, 0)
	first := identityObservation(at, "same", "Czero", flowid.Scope{}, clockdomain.Live)
	legacy := first
	legacy.IdentityScopeKnown = false
	legacy.Envelope.UID = "Clegacy"
	other := first
	other.IdentityScope = flowid.Scope{1}
	other.Envelope.UID = "Cother"
	replay := first
	replay.ClockDomain = clockdomain.Replay
	replay.Envelope.UID = "Creplay"
	for _, observation := range []Observation{first, legacy, other, replay} {
		_, err := tracker.Observe(observation)
		require.NoError(t, err)
	}
	require.Equal(t, 4, tracker.Stats().Depth)
	require.Equal(t, 3, tracker.Stats().IdentityGroups)
	requireIdentity(t, tracker, first, "Czero", true)
	requireIdentity(t, tracker, other, "Cother", true)
	requireIdentity(t, tracker, replay, "Creplay", true)
	require.NoError(t, tracker.SetServiceDomain(first.Envelope, "legacy-only", clockdomain.Live, "analysis"))
	require.NoError(t, tracker.SetServiceDomainScoped(first.Envelope, "scoped-only", clockdomain.Live, flowid.Scope{}, "analysis"))
	require.NoError(t, tracker.SetAnalyzedServiceDomainScoped(other.Envelope, "analysis", "http", false, clockdomain.Live, other.IdentityScope))
	services := map[string]string{}
	for _, row := range tracker.CloseDomain(clockdomain.Live) {
		services[row.Envelope().UID] = row.Service
	}
	require.Equal(t, map[string]string{"Czero": "scoped-only", "Clegacy": "legacy-only", "Cother": "http"}, services)
	requireIdentity(t, tracker, first, "", false)
	requireIdentity(t, tracker, replay, "Creplay", true)
	require.Equal(t, 1, tracker.Stats().IdentityGroups)
	tracker.Close()
	require.Zero(t, tracker.Stats().IdentityGroups)
}

func TestCanonicalIdentityRetiresOnlyWithFinalPhysicalOwner(t *testing.T) {
	tracker := identityTracker(t, 4)
	at := time.Unix(100, 0)
	first := identityObservation(at, "a", "Cfirst", flowid.Scope{1}, clockdomain.Live)
	second := identityObservation(at.Add(time.Millisecond), "b", "Csecond", first.IdentityScope, clockdomain.Live)
	for _, observation := range []Observation{first, second} {
		_, err := tracker.Observe(observation)
		require.NoError(t, err)
	}
	rows := tracker.ExpireDomain(at.Add(time.Second), clockdomain.Live)
	require.Len(t, rows, 1, "inclusive expiry retires only the first physical row")
	requireIdentity(t, tracker, first, "Cfirst", true)
	rows = tracker.ExpireDomain(second.Envelope.Timestamp.Add(time.Second), clockdomain.Live)
	require.Len(t, rows, 1)
	requireIdentity(t, tracker, first, "", false)
	require.Zero(t, tracker.Stats().IdentityGroups)
	first.Envelope.Timestamp = at.Add(2 * time.Second)
	first.Envelope.UID = "Cnew-generation"
	_, err := tracker.Observe(first)
	require.NoError(t, err)
	requireIdentity(t, tracker, first, "Cnew-generation", true)
	tracker.Close()
}

func TestCanonicalIdentityCapacityAndEvictedIncomingRelease(t *testing.T) {
	for _, sameGroup := range []bool{false, true} {
		for _, incomingOlder := range []bool{false, true} {
			t.Run(fmt.Sprintf("same=%v/older=%v", sameGroup, incomingOlder), func(t *testing.T) {
				tracker := identityTracker(t, 1)
				at := time.Unix(100, 0)
				first := identityObservation(at, "a", "Cfirst", flowid.Scope{1}, clockdomain.Live)
				_, err := tracker.Observe(first)
				require.NoError(t, err)
				second := identityObservation(at.Add(time.Millisecond), "b", "Csecond", flowid.Scope{2}, clockdomain.Live)
				if sameGroup {
					second.IdentityScope = first.IdentityScope
				}
				if incomingOlder {
					second.Envelope.Timestamp = at.Add(-time.Millisecond)
				}
				rows, err := tracker.Observe(second)
				require.NoError(t, err)
				require.Len(t, rows, 1)
				require.Equal(t, 1, tracker.Stats().Depth)
				require.Equal(t, 1, tracker.Stats().IdentityGroups)
				if sameGroup || incomingOlder {
					requireIdentity(t, tracker, first, "Cfirst", true)
				} else {
					requireIdentity(t, tracker, first, "", false)
					requireIdentity(t, tracker, second, "Csecond", true)
				}
				tracker.Close()
				require.Zero(t, tracker.Stats().IdentityGroups)
			})
		}
	}
}

func TestCanonicalIdentityLookupAndInvalidInputsCannotRetainOrRefresh(t *testing.T) {
	tracker := identityTracker(t, 2)
	o := identityObservation(time.Unix(100, 0), "a", "Cfirst", flowid.Scope{1}, clockdomain.Live)
	_, err := tracker.Observe(o)
	require.NoError(t, err)
	before := tracker.Stats()
	for range 10 {
		requireIdentity(t, tracker, o, "Cfirst", true)
	}
	require.Equal(t, before, tracker.Stats())
	bad := o
	bad.IdentityScopeKnown = false
	_, err = tracker.Observe(bad)
	require.Error(t, err)
	bad = o
	bad.Envelope.UID = ""
	_, err = tracker.Observe(bad)
	require.Error(t, err)
	_, _, err = tracker.LookupIdentity(o.Envelope.Flow, clockdomain.Count, o.IdentityScope)
	require.Error(t, err)
	invalid := events.FlowTuple{}
	_, _, err = tracker.LookupIdentity(invalid, clockdomain.Live, o.IdentityScope)
	require.Error(t, err)
	require.Equal(t, before, tracker.Stats())
	require.Len(t, tracker.Expire(o.Envelope.Timestamp.Add(time.Second)), 1)
	for range 10 {
		requireIdentity(t, tracker, o, "", false)
	}
	require.Zero(t, tracker.Stats().Depth)
	require.Zero(t, tracker.Stats().IdentityGroups)
}

func TestCanonicalIdentityScopedInventoryUsesTheMatchingPhysicalRow(t *testing.T) {
	tracker := evidenceTracker(t)
	scope := flowid.Scope{1}
	observations := tcpHandshake()
	for _, observation := range observations {
		observation.IdentityScope, observation.IdentityScopeKnown = scope, true
		_, _, err := tracker.ObserveWithInventory(observation)
		require.NoError(t, err)
	}
	env := observations[2].Envelope
	// Legacy and wrong-scope updates cannot label or inspect the scoped row.
	require.NoError(t, tracker.SetAnalyzedServiceDomain(env, "epoch-a", "http", true, clockdomain.Live))
	proof, err := tracker.InventoryObservationDomain(env, "epoch-a", clockdomain.Live)
	require.NoError(t, err)
	require.Nil(t, proof)
	proof, err = tracker.InventoryObservationDomainScoped(env, "epoch-a", clockdomain.Live, flowid.Scope{2})
	require.NoError(t, err)
	require.Nil(t, proof)
	proof, err = tracker.InventoryObservationDomainScoped(env, "epoch-a", clockdomain.Live, scope)
	require.NoError(t, err)
	require.NotNil(t, proof)
	require.Equal(t, events.EvidenceTCPHandshake, proof.Evidence.Host)
	require.Empty(t, proof.Evidence.Service)
	require.NoError(t, tracker.SetAnalyzedServiceDomainScoped(env, "epoch-a", "tls", true, clockdomain.Live, scope))
	proof, err = tracker.InventoryObservationDomainScoped(env, "epoch-a", clockdomain.Live, scope)
	require.NoError(t, err)
	require.NotNil(t, proof)
	require.Equal(t, events.EvidenceTCPHandshake, proof.Evidence.Service)
	require.Equal(t, "tls", proof.Evidence.Protocol)
	require.Equal(t, env.UID, proof.Envelope().UID)
	tracker.Close()
	require.Zero(t, tracker.Stats().IdentityGroups)
}

func TestCanonicalIdentityStaleCompletionCannotAnnotateSuccessor(t *testing.T) {
	for _, changed := range []string{"uid", "community", "both"} {
		t.Run(changed, func(t *testing.T) {
			tracker := evidenceTracker(t)
			scope := flowid.Scope{1}
			observations := tcpHandshake()
			for _, observation := range observations {
				observation.IdentityScope, observation.IdentityScopeKnown = scope, true
				_, err := tracker.Observe(observation)
				require.NoError(t, err)
			}
			current := observations[2].Envelope
			stale := current
			if changed != "community" {
				stale.UID = "Cretired"
			}
			if changed != "uid" {
				stale.CommunityID = "1:retired"
			}
			require.NoError(t, tracker.SetServiceDomainScoped(stale, "stale-label", clockdomain.Live, scope, "epoch-a"))
			require.NoError(t, tracker.SetAnalyzedServiceDomainScoped(stale, "epoch-a", "http", true, clockdomain.Live, scope))
			proof, err := tracker.InventoryObservationDomainScoped(stale, "epoch-a", clockdomain.Live, scope)
			require.NoError(t, err)
			require.Nil(t, proof)
			proof, err = tracker.InventoryObservationDomainScoped(current, "epoch-a", clockdomain.Live, scope)
			require.NoError(t, err)
			require.NotNil(t, proof)
			require.Empty(t, proof.Service)
			require.Empty(t, proof.Evidence.Service)
			require.NoError(t, tracker.SetServiceDomainScoped(current, "matching-label", clockdomain.Live, scope, "epoch-a"))
			require.NoError(t, tracker.SetAnalyzedServiceDomainScoped(current, "epoch-a", "tls", true, clockdomain.Live, scope))
			proof, err = tracker.InventoryObservationDomainScoped(current, "epoch-a", clockdomain.Live, scope)
			require.NoError(t, err)
			require.NotNil(t, proof)
			require.Equal(t, "tls", proof.Service)
			require.Equal(t, events.EvidenceTCPHandshake, proof.Evidence.Service)
			tracker.Close()
		})
	}
}

func TestLegacyIdentityAnnotationsRetainExistingMatchingRules(t *testing.T) {
	tracker := evidenceTracker(t)
	observations := tcpHandshake()
	observeEvidence(t, tracker, observations...)
	different := observations[2].Envelope
	different.UID, different.CommunityID = "Cdifferent", "1:different"
	require.NoError(t, tracker.SetServiceDomain(different, "legacy-label", clockdomain.Live, "epoch-a"))
	proof, err := tracker.InventoryObservationDomain(different, "epoch-a", clockdomain.Live)
	require.NoError(t, err)
	require.NotNil(t, proof)
	require.Equal(t, "legacy-label", proof.Service)
	require.NoError(t, tracker.SetAnalyzedServiceDomain(different, "epoch-a", "http", true, clockdomain.Live))
	proof, err = tracker.InventoryObservationDomain(different, "epoch-a", clockdomain.Live)
	require.NoError(t, err)
	require.NotNil(t, proof)
	require.Equal(t, events.EvidenceTCPHandshake, proof.Evidence.Service)
	tracker.Close()
}

func TestCanonicalIdentityConcurrentAdmissionLookupAndRetirement(t *testing.T) {
	tracker := identityTracker(t, 8)
	at := time.Unix(100, 0)
	var workers sync.WaitGroup
	for worker := range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for step := range 100 {
				o := identityObservation(at.Add(time.Duration(step)*time.Millisecond), fmt.Sprint(worker), fmt.Sprintf("C%d", worker), flowid.Scope{byte(step % 12)}, clockdomain.Domain(worker%2))
				if _, err := tracker.Observe(o); err != nil {
					t.Error(err)
					return
				}
				if _, _, err := tracker.LookupIdentity(o.Envelope.Flow, o.ClockDomain, o.IdentityScope); err != nil {
					t.Error(err)
					return
				}
				if step%7 == 0 {
					tracker.CloseDomain(o.ClockDomain)
				}
				if groups := tracker.Stats().IdentityGroups; groups > 8 {
					t.Errorf("owner groups exceeded configured cap: %d", groups)
					return
				}
			}
		}()
	}
	workers.Wait()
	require.LessOrEqual(t, tracker.Stats().Depth, 8)
	require.LessOrEqual(t, tracker.Stats().IdentityGroups, tracker.Stats().Depth)
	tracker.Close()
	require.Zero(t, tracker.Stats().Depth)
	require.Zero(t, tracker.Stats().IdentityGroups)
}

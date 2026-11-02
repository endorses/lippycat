package dns

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func correlationFixture() CorrelationInput {
	return CorrelationInput{Scope: "capture-a", Transport: 17, Source: netip.MustParseAddrPort("192.0.2.1:53000"), Destination: netip.MustParseAddrPort("192.0.2.53:53"), ID: 7, QuestionIdentity: [32]byte{1}, QuestionCount: 1, ObservedAt: time.Unix(100, 0)}
}
func correlationResponse(query CorrelationInput, delay time.Duration) CorrelationInput {
	query.Source, query.Destination = query.Destination, query.Source
	query.Response = true
	query.ObservedAt = query.ObservedAt.Add(delay)
	return query
}
func testCorrelator(t *testing.T, config CorrelationConfig) *Correlator {
	t.Helper()
	c, err := NewCorrelator(config)
	require.NoError(t, err)
	return c
}

func TestCorrelatorMatchesExactScopeEndpointsTransportAndGeneration(t *testing.T) {
	query := correlationFixture()
	query.Transport, query.Generation = 6, 1
	for _, change := range []struct {
		name   string
		mutate func(*CorrelationInput)
	}{
		{"scope", func(i *CorrelationInput) { i.Scope = "capture-b" }},
		{"transport", func(i *CorrelationInput) { i.Transport = 17 }},
		{"generation", func(i *CorrelationInput) { i.Generation++ }},
		{"clientport", func(i *CorrelationInput) { i.Destination = netip.AddrPortFrom(i.Destination.Addr(), 53001) }},
		{"serverip", func(i *CorrelationInput) { i.Source = netip.MustParseAddrPort("192.0.2.54:53") }},
		{"id", func(i *CorrelationInput) { i.ID++ }},
	} {
		t.Run(change.name, func(t *testing.T) {
			c := testCorrelator(t, CorrelationConfig{})
			require.False(t, c.Observe(query).Correlated)
			response := correlationResponse(query, time.Second)
			change.mutate(&response)
			require.False(t, c.Observe(response).Correlated)
			result := c.Observe(correlationResponse(query, 2*time.Second))
			require.True(t, result.Correlated)
			require.Equal(t, 2*time.Second, result.RTT)
			require.False(t, c.Observe(correlationResponse(query, 3*time.Second)).Correlated, "consumed tombstone")
			require.Equal(t, 1, c.Stats().Tombstones)
		})
	}
	c := testCorrelator(t, CorrelationConfig{})
	c.Observe(query)
	query.Source = netip.MustParseAddrPort("[::ffff:192.0.2.1]:53000")
	query.Destination = netip.MustParseAddrPort("[::ffff:192.0.2.53]:53")
	require.True(t, c.Observe(correlationResponse(query, time.Second)).Correlated, "mapped IPv4 normalizes")
}

func TestCorrelatorAmbiguityAndReuseAreSticky(t *testing.T) {
	for _, change := range []struct {
		name   string
		mutate func(*CorrelationInput)
	}{
		{"repeated", func(*CorrelationInput) {}},
		{"identity", func(i *CorrelationInput) { i.QuestionIdentity[0]++ }},
		{"count", func(i *CorrelationInput) { i.QuestionCount++ }},
		{"opcode", func(i *CorrelationInput) { i.Opcode++ }},
	} {
		t.Run(change.name, func(t *testing.T) {
			query := correlationFixture()
			c := testCorrelator(t, CorrelationConfig{})
			c.Observe(query)
			reused := query
			reused.ObservedAt = reused.ObservedAt.Add(time.Second)
			change.mutate(&reused)
			c.Observe(reused)
			require.False(t, c.Observe(correlationResponse(query, 2*time.Second)).Correlated)
			require.False(t, c.Observe(correlationResponse(reused, 2*time.Second)).Correlated)
			require.Equal(t, uint64(1), c.Stats().Ambiguous)
		})
	}
	for _, change := range []func(*CorrelationInput){func(i *CorrelationInput) { i.QuestionIdentity[0]++ }, func(i *CorrelationInput) { i.QuestionCount++ }, func(i *CorrelationInput) { i.Opcode++ }} {
		query := correlationFixture()
		c := testCorrelator(t, CorrelationConfig{})
		c.Observe(query)
		wrong := correlationResponse(query, time.Second)
		change(&wrong)
		require.False(t, c.Observe(wrong).Correlated)
		require.False(t, c.Observe(correlationResponse(query, 2*time.Second)).Correlated, "contradictory response taints owner")
	}
	query := correlationFixture()
	c := testCorrelator(t, CorrelationConfig{})
	c.Observe(query)
	require.True(t, c.Observe(correlationResponse(query, time.Second)).Correlated)
	query.ObservedAt = query.ObservedAt.Add(2 * time.Second)
	c.Observe(query)
	require.False(t, c.Observe(correlationResponse(query, time.Second)).Correlated, "ID reuse after completion remains tainted")
}

func TestCorrelatorExpiryUsesInclusiveMonotonicObservationClock(t *testing.T) {
	query := correlationFixture()
	c := testCorrelator(t, CorrelationConfig{MaxAge: 10 * time.Second})
	c.Observe(query)
	require.False(t, c.Observe(correlationResponse(query, -time.Second)).Correlated, "response cannot precede request")
	require.True(t, c.Observe(correlationResponse(query, 9*time.Second)).Correlated)
	c.Advance(query.ObservedAt.Add(10 * time.Second))
	require.Zero(t, c.Stats().Entries)
	c.Advance(query.ObservedAt)
	require.False(t, c.Observe(query).Correlated)
	require.Zero(t, c.Stats().Entries, "expired old observation cannot resurrect state")
	require.Equal(t, uint64(1), c.Stats().Stale)
	query.ObservedAt = query.ObservedAt.Add(10 * time.Second)
	c.Observe(query)
	require.True(t, c.Observe(correlationResponse(query, time.Second)).Correlated)
	c.Reset()
	require.Zero(t, c.Stats().Bytes)
	require.Zero(t, c.Stats().Entries)
	c.Observe(correlationFixture())
	require.Equal(t, 1, c.Stats().Pending, "reset starts a new observation lifetime")
}

func TestCorrelatorCapacityRefusalQuarantinesNewOwnersPreservesExisting(t *testing.T) {
	query := correlationFixture()
	for _, config := range []CorrelationConfig{
		{MaxPending: 1, MaxAge: 10 * time.Second},
		{MaxBytes: correlationEntryBytes(query.Scope), MaxAge: 10 * time.Second},
	} {
		c := testCorrelator(t, config)
		c.Observe(query)
		refused := query
		refused.ID++
		refused.ObservedAt = refused.ObservedAt.Add(time.Second)
		c.Observe(refused)
		require.Equal(t, uint64(1), c.Stats().CapacityRefused)
		require.True(t, c.Observe(correlationResponse(query, 2*time.Second)).Correlated, "existing owner survives refusal")
		require.False(t, c.Observe(correlationResponse(refused, time.Second)).Correlated)
		c.Advance(query.ObservedAt.Add(10 * time.Second))
		require.Zero(t, c.Stats().Entries)
		// Freed capacity does not erase the untracked request's association window.
		quarantined := refused
		quarantined.ObservedAt = query.ObservedAt.Add(10 * time.Second)
		c.Observe(quarantined)
		require.Equal(t, uint64(1), c.Stats().Quarantined)
		require.Zero(t, c.Stats().Entries)
		c.Advance(query.ObservedAt.Add(20 * time.Second))
		quarantined.ObservedAt = query.ObservedAt.Add(20 * time.Second)
		c.Observe(quarantined)
		require.True(t, c.Observe(correlationResponse(quarantined, time.Second)).Correlated)
	}
}

func TestCorrelatorTombstonesAndOwnedScopeCountTowardBytes(t *testing.T) {
	query := correlationFixture()
	c := testCorrelator(t, CorrelationConfig{MaxPending: 2, MaxBytes: correlationEntryBytes(query.Scope)})
	c.Observe(query)
	require.Equal(t, correlationEntryBytes(query.Scope), c.Stats().Bytes)
	c.Observe(correlationResponse(query, time.Second))
	require.Equal(t, correlationEntryBytes(query.Scope), c.Stats().Bytes, "consumed ownership still charged")
	c.Advance(query.ObservedAt.Add(30 * time.Second))
	require.Zero(t, c.Stats().Bytes)
	// Refuse scope text itself before cloning or installing the entry.
	query.Scope = strings.Repeat("x", 1024)
	query.ObservedAt = query.ObservedAt.Add(31 * time.Second)
	c.Observe(query)
	require.Zero(t, c.Stats().Entries)
	require.Equal(t, uint64(1), c.Stats().CapacityRefused)
}

func TestCorrelatorGenerationRetirementDoesNotEraseOtherOwners(t *testing.T) {
	c := testCorrelator(t, CorrelationConfig{})
	query := correlationFixture()
	c.Observe(query) // UDP generation zero.
	tcp := query
	tcp.Transport = 6
	tcp.Generation = 1
	c.Observe(tcp)
	otherScope := tcp
	otherScope.Scope = "b"
	c.Observe(otherScope)
	next := tcp
	next.Generation = 2
	c.Observe(next)
	c.ForgetScopeGeneration(tcp.Scope, 1)
	require.Equal(t, 3, c.Stats().Entries)
	c.ForgetGeneration(1)
	require.Equal(t, 2, c.Stats().Entries)
	c.ForgetGeneration(0)
	require.Equal(t, 2, c.Stats().Entries)
	require.False(t, c.Observe(correlationResponse(tcp, time.Second)).Correlated)
	require.True(t, c.Observe(correlationResponse(next, time.Second)).Correlated)
	require.True(t, c.Observe(correlationResponse(query, time.Second)).Correlated)
}

func TestCorrelatorConfigurationAndConcurrentAccess(t *testing.T) {
	normalized, err := NormalizeCorrelationConfig(CorrelationConfig{})
	require.NoError(t, err)
	require.Equal(t, DefaultCorrelationConfig(), normalized)
	for _, config := range []CorrelationConfig{{MaxPending: -1}, {MaxAge: -1}} {
		_, err := NewCorrelator(config)
		require.Error(t, err)
	}
	c := testCorrelator(t, CorrelationConfig{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			q := correlationFixture()
			q.ID = uint16(id)
			for j := 0; j < 100; j++ {
				c.Observe(q)
				c.Stats()
				c.Advance(q.ObservedAt)
			}
		}(i)
	}
	wg.Wait()
	require.Equal(t, 8, c.Stats().Entries)
}

func TestCorrelatorUDPGenerationAndExtendedReuseWindow(t *testing.T) {
	c := testCorrelator(t, CorrelationConfig{MaxAge: 10 * time.Second})
	query := correlationFixture()
	query.Generation = 99
	c.Observe(query)
	response := correlationResponse(query, time.Second)
	response.Generation = 123
	require.True(t, c.Observe(response).Correlated, "UDP has no native stream generation")
	query.ObservedAt = query.ObservedAt.Add(9 * time.Second)
	c.Observe(query)
	c.Advance(query.ObservedAt.Add(time.Second))
	require.Equal(t, 1, c.Stats().Tombstones, "latest reused request extends ambiguity past original deadline")
	require.False(t, c.Observe(correlationResponse(query, 2*time.Second)).Correlated)
	c.Advance(query.ObservedAt.Add(10 * time.Second))
	require.Zero(t, c.Stats().Entries)
}

func TestCorrelatorInvalidInputsCannotEstablishOrAdvanceOwnership(t *testing.T) {
	for _, mutate := range []func(*CorrelationInput){
		func(i *CorrelationInput) { i.Scope = "" },
		func(i *CorrelationInput) { i.Source = netip.AddrPort{} },
		func(i *CorrelationInput) { i.Destination = netip.MustParseAddrPort("192.0.2.53:0") },
		func(i *CorrelationInput) { i.Transport = 1 },
		func(i *CorrelationInput) { i.Transport = 6; i.Generation = 0 },
		func(i *CorrelationInput) { i.Opcode = 16 },
		func(i *CorrelationInput) { i.QuestionCount = 0 },
	} {
		c := testCorrelator(t, CorrelationConfig{})
		input := correlationFixture()
		mutate(&input)
		require.False(t, c.Observe(input).Correlated)
		require.Zero(t, c.Stats().Entries)
		require.Equal(t, uint64(1), c.Stats().Invalid)
	}
}

func TestCorrelatorEmptyQuestionResponseCannotAssertKnownIdentity(t *testing.T) {
	c := testCorrelator(t, CorrelationConfig{})
	query := correlationFixture()
	c.Observe(query)
	response := correlationResponse(query, time.Second)
	response.QuestionCount = 0 // A known nonzero digest cannot replace missing questions.
	require.False(t, c.Observe(response).Correlated)
	require.Equal(t, uint64(1), c.Stats().Invalid)
	require.Equal(t, 1, c.Stats().Pending)
	require.True(t, c.Observe(correlationResponse(query, 2*time.Second)).Correlated)
}

func TestCorrelatorUnclockedReuseCannotAssociateKnownResponse(t *testing.T) {
	for _, response := range []bool{false, true} {
		for _, explicit := range []bool{false, true} {
			c := testCorrelator(t, CorrelationConfig{MaxAge: 10 * time.Second})
			query := correlationFixture()
			c.Observe(query)
			independent := query
			independent.ID++
			c.Observe(independent)
			unclocked := query
			if response {
				unclocked = correlationResponse(query, time.Second)
			}
			if explicit {
				require.False(t, c.ObserveUnclocked(unclocked).Correlated, "explicit method ignores even supplied timestamps")
			} else {
				unclocked.ObservedAt = time.Time{}
				require.False(t, c.Observe(unclocked).Correlated, "legacy zero timestamps share invalidation path")
			}
			require.True(t, c.Observe(correlationResponse(independent, time.Second)).Correlated, "independent admitted owner remains usable")
			require.False(t, c.Observe(correlationResponse(query, 2*time.Second)).Correlated, "unknown-time reuse/response taints original owner")
			require.Equal(t, uint64(1), c.Stats().Unclocked)
		}
	}
}

func TestCorrelatorUnclockedTaintWaitsForNextCaptureClock(t *testing.T) {
	c := testCorrelator(t, CorrelationConfig{MaxAge: 10 * time.Second})
	query := correlationFixture()
	c.Observe(query)
	unclocked := query
	unclocked.ObservedAt = time.Time{}
	c.Observe(unclocked)
	c.Advance(query.ObservedAt.Add(20 * time.Second))
	require.Equal(t, 1, c.Stats().Tombstones, "timer expiry cannot remove unanchored taint")
	// The next capture arrives well beyond the old query's deadline. Its time
	// anchors ambiguity before expiry can admit a new owner for the same ID.
	next := query
	next.ObservedAt = query.ObservedAt.Add(100 * time.Second)
	c.Observe(next)
	require.Equal(t, 1, c.Stats().Tombstones)
	require.False(t, c.Observe(correlationResponse(next, time.Second)).Correlated)
	c.Advance(next.ObservedAt.Add(10 * time.Second))
	require.Zero(t, c.Stats().Entries)
	next.ObservedAt = next.ObservedAt.Add(10 * time.Second)
	c.Observe(next)
	require.True(t, c.Observe(correlationResponse(next, time.Second)).Correlated)
}

func TestCorrelatorUntrackedUnclockedObservationDefersNewAdmissions(t *testing.T) {
	c := testCorrelator(t, CorrelationConfig{MaxAge: 10 * time.Second})
	query := correlationFixture()
	// A prior watermark cannot supply the unknown observation's age horizon.
	c.Advance(query.ObservedAt)
	unclocked := query
	unclocked.ObservedAt = time.Time{}
	c.Observe(unclocked)
	c.Advance(query.ObservedAt.Add(20 * time.Second))
	next := query
	next.ID++
	next.ObservedAt = query.ObservedAt.Add(100 * time.Second)
	c.Observe(next)
	require.Zero(t, c.Stats().Entries, "next capture anchors quarantine rather than admitting a new owner")
	require.Equal(t, uint64(1), c.Stats().Quarantined)
	require.False(t, c.Observe(correlationResponse(next, time.Second)).Correlated)
	c.Advance(next.ObservedAt.Add(10 * time.Second))
	next.ObservedAt = next.ObservedAt.Add(10 * time.Second)
	c.Observe(next)
	require.True(t, c.Observe(correlationResponse(next, time.Second)).Correlated)
}

func TestCorrelatorUnclockedHeldEntriesCanRetireAndReset(t *testing.T) {
	for _, retire := range []func(*Correlator, CorrelationInput){
		func(c *Correlator, q CorrelationInput) { c.ForgetGeneration(q.Generation) },
		func(c *Correlator, q CorrelationInput) { c.ForgetScopeGeneration(q.Scope, q.Generation) },
		func(c *Correlator, _ CorrelationInput) { c.Reset() },
	} {
		c := testCorrelator(t, CorrelationConfig{})
		query := correlationFixture()
		query.Transport = 6
		query.Generation = 1
		c.Observe(query)
		c.ObserveUnclocked(query)
		retire(c, query)
		require.Zero(t, c.Stats().Entries)
		require.Zero(t, c.Stats().Bytes)
		query.Generation++
		c.Observe(query)
		require.True(t, c.Observe(correlationResponse(query, time.Second)).Correlated)
	}
	c := testCorrelator(t, CorrelationConfig{})
	c.ObserveUnclocked(correlationFixture())
	c.Reset()
	query := correlationFixture()
	c.Observe(query)
	require.True(t, c.Observe(correlationResponse(query, time.Second)).Correlated, "reset removes pending untracked-clock barrier")
}

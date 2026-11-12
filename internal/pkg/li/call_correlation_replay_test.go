//go:build li

package li

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func replayLookup(t *testing.T, c *CallCorrelator, p *types.PacketDisplay) CallCorrelationDecision {
	t.Helper()
	decision, err := c.ResolveReplayObservationContext(t.Context(), p)
	require.NoError(t, err)
	return decision
}

func TestCorrelationReplayPreservesRetainedLogicalIdentityAndExpiry(t *testing.T) {
	cfg := DefaultCallCorrelationConfig()
	cfg.SessionHeaders = []string{"X-Session"}
	store := &correlationFakeStore{}
	c, now := newContractCorrelator(t, cfg, store)
	t.Cleanup(func() { require.NoError(t, c.Close()) })
	root := contractResolve(c, contractHeader(contractInvite("root", 0, *now), "X-Session", "same"))
	childPacket := contractHeader(contractInvite("child", 4, *now), "X-Session", "same")
	first := contractResolve(c, childPacket)
	require.Equal(t, root.CorrelationID, first.CorrelationID)
	c.Finalize("child")
	record := c.records["child"]
	last, terminal, deadline := record.last, record.terminal, record.deadline
	candidateCount, transactionCount, originCount := len(c.candidates), len(c.transactions), c.history.Stats(*now).Tracked
	originalStats := c.Stats()
	*now = now.Add(time.Second)
	// A different transaction on repeated evidence must not refresh indexes.
	childPacket.VoIPData.ViaBranch = "new-branch-on-replay"
	repeated := replayLookup(t, c, childPacket)
	require.Equal(t, first.CallID, repeated.CallID)
	require.Equal(t, first.CorrelationID, repeated.CorrelationID)
	require.Equal(t, first.token, repeated.token)
	require.True(t, repeated.nonRenewing)
	c.Published(repeated)
	require.Equal(t, last, record.last)
	require.Equal(t, terminal, record.terminal)
	require.Equal(t, deadline, record.deadline)
	require.Len(t, c.candidates, candidateCount)
	require.Len(t, c.transactions, transactionCount)
	require.Equal(t, originCount, c.history.Stats(*now).Tracked)
	require.Equal(t, originalStats.Adopted, c.Stats().Adopted)
	*now = terminal
	missing := replayLookup(t, c, childPacket)
	require.Zero(t, missing.token)
	require.Equal(t, hashCorrelationCallID("child"), missing.CorrelationID)
	require.Equal(t, "replay_without_retained_decision", missing.Reason)
	require.NotContains(t, c.records, "child", "an expired logical decision is never recreated by replay")
	require.NoError(t, c.Maintain())
	for _, record := range store.records {
		require.NotEqual(t, "child", record.CallID)
	}
}

func TestCorrelationReplayFirstPublicationCountsWithoutRenewal(t *testing.T) {
	cfg := DefaultCallCorrelationConfig()
	cfg.AddressChaining = true
	c, now := newContractCorrelator(t, cfg, nil)
	t.Cleanup(func() { require.NoError(t, c.Close()) })
	packet := contractInvite("not-yet-published", 0, *now)
	original := c.Resolve(packet, []CallCorrelationTask{correlationTaskX})
	last := c.records[original.CallID].last
	*now = now.Add(time.Minute)
	repeated := replayLookup(t, c, packet)
	c.Published(repeated)
	c.Published(repeated)
	require.Equal(t, last, c.records[original.CallID].last)
	require.Equal(t, uint64(1), c.Stats().Standalone[original.Reason])
	// A legitimate new live publication retains normal lifetime semantics.
	c.Published(original)
	require.Equal(t, *now, c.records[original.CallID].last)
}

func TestCorrelationReplayMissingEvidenceDoesNotAllocateOrWakeResponseWait(t *testing.T) {
	cfg := DefaultCallCorrelationConfig()
	cfg.ResponseWait = true
	cfg.SessionHeaders = []string{"X-Session"}
	cfg.MaxRecords = 1
	cfg.MaxCandidates = 1
	c, now := newContractCorrelator(t, cfg, nil)
	t.Cleanup(func() { require.NoError(t, c.Close()) })
	first := contractInvite("first-pass", 0, *now)
	contractResolve(c, first)
	before := c.Stats()
	for i := 0; i < 4; i++ {
		response := contractInvite("new-only-on-repeat", 1, *now)
		response.VoIPData.Status = 180
		decision := replayLookup(t, c, response)
		require.Zero(t, decision.token)
		require.Equal(t, "replay_without_retained_decision", decision.Reason)
		c.Published(decision)
	}
	after := c.Stats()
	require.Equal(t, before.Records, after.Records)
	require.Equal(t, before.Candidates, after.Candidates)
	require.Equal(t, before.Transactions, after.Transactions)
	require.Zero(t, after.PendingDialogs)
	require.Zero(t, after.PendingPackets)
	require.Equal(t, before.BlindCause, after.BlindCause)
	*now = now.Add(11 * time.Minute)
	require.Zero(t, replayLookup(t, c, first).token)
	require.Zero(t, c.Stats().Records)
	require.Zero(t, c.Stats().Candidates)
	require.Zero(t, c.Stats().Transactions)
}

func TestCorrelationReplayRestoresRawStoreIdentityWithoutDeadlineChanges(t *testing.T) {
	cfg := DefaultCallCorrelationConfig()
	cfg.SessionHeaders = []string{"X-Session"}
	at := time.Now().UTC()
	raw := strings.Repeat("a", 128) + "@original.invalid"
	saved := StoredCallCorrelation{CallID: raw, GroupID: 123456, LastActivity: at, TerminalUntil: at.Add(time.Minute), CommonTasks: []CallCorrelationTask{correlationTaskX}}
	store := &correlationFakeStore{records: []StoredCallCorrelation{saved}}
	c, err := NewCallCorrelator(cfg, 10*time.Minute, store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c.Close()) })
	c.now = func() time.Time { return at.Add(time.Second) }
	decision := replayLookup(t, c, contractInvite(raw, 0, at))
	require.Equal(t, raw, decision.CallID)
	require.Equal(t, saved.GroupID, decision.CorrelationID)
	c.Published(decision)
	require.Equal(t, saved.LastActivity, c.records[raw].last)
	require.Equal(t, saved.TerminalUntil, c.records[raw].terminal)
	require.NoError(t, c.Maintain())
	require.Equal(t, []StoredCallCorrelation{saved}, store.records)
	require.Zero(t, store.saves)
	bounded := saved
	bounded.CallID = strings.Repeat("a", 4096)
	require.NoError(t, validateCorrelationRecord(bounded))
	bounded.CallID += "a"
	require.Error(t, validateCorrelationRecord(bounded))
}

func TestCorrelationReplayJoinsOriginalPersistenceOutcomeAndDeadline(t *testing.T) {
	for _, pressure := range []bool{false, true} {
		for _, outcome := range []securestore.Outcome{securestore.Committed, securestore.NotCommitted, securestore.Uncertain} {
			t.Run(securestore.OutcomeName(outcome)+map[bool]string{false: "/normal", true: "/pressure"}[pressure], func(t *testing.T) {
				cfg := DefaultCallCorrelationConfig()
				cfg.SessionHeaders = []string{"X-Session"}
				cfg.WaitTimeout = time.Hour
				if pressure {
					cfg.MaxCandidates = 2
				}
				store := &blockedCorrelationStore{entered: make(chan struct{}), release: make(chan struct{}), correlationFakeStore: correlationFakeStore{outcomes: []securestore.Outcome{outcome}}}
				var release sync.Once
				c, now := newContractCorrelator(t, cfg, store)
				t.Cleanup(func() { release.Do(func() { close(store.release) }); require.NoError(t, c.Close()) })
				root := contractResolve(c, contractHeader(contractInvite("root", 0, *now), "X-Session", "same"))
				child := contractHeader(contractInvite("child", 4, *now), "X-Session", "same")
				products := make(chan CallCorrelationDecision, 3)
				require.NoError(t, c.ResolveAsync(t.Context(), child, []CallCorrelationTask{correlationTaskX}, 100, func(d CallCorrelationDecision) { c.Published(d); products <- d }))
				<-store.entered
				c.mu.Lock()
				record := c.records["child"]
				deadline := record.deadline
				c.mu.Unlock()
				require.NoError(t, c.ResolveReplayObservationAsync(t.Context(), child, 100, func(d CallCorrelationDecision) { c.Published(d); products <- d }))
				c.mu.Lock()
				require.Equal(t, deadline, record.deadline)
				require.LessOrEqual(t, c.deferredPackets, c.config.MaxCandidates)
				c.mu.Unlock()
				total := 2
				var direct chan error
				if pressure {
					total = 3
					direct = make(chan error, 1)
					go func() {
						direct <- c.ResolveReplayObservationAsync(t.Context(), child, 100, func(d CallCorrelationDecision) { c.Published(d); products <- d })
					}()
				} else {
					release.Do(func() { close(store.release) })
				}
				expected := root.CorrelationID
				if outcome == securestore.NotCommitted && !pressure {
					expected = hashCorrelationCallID("child")
				}
				readonly := 0
				for range total {
					select {
					case d := <-products:
						require.Equal(t, expected, d.CorrelationID)
						if d.nonRenewing {
							readonly++
						}
					case <-time.After(5 * time.Second):
						t.Fatal("replay did not join original logical handoff")
					}
				}
				require.Equal(t, total-1, readonly)
				if pressure {
					require.NoError(t, <-direct)
					require.Equal(t, uint64(1), c.Stats().PressureReleases)
				}
				release.Do(func() { close(store.release) })
				c.asyncWG.Wait()
				c.mu.Lock()
				require.Equal(t, deadline, record.deadline)
				c.mu.Unlock()
				require.Zero(t, c.Stats().DeferredPackets)
				require.Zero(t, c.Stats().WaitTimeouts)
			})
		}
	}
}

func TestCorrelationReplayCanceledWaitKeepsOriginalPhysicalOwner(t *testing.T) {
	cfg := DefaultCallCorrelationConfig()
	cfg.SessionHeaders = []string{"X-Session"}
	cfg.WaitTimeout = time.Hour
	store := &blockedCorrelationStore{entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	c, now := newContractCorrelator(t, cfg, store)
	t.Cleanup(func() { release.Do(func() { close(store.release) }); require.NoError(t, c.Close()) })
	root := contractResolve(c, contractHeader(contractInvite("root", 0, *now), "X-Session", "same"))
	child := contractHeader(contractInvite("child", 4, *now), "X-Session", "same")
	initial := make(chan CallCorrelationDecision, 1)
	require.NoError(t, c.ResolveAsync(t.Context(), child, []CallCorrelationTask{correlationTaskX}, 100, func(d CallCorrelationDecision) { initial <- d }))
	<-store.entered
	c.mu.Lock()
	deadline := c.records["child"].deadline
	c.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { _, err := c.ResolveReplayObservationContext(ctx, child); result <- err }()
	require.Eventually(t, func() bool { return c.Stats().DeferredPackets == 2 }, time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, <-result, context.Canceled)
	// The synchronous API owns its minimal lookup snapshot beyond cancellation.
	child.VoIPData.CallID = "caller-mutated-after-return"
	c.mu.Lock()
	require.Equal(t, deadline, c.records["child"].deadline)
	c.mu.Unlock()
	release.Do(func() { close(store.release) })
	c.asyncWG.Wait()
	require.Equal(t, root.CorrelationID, (<-initial).CorrelationID)
	require.Zero(t, c.Stats().DeferredPackets)
}

func TestCorrelationReplayCannotSeedExistingResponseWait(t *testing.T) {
	cfg := DefaultCallCorrelationConfig()
	cfg.ResponseWait = true
	cfg.ResponseWaitWindow = time.Hour
	cfg.SessionHeaders = []string{"X-Session"}
	c, now := newContractCorrelator(t, cfg, nil)
	t.Cleanup(func() { require.NoError(t, c.Close()) })
	response := contractInvite("response-before-request", 0, *now)
	response.VoIPData.Status = 180
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	require.NoError(t, c.ResolveAsync(ctx, response, []CallCorrelationTask{correlationTaskX}, 100, func(CallCorrelationDecision) {}))
	c.mu.Lock()
	pending := c.responsePending[response.VoIPData.CallID]
	require.NotNil(t, pending)
	deadline := pending.deadline
	c.mu.Unlock()
	repeatedRequest := contractInvite(response.VoIPData.CallID, 0, *now)
	decision := replayLookup(t, c, repeatedRequest)
	require.Zero(t, decision.token)
	require.Equal(t, "replay_without_retained_decision", decision.Reason)
	c.mu.Lock()
	require.Same(t, pending, c.responsePending[response.VoIPData.CallID])
	require.Equal(t, deadline, pending.deadline)
	require.Empty(t, pending.reason, "a repeated historical request cannot establish new response-wait evidence")
	require.Nil(t, pending.seed)
	require.Len(t, pending.packets, 1)
	require.NotContains(t, c.records, response.VoIPData.CallID)
	c.mu.Unlock()
}

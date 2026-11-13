package radius

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/stretchr/testify/require"
)

func ownerProcess(t *testing.T, c *Correlator, o *ReplayOwner, code, id byte, at time.Time) *Observation {
	t.Helper()
	out, err := c.ProcessReplayOwner(o, correlationObservation(t, code, id, 1, uint64(code)+1), at)
	require.NoError(t, err)
	return out
}

func TestReplayOwnerIndependentClockResetAndCounters(t *testing.T) {
	c, _ := testCorrelator(t, CorrelatorConfig{})
	a, err := c.NewReplayOwner("a")
	require.NoError(t, err)
	b, err := c.NewReplayOwner("b")
	require.NoError(t, err)
	base := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	require.Equal(t, AssociationRequest, ownerProcess(t, c, a, 1, 1, base).Association.Status)
	ownerProcess(t, c, b, 1, 1, time.Now().Add(100*time.Hour))
	c.ResetDomainStats(clockdomain.Replay)
	require.Equal(t, AssociationUnique, ownerProcess(t, c, a, 2, 1, base.Add(time.Second)).Association.Status)
	require.Equal(t, uint64(2), c.DomainStats(clockdomain.Replay).Requests)
	require.NoError(t, c.AdvanceReplayOwner(a, base.Add(30*time.Second)))
	require.Equal(t, AssociationExpired, ownerProcess(t, c, a, 2, 1, base.Add(30*time.Second)).Association.Status)
	before := c.Stats()
	require.NoError(t, c.RetireReplayOwner(a))
	require.Equal(t, before.Requests, c.Stats().Requests)
	require.Equal(t, before.Unique, c.DomainStats(clockdomain.Replay).Unique)
	require.Less(t, c.Stats().RetainedBytes, before.RetainedBytes)
	require.Equal(t, AssociationUnique, ownerProcess(t, c, b, 2, 1, b.clock.last.Add(time.Second)).Association.Status)
}

func TestReplayOwnerUnknownBackwardAndKnownZero(t *testing.T) {
	c, _ := testCorrelator(t, CorrelatorConfig{})
	a, err := c.NewReplayOwner("unknown")
	require.NoError(t, err)
	_, err = c.ProcessUnclockedReplayOwner(a, correlationObservation(t, 1, 1, 1, 1))
	require.NoError(t, err)
	require.NoError(t, c.AdvanceReplayOwner(a, time.Time{}))
	require.Equal(t, AssociationAmbiguous, ownerProcess(t, c, a, 2, 1, time.Time{}.Add(time.Second)).Association.Status)
	b, err := c.NewReplayOwner("known-zero")
	require.NoError(t, err)
	require.Equal(t, AssociationRequest, ownerProcess(t, c, b, 1, 1, time.Time{}).Association.Status)
	require.Equal(t, AssociationUnique, ownerProcess(t, c, b, 2, 1, time.Time{}.Add(time.Second)).Association.Status)
	require.Equal(t, AssociationMissing, ownerProcess(t, c, b, 1, 1, time.Time{}).Association.Status)
	require.Equal(t, AssociationAmbiguous, ownerProcess(t, c, b, 2, 1, time.Time{}.Add(2*time.Second)).Association.Status)
}

func TestReplayOwnerPressurePreservesReservationsAndOwnQuietClocks(t *testing.T) {
	c, _ := testCorrelator(t, CorrelatorConfig{MaxCandidates: 1, MaxSuppressionKeys: 1})
	a, err := c.NewReplayOwner("ancient")
	require.NoError(t, err)
	b, err := c.NewReplayOwner("future")
	require.NoError(t, err)
	unknown, err := c.NewReplayOwner("unknown")
	require.NoError(t, err)
	base := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	ownerProcess(t, c, a, 1, 1, base)
	ownerProcess(t, c, b, 1, 2, time.Unix(100000, 0))
	_, err = c.ProcessUnclockedReplayOwner(unknown, correlationObservation(t, 1, 3, 1, 1))
	require.NoError(t, err)
	require.True(t, c.Stats().GlobalSuppressed)
	require.Equal(t, c.ownerBytes, c.Stats().RetainedBytes)
	require.True(t, a.clock.suppressed)
	require.True(t, b.clock.suppressed)
	require.True(t, unknown.clock.suppressed)
	require.False(t, unknown.clock.known)
	require.NoError(t, c.AdvanceReplayOwner(b, b.clock.last.Add(30*time.Second)))
	require.True(t, a.clock.suppressed)
	require.NoError(t, c.AdvanceReplayOwner(unknown, time.Time{}))
	require.True(t, unknown.clock.suppressed)
	require.Equal(t, time.Time{}.Add(30*time.Second), unknown.clock.globalUntil)
	require.NoError(t, c.AdvanceReplayOwner(a, base.Add(30*time.Second)))
	require.False(t, a.clock.suppressed)
	require.True(t, unknown.clock.suppressed)
	c.Close()
	require.Zero(t, c.Stats().RetainedBytes)
}

func TestReplayOwnerRejectsForeignRetiredClosedAndBudgetBeforeMutation(t *testing.T) {
	c, _ := testCorrelator(t, CorrelatorConfig{CandidateBytes: 1 << 20, TotalBytes: 2 << 20})
	other, _ := testCorrelator(t, CorrelatorConfig{})
	a, err := c.newReplayOwner("owned", 1024)
	require.NoError(t, err)
	require.Equal(t, "owned", a.Identity())
	require.Equal(t, int64(512+1024+len("owned")), c.Stats().RetainedBytes)
	_, err = c.newReplayOwner("bad", -1)
	require.Error(t, err)
	_, err = c.NewReplayOwner(strings.Repeat("x", 2<<20))
	require.Error(t, err)
	before := c.Stats()
	for _, owner := range []*ReplayOwner{nil, {}, a} {
		target := c
		if owner == a {
			target = other
		}
		_, err = target.ProcessReplayOwner(owner, correlationObservation(t, 1, 1, 1, 1), time.Time{})
		require.Error(t, err)
		require.Error(t, target.AdvanceReplayOwner(owner, time.Time{}))
		require.Error(t, target.RetireReplayOwner(owner))
	}
	require.Equal(t, before, c.Stats())
	require.NoError(t, c.RetireReplayOwner(a))
	_, err = c.ProcessUnclockedReplayOwner(a, nil)
	require.Error(t, err)
	require.Error(t, c.RetireReplayOwner(a))
	require.Zero(t, c.Stats().RetainedBytes)
	b, err := c.NewReplayOwner("close")
	require.NoError(t, err)
	c.Close()
	require.Error(t, c.AdvanceReplayOwner(b, time.Time{}))
	_, err = c.NewReplayOwner("late")
	require.Error(t, err)
}

func TestReplayOwnerConcurrentRetirement(t *testing.T) {
	c, _ := testCorrelator(t, CorrelatorConfig{})
	a, err := c.NewReplayOwner("concurrent")
	require.NoError(t, err)
	request := correlationObservation(t, 1, 1, 1, 1)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				_, _ = c.ProcessReplayOwner(a, request, time.Time{})
			}
		}()
	}
	require.NoError(t, c.RetireReplayOwner(a))
	wg.Wait()
	require.Zero(t, c.Stats().Candidates)
	require.Zero(t, c.Stats().RetainedBytes)
}

func TestReplayOwnerRetirementDetachesIdentityAndParent(t *testing.T) {
	c, _ := testCorrelator(t, CorrelatorConfig{})
	other, _ := testCorrelator(t, CorrelatorConfig{})
	for _, closeParent := range []bool{false, true} {
		owner, err := c.NewReplayOwner(strings.Repeat("identity", 10000))
		require.NoError(t, err)
		var wg sync.WaitGroup
		done := make(chan struct{})
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-done:
						return
					default:
						_ = owner.Identity()
						_, _ = other.ProcessReplayOwner(owner, nil, time.Time{})
					}
				}
			}()
		}
		if closeParent {
			c.Close()
		} else {
			require.NoError(t, c.RetireReplayOwner(owner))
		}
		close(done)
		wg.Wait()
		require.Empty(t, owner.Identity())
		require.Nil(t, owner.parent.Load())
		require.Zero(t, c.Stats().RetainedBytes)
	}
}

func TestReplayOwnerWithoutProgressKeepsOwnedHighwater(t *testing.T) {
	c, _ := testCorrelator(t, CorrelatorConfig{})
	owner, err := c.NewReplayOwner("no-progress")
	require.NoError(t, err)
	base := time.Time{}
	require.NoError(t, c.AdvanceReplayOwner(owner, base))
	request := correlationObservation(t, 1, 1, 1, 1)
	requestAt := base.Add(10 * time.Second)
	request.Capture.Timestamp = requestAt
	out, err := c.processReplayOwner(owner, request, requestAt, true, false)
	require.NoError(t, err)
	require.Equal(t, AssociationRequest, out.Association.Status)
	response := correlationObservation(t, 2, 1, 1, 2)
	future := base.Add(1000 * time.Hour)
	response.Capture.Timestamp = future
	out, err = c.processReplayOwner(owner, response, future, true, false)
	require.NoError(t, err)
	require.Equal(t, AssociationUnique, out.Association.Status)
	require.Equal(t, future, out.Capture.Timestamp)
	require.Equal(t, base, owner.clock.last)
	require.Equal(t, requestAt, out.Association.RequestFirstSeen)
	_, err = c.processReplayOwner(owner, request, base.Add(-time.Second), true, false)
	require.NoError(t, err)
	out, err = c.processReplayOwner(owner, response, future, true, false)
	require.NoError(t, err)
	require.Equal(t, AssociationAmbiguous, out.Association.Status)
	unknown, err := c.NewReplayOwner("unknown-progress")
	require.NoError(t, err)
	out, err = c.processReplayOwner(unknown, request, future, true, false)
	require.NoError(t, err)
	require.Equal(t, AssociationMissing, out.Association.Status)
	require.False(t, unknown.clock.known)
	require.Zero(t, c.Stats().Candidates)
	require.NoError(t, c.AdvanceReplayOwner(unknown, base))
	out, err = c.processReplayOwner(unknown, response, base.Add(time.Second), true, false)
	require.NoError(t, err)
	require.Equal(t, AssociationAmbiguous, out.Association.Status)
}

func TestReplayOwnerWithoutProgressRejectsEarlierPhysicalObservation(t *testing.T) {
	for _, code := range []byte{1, 2} {
		t.Run(string(rune('0'+code)), func(t *testing.T) {
			c, _ := testCorrelator(t, CorrelatorConfig{})
			owner, err := c.NewReplayOwner("chronology")
			require.NoError(t, err)
			high := time.Time{}
			require.NoError(t, c.AdvanceReplayOwner(owner, high))
			first := high.Add(10 * time.Second)
			request := correlationObservation(t, 1, 1, 1, 1)
			out, err := c.processReplayOwner(owner, request, first, true, false)
			require.NoError(t, err)
			require.Equal(t, AssociationRequest, out.Association.Status)
			out, err = c.processReplayOwner(owner, correlationObservation(t, code, 1, 1, 2), high.Add(time.Second), true, false)
			require.NoError(t, err)
			require.Equal(t, AssociationMissing, out.Association.Status)
			require.Empty(t, out.Inherited)
			out, err = c.processReplayOwner(owner, correlationObservation(t, 2, 1, 1, 3), first.Add(time.Second), true, false)
			require.NoError(t, err)
			require.Equal(t, AssociationAmbiguous, out.Association.Status)
			require.Equal(t, high, owner.clock.last)
		})
	}
	c, _ := testCorrelator(t, CorrelatorConfig{})
	owner, err := c.NewReplayOwner("valid-chronology")
	require.NoError(t, err)
	high := time.Time{}
	require.NoError(t, c.AdvanceReplayOwner(owner, high))
	first := high.Add(10 * time.Second)
	request := correlationObservation(t, 1, 1, 1, 1)
	_, err = c.processReplayOwner(owner, request, first, true, false)
	require.NoError(t, err)
	for _, at := range []time.Time{first, first.Add(time.Second)} {
		out, err := c.processReplayOwner(owner, correlationObservation(t, 2, 1, 1, 2), at, true, false)
		require.NoError(t, err)
		require.Equal(t, AssociationUnique, out.Association.Status)
	}
	require.NoError(t, c.AdvanceReplayOwner(owner, high.Add(30*time.Second)))
	out, err := c.processReplayOwner(owner, correlationObservation(t, 2, 1, 1, 3), first.Add(time.Hour), true, false)
	require.NoError(t, err)
	require.Equal(t, AssociationExpired, out.Association.Status)
}

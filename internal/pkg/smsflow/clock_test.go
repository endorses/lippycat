package smsflow

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/stretchr/testify/require"
)

func retainedClockEntry(rec *recorder, label string, at time.Time, part uint8) Entry {
	r := request(label, 1, partMessage(part, map[uint8]string{1: "hel", 2: "lo"}[part]))
	entry := rec.entry(label, r)
	entry.RetentionTime, entry.RetentionTimeKnown = at, true
	return entry
}

func TestControllerReplayClockKeepsKnownZeroAndWideTimesWithoutWallExpiry(t *testing.T) {
	for _, at := range []time.Time{time.Time{}, time.Unix(0, 0), time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(at.String(), func(t *testing.T) {
			owner := sipretention.New(8<<20, 8<<20)
			c := boundController(t, Config{Keywords: []string{"hello"}, Assembly: sms.Config{Lifetime: time.Minute}}, owner)
			clock := observationclock.NewReplay()
			require.NoError(t, c.SetObservationClock(clock))
			clock.Advance(at)
			rec := &recorder{}
			first := retainedClockEntry(rec, "first", at, 1)
			first.Result.Timestamp = at
			require.False(t, process(t, c, first))
			require.Equal(t, 1, c.Stats().PendingMessages)
			for range 3 {
				c.ExpireCurrent()
			}
			require.Equal(t, 1, c.Stats().PendingMessages, "a timer tick cannot advance paused replay")
			require.True(t, at.Equal(clock.Now()))
			clock.Advance(at.Add(time.Minute - time.Nanosecond))
			c.ExpireCurrent()
			require.Equal(t, 1, c.Stats().PendingMessages)
			clock.Advance(at.Add(time.Minute))
			c.ExpireCurrent()
			require.Zero(t, c.Stats().PendingMessages)
			require.Equal(t, []string{"first"}, rec.discarded)
			c.Close()
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

func TestControllerPrivateClockMarksDoNotRestampEarlierCallbacks(t *testing.T) {
	c := newController(t, Config{Keywords: []string{"hello"}, Assembly: sms.Config{Lifetime: time.Minute}})
	clock := observationclock.NewReplay()
	require.NoError(t, c.SetObservationClock(clock))
	at := time.Time{}
	// Only an ordered protocol owner may advance this private clock. A callback
	// may carry an earlier still-eligible admission mark; it keeps that lifetime.
	clock.Advance(at.Add(30 * time.Second))
	rec := &recorder{}
	first := retainedClockEntry(rec, "earlier", at, 1)
	first.Result.Timestamp = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	require.False(t, process(t, c, first))
	for _, decision := range c.transactions {
		require.True(t, at.Equal(decision.start))
	}
	clock.Advance(at.Add(time.Minute))
	c.ExpireCurrent()
	require.Equal(t, []string{"earlier"}, rec.discarded)
	require.Zero(t, c.Stats().PendingMessages)
	// A callback already beyond its admission lifetime cannot acquire a new one.
	late := retainedClockEntry(rec, "late", at, 1)
	require.False(t, process(t, c, late))
	require.Equal(t, []string{"earlier", "late"}, rec.discarded)
	require.Zero(t, c.Stats().PendingMessages)
}

func TestControllerLiveRetentionAndAuthorizationStayIndependentOfCaptureTime(t *testing.T) {
	c := newController(t, Config{Keywords: []string{"hello"}, Assembly: sms.Config{Lifetime: time.Minute}})
	at := time.Unix(100, 0)
	liveNow := at
	clock := observationclock.NewLive(func() time.Time { return liveNow })
	require.NoError(t, c.SetObservationClock(clock))
	rec := &recorder{}
	first := retainedClockEntry(rec, "first", at, 1)
	first.Result.Timestamp = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	allowed := true
	checks := 0
	first.Current = func() bool { checks++; return allowed }
	require.False(t, process(t, c, first))
	liveNow = at.Add(10 * time.Second)
	c.ExpireCurrent()
	require.Equal(t, 1, c.Stats().PendingMessages)
	allowed = false
	last := retainedClockEntry(rec, "last", liveNow, 2)
	require.False(t, process(t, c, last))
	require.Positive(t, checks, "release must still recheck independent authority")
	require.Empty(t, rec.delivered)
	require.Len(t, rec.discarded, 2)
	require.True(t, liveNow.Equal(clock.Now()))
}

func TestControllerObservationClockBindingRequiresKnownAdmissionMark(t *testing.T) {
	c := newController(t, Config{})
	clock := observationclock.NewReplay()
	require.Error(t, c.SetObservationClock(nil))
	require.NoError(t, c.SetObservationClock(clock))
	require.NoError(t, c.SetObservationClock(clock))
	replacement := observationclock.NewReplay()
	require.NoError(t, c.SetObservationClock(replacement))
	require.Same(t, replacement, c.observationClock)
	rec := &recorder{}
	_, err := c.Process(rec.entry("missing", request("missing", 1, textMessage("hello"))))
	require.ErrorIs(t, err, ErrRetentionTimeUnavailable)
	require.Equal(t, []string{"missing"}, rec.discarded)
	require.Empty(t, rec.delivered)
	require.Error(t, c.SetObservationClock(observationclock.NewReplay()))
	ahead := retainedClockEntry(rec, "ahead", time.Time{}.Add(time.Second), 1)
	_, err = c.Process(ahead)
	require.ErrorIs(t, err, ErrRetentionTimeAhead)
	require.Zero(t, c.Stats().Expired)
	require.Equal(t, []string{"missing", "ahead"}, rec.discarded)
	// Known zero remains distinct from an absent original mark.
	require.True(t, process(t, c, retainedClockEntry(rec, "known zero", time.Time{}, 1)))
	require.Len(t, rec.delivered, 1)
	require.Equal(t, observationTime, rec.delivered[0].result.Timestamp, "retention never rewrites event time")
	used := newController(t, Config{})
	used.Expire(time.Time{})
	require.Error(t, used.SetObservationClock(observationclock.NewReplay()))
}

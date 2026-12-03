package smsflow

import (
	"slices"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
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
		require.True(t, at.Add(time.Minute).Equal(decision.deadline))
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

func TestEventReportTransactionInheritsOnlyMultipartDeadline(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		multipart, reportBeforeMatch bool
	}{
		{"multipart report after match", true, false},
		{"multipart report before match", true, true},
		{"single message", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const lifetime = time.Minute
			c := newController(t, Config{Keywords: []string{"hello"}, Assembly: sms.Config{Lifetime: lifetime}, EventMultipartSelection: true})
			defer c.Close()
			at := observationTime
			rec := &recorder{}
			observe := func(label string, r pipeline.SIPResult, offset time.Duration) {
				t.Helper()
				r.Timestamp = at.Add(offset)
				process(t, c, rec.entry(label, r))
			}
			reference := uint8(17)
			if tc.multipart {
				observe("first", request("first", 1, partMessage(1, "hel")), 0)
				reference = 2
			} else {
				observe("single", request("single", 1, textMessage("hello")), 0)
			}
			report := control("report", reference)
			if tc.reportBeforeMatch {
				observe("report", report, time.Second)
			}
			if tc.multipart {
				observe("second", request("second", 1, partMessage(2, "lo")), 2*time.Second)
			}
			if !tc.reportBeforeMatch {
				observe("report", report, 3*time.Second)
			}
			observe("eligible response", response(report, 180), lifetime-time.Nanosecond)
			require.Contains(t, rec.labels(), "report")
			require.Contains(t, rec.labels(), "eligible response")
			observe("later response", response(report, 200), lifetime)
			require.Equal(t, !tc.multipart, slices.Contains(rec.labels(), "later response"))
		})
	}
}

func TestEventReportKeepsOriginalScopedTransactionAfterConflict(t *testing.T) {
	for _, order := range []string{"report first", "report after match"} {
		t.Run(order, func(t *testing.T) {
			owner := sipretention.New(8<<20, 8<<20)
			c := boundController(t, Config{Keywords: []string{"hello"}, EventMultipartSelection: true}, owner)
			rec := &recorder{}
			observe := func(source, label string, r pipeline.SIPResult) bool {
				t.Helper()
				r.Packet.Source.CaptureEpoch = source
				return process(t, c, rec.entry(label, r))
			}
			report := control("report", 2)
			for _, scope := range []string{"first source", "second source"} {
				first := request("first", 1, partMessage(1, "hel"))
				second := request("second", 1, partMessage(2, "lo"))
				require.False(t, observe(scope, "part 1", first))
				if order == "report first" {
					require.False(t, observe(scope, "RP-ACK", report))
				}
				require.True(t, observe(scope, "part 2", second))
				if order == "report after match" {
					require.True(t, observe(scope, "RP-ACK", report))
				}
				require.True(t, observe(scope, "provisional", response(report, 180)))
			}
			require.Len(t, rec.delivered, 8)
			require.False(t, observe("first source", "changed first part", request("first", 1, partMessage(1, "bad"))))
			require.False(t, observe("first source", "reply after conflict", response(report, 200)))
			require.True(t, observe("second source", "reply for independent group", response(report, 200)))
			require.Len(t, rec.delivered, 9)
			c.Close()
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

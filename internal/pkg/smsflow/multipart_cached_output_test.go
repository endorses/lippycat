package smsflow

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/stretchr/testify/require"
)

// Use real transaction/assembly decisions and immediately release every result,
// so only the bounded decision cache can supply evidence to a later input.
func TestCachedMultipartDecisionRetainsOriginalContributors(t *testing.T) {
	for _, test := range []string{"expiry", "withdrawal", "reference quota"} {
		t.Run(test, func(t *testing.T) {
			owner := sipretention.New(8<<20, 8<<20)
			c := boundController(t, Config{Keywords: []string{"hello"}, Assembly: sms.Config{Lifetime: time.Minute}}, owner)
			clock := observationclock.NewReplay()
			require.NoError(t, c.SetObservationClock(clock))
			at := observationTime
			clock.Advance(at)
			firstCurrent := true
			rec := &recorder{}
			checksBuilt := 0
			var original *MultipartGroup
			observe := func(label string, r pipeline.SIPResult, want bool) {
				t.Helper()
				r.Timestamp = clock.Now()
				e := rec.entry(label, r)
				e.RetentionTime, e.RetentionTimeKnown = r.Timestamp, true
				var received *MultipartGroup
				e.MultipartOutput = &MultipartOutput{
					Proof: func() (func() bool, *sipretention.Lease, error) {
						checksBuilt++
						l, err := owner.TryReserve(1, 1)
						return func() bool { return label != "first" || firstCurrent }, l, err
					},
					Bind: func(g *MultipartGroup) { received = g },
				}
				require.Equal(t, want, process(t, c, e))
				if want {
					require.NotNil(t, received)
					if original == nil {
						original = received
					} else {
						require.Same(t, original, received)
					}
					require.True(t, received.Current())
					received.Release()
				} else {
					require.Nil(t, received)
				}
			}
			first := request("first", 1, partMessage(1, "hel"))
			second := request("second", 1, partMessage(2, "lo"))
			// The first original is bound and delivered by the second Process call.
			e := rec.entry("first", first)
			e.RetentionTime, e.RetentionTimeKnown = at, true
			e.MultipartOutput = &MultipartOutput{
				Proof: func() (func() bool, *sipretention.Lease, error) {
					checksBuilt++
					l, err := owner.TryReserve(1, 1)
					return func() bool { return firstCurrent }, l, err
				},
				Bind: func(g *MultipartGroup) { original = g },
			}
			require.False(t, process(t, c, e))
			observe("second", second, true)
			original.Release()
			require.Equal(t, 2, checksBuilt)

			clock.Advance(at.Add(time.Minute - time.Nanosecond))
			ack := control("late RP acknowledgement", second.SMS.Reference)
			observe("ack", ack, true)
			observe("ack response", response(ack, 180), true)
			retransmitted := request("distinct transaction", 1, partMessage(2, "lo"))
			retransmitted.SMS.Reference = 9
			observe("same position and text", retransmitted, true)
			require.Equal(t, 2, checksBuilt, "a duplicate position cannot supply a new complete keyword proof")
			switch test {
			case "expiry":
				clock.Advance(at.Add(time.Minute))
				c.ExpireCurrent()
				require.Zero(t, original.refs, "a younger dependent transaction cannot extend the proof's cache lifetime")
				observe("too late acknowledgement response", response(ack, 200), false)
			case "withdrawal":
				firstCurrent = false
				observe("rejected acknowledgement response", response(ack, 200), false)
				firstCurrent = true
				observe("no revival", response(second, 202), false)
				next := request("later duplicate", 1, partMessage(2, "lo"))
				next.SMS.Reference = 10
				observe("no new proof from duplicate", next, false)
				independent := rec.entry("independent", request("independent", 1, textMessage("hello")))
				independent.RetentionTime, independent.RetentionTimeKnown = clock.Now(), true
				require.True(t, process(t, c, independent))
			case "reference quota":
				// Exhaust independent reference capacity without changing any
				// predicate. An otherwise current late response may retry with
				// the same response once this unrelated holding is released.
				extra := 0
				for original.refs < original.capacity {
					require.True(t, original.Retain())
					extra++
				}
				e := rec.entry("capacity", response(second, 180))
				e.RetentionTime, e.RetentionTimeKnown = clock.Now(), true
				e.MultipartOutput = &MultipartOutput{Bind: func(*MultipartGroup) { t.Fatal("unfunded dependent was bound") }}
				probe, err := c.processWorkspace(e.Result, c.checkedFilePath(e.Result))
				require.NoError(t, err)
				_, workspace := probe.Costs()
				probe.Release()
				// Leave exactly enough headroom for the normal processing
				// workspace. Only the extra output reference is refused.
				stats := owner.Snapshot()
				leaseOverhead := sipretention.ClaimMetadataBytes + sipretention.LeaseMetadataBytes
				block, err := owner.TryReserve(0, stats.MetadataLimit-stats.MetadataBytes-workspace-2*leaseOverhead)
				require.NoError(t, err)
				ok, err := c.Process(e)
				require.False(t, ok)
				require.ErrorIs(t, err, sipretention.ErrMetadataFull)
				block.Release()
				for range extra {
					original.Release()
				}
				observe("current after reference pressure", response(second, 180), true)
			}
			c.Close()
			require.False(t, original.Retain())
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

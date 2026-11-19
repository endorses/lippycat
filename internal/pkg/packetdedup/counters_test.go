package packetdedup

import (
	"math"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestCumulativeCountersSaturateAtActualDecisionBoundaries(t *testing.T) {
	type counterCase struct {
		name    string
		field   func(*Stats) *uint64
		prepare func(*testing.T, *Detector, *testClock) func()
	}
	// Each operation enters the real decision/ownership boundary twice: once to
	// reach the representable maximum exactly and once to overflow it.
	cases := []counterCase{
		{"Attempts", func(s *Stats) *uint64 { return &s.Attempts }, func(t *testing.T, d *Detector, c *testClock) func() {
			return func() { decision, _ := d.Begin(Observation{}); require.Equal(t, RetainAmbiguous, decision) }
		}},
		{"Ambiguous", func(s *Stats) *uint64 { return &s.Ambiguous }, func(t *testing.T, d *Detector, c *testClock) func() {
			return func() { decision, _ := d.Begin(Observation{}); require.Equal(t, RetainAmbiguous, decision) }
		}},
		{"Unsupported", func(s *Stats) *uint64 { return &s.Unsupported }, func(t *testing.T, d *Detector, c *testClock) func() {
			o := observation(c, "source", []byte{1})
			o.LinkType = layers.LinkType(65535)
			return func() { decision, _ := d.Begin(o); require.Equal(t, RetainUnsupported, decision) }
		}},
		{"OutsideWindow", func(s *Stats) *uint64 { return &s.OutsideWindow }, func(t *testing.T, d *Detector, c *testClock) func() {
			o := observation(c, "source", nil)
			o.CapturedAt = o.CapturedAt.Add(-time.Second)
			return func() { decision, _ := d.Begin(o); require.Equal(t, RetainOutsideWindow, decision) }
		}},
		{"Claims", func(s *Stats) *uint64 { return &s.Claims }, func(t *testing.T, d *Detector, c *testClock) func() {
			var n uint16
			return func() {
				n++
				decision, _ := d.Begin(observation(c, "source", udpPacket(t, false, n, rtp(n))))
				require.Equal(t, Accept, decision)
			}
		}},
		{"Commits", func(s *Stats) *uint64 { return &s.Commits }, func(t *testing.T, d *Detector, c *testClock) func() {
			var n uint16
			return func() {
				n++
				decision, claim := d.Begin(observation(c, "source", udpPacket(t, false, n, rtp(n))))
				require.Equal(t, Accept, decision)
				require.True(t, claim.Commit())
				require.False(t, claim.Commit())
			}
		}},
		{"Aborts", func(s *Stats) *uint64 { return &s.Aborts }, func(t *testing.T, d *Detector, c *testClock) func() {
			o := observation(c, "source", udpPacket(t, false, 1, rtp(1)))
			return func() {
				decision, claim := d.Begin(o)
				require.Equal(t, Accept, decision)
				require.True(t, claim.Abort())
				require.False(t, claim.Abort())
				require.Zero(t, d.Stats().Bytes)
			}
		}},
		{"Repeats", func(s *Stats) *uint64 { return &s.Repeats }, func(t *testing.T, d *Detector, c *testClock) func() {
			o := observation(c, "source", udpPacket(t, false, 1, rtp(1)))
			_, claim := d.Begin(o)
			require.True(t, claim.Commit())
			return func() { decision, _ := d.Begin(o); require.Equal(t, RetainRepeat, decision) }
		}},
		{"InFlight", func(s *Stats) *uint64 { return &s.InFlight }, func(t *testing.T, d *Detector, c *testClock) func() {
			o := observation(c, "source", udpPacket(t, false, 1, rtp(1)))
			_, claim := d.Begin(o)
			o.Source = "alternate"
			return func() {
				decision, wait := d.Begin(o)
				require.Equal(t, InFlight, decision)
				require.Equal(t, claim.Done(), wait.Done())
				require.False(t, wait.Commit())
				require.False(t, wait.Abort())
			}
		}},
		{"Duplicates", func(s *Stats) *uint64 { return &s.Duplicates }, func(t *testing.T, d *Detector, c *testClock) func() {
			o := observation(c, "source", udpPacket(t, false, 1, rtp(1)))
			_, claim := d.Begin(o)
			require.True(t, claim.Commit())
			var n byte
			return func() {
				n++
				o.Source = string([]byte{'a', n})
				decision, _ := d.Begin(o)
				require.Equal(t, Duplicate, decision)
			}
		}},
		{"Capacity", func(s *Stats) *uint64 { return &s.Capacity }, func(t *testing.T, d *Detector, c *testClock) func() {
			d.config.MaxEntries = 1
			o := observation(c, "source", udpPacket(t, false, 1, rtp(1)))
			_, claim := d.Begin(o)
			require.True(t, claim.Commit())
			o.Packet = udpPacket(t, false, 2, rtp(2))
			before := d.Stats()
			return func() {
				decision, _ := d.Begin(o)
				require.Equal(t, RetainCapacity, decision)
				after := d.Stats()
				require.Equal(t, before.Entries, after.Entries)
				require.Equal(t, before.Contributors, after.Contributors)
				require.Equal(t, before.Bytes, after.Bytes)
			}
		}},
	}
	for _, pending := range []bool{false, true} {
		name := "Expired"
		field := func(s *Stats) *uint64 { return &s.Expired }
		if pending {
			name = "ExpiredPending"
			field = func(s *Stats) *uint64 { return &s.ExpiredPending }
		}
		cases = append(cases, counterCase{name, field, func(t *testing.T, d *Detector, c *testClock) func() {
			return func() {
				o := observation(c, "source", udpPacket(t, false, 1, rtp(1)))
				decision, claim := d.Begin(o)
				require.Equal(t, Accept, decision)
				if !pending {
					require.True(t, claim.Commit())
				}
				c.Advance(time.Second)
				d.Sweep()
				require.Zero(t, d.Stats().Entries)
				require.Zero(t, d.Stats().Contributors)
				require.Zero(t, d.Stats().Bytes)
				require.False(t, claim.Commit())
				select {
				case <-claim.Done():
				default:
					t.Fatal("expiry must close ownership completion")
				}
			}
		}})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, c := setup(t, 16, 16000)
			run := tc.prepare(t, d, c)
			epoch := d.Stats().CounterEpoch
			require.NotZero(t, epoch)
			*tc.field(&d.stats) = math.MaxUint64 - 1
			run()
			s := d.Stats()
			require.Equal(t, uint64(math.MaxUint64), *tc.field(&s))
			require.False(t, s.CountersSaturated, "reaching exact max is not overflow")
			run()
			s = d.Stats()
			require.Equal(t, uint64(math.MaxUint64), *tc.field(&s))
			require.True(t, s.CountersSaturated)
			d.Sweep()
			require.Equal(t, epoch, d.Stats().CounterEpoch)
			require.True(t, d.Stats().CountersSaturated)
			other, _ := setup(t, 16, 16000)
			require.NotEqual(t, epoch, other.Stats().CounterEpoch)
			require.False(t, other.Stats().CountersSaturated)
		})
	}
}

func TestStatsCannotExpirePendingOwnership(t *testing.T) {
	for _, boundary := range []string{"sweep", "begin", "commit"} {
		t.Run(boundary, func(t *testing.T) {
			d, c := setup(t, 1, 16000)
			o := observation(c, "source", udpPacket(t, false, 1, rtp(1)))
			_, claim := d.Begin(o)
			other := o
			other.Source = "alternate"
			decision, wait := d.Begin(other)
			require.Equal(t, InFlight, decision)
			before := d.Stats()
			c.Advance(time.Second)
			var wg sync.WaitGroup
			for range 8 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range 100 {
						if got := d.Stats(); got != before {
							t.Errorf("snapshot changed pending ownership: %+v", got)
							return
						}
					}
				}()
			}
			wg.Wait()
			require.Equal(t, []string{"source"}, claim.Contributors())
			select {
			case <-wait.Done():
				t.Fatal("reading telemetry released a pending claim")
			default:
			}
			detached := d.Stats()
			detached.CounterEpoch = 0
			detached.Entries = 0
			detached.Bytes = 0
			require.Equal(t, before, d.Stats())
			switch boundary {
			case "sweep":
				d.Sweep()
			case "begin":
				decision, _ = d.Begin(o)
				require.Equal(t, RetainOutsideWindow, decision)
			case "commit":
				require.False(t, claim.Commit())
			}
			select {
			case <-wait.Done():
			default:
				t.Fatal("actual expiry must close pending claim")
			}
			after := d.Stats()
			require.Zero(t, after.Entries)
			require.Zero(t, after.Bytes)
			require.Zero(t, after.Contributors)
			require.EqualValues(t, 1, after.Expired)
			require.EqualValues(t, 1, after.ExpiredPending)
			require.Equal(t, before.CounterEpoch, after.CounterEpoch)
			require.False(t, claim.Commit())
			require.False(t, claim.Abort())
		})
	}
}

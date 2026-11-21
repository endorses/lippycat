//go:build li

package delivery

import (
	"errors"
	"math"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func counterOutcome(c *Client, q *destinationQueue, field string) {
	item := &deliveryItem{pduType: PDUTypeX3, data: []byte{1}, queued: time.Unix(100, 0)}
	switch field {
	case "X2Queued":
		c.recordQueued(PDUTypeX2)
	case "X3Queued":
		c.recordQueued(PDUTypeX3)
	case "X2Sent":
		item.pduType = PDUTypeX2
		c.recordSuccess(q, item)
	case "X3Sent":
		c.recordSuccess(q, item)
	case "Retries":
		c.recordRetry(q, errors.New("retry"))
	case "UncertainWrites", "UncertainBytes":
		c.recordUncertain(q, 1)
	case "QueueOverflows", "X2Overflows", "X3Overflows":
		if field == "X2Overflows" {
			item.pduType = PDUTypeX2
		}
		q.enqueue(item)
		q.enqueue(&deliveryItem{pduType: item.pduType, data: []byte{1}})
		q.pop(q.peekBatch(1)[0])
	default:
		if field == "X2Failed" || field == "X2Dropped" {
			item.pduType = PDUTypeX2
		}
		c.recordTerminalDrop(q.did, q, item, "expired")
	}
}
func TestClientCountersEveryOutcomeSaturatesAtExistingBoundary(t *testing.T) {
	for _, queue := range []bool{false, true} {
		fields := []string{"X2Queued", "X3Queued", "X2Sent", "X3Sent", "X2Failed", "X3Failed", "X2Dropped", "X3Dropped", "Retries", "UncertainWrites", "UncertainBytes", "DroppedBytes"}
		if queue {
			fields = []string{"X2Sent", "X3Sent", "Retries", "UncertainWrites", "UncertainBytes", "DroppedBytes", "X3Expired", "QueueOverflows", "X2Overflows", "X3Overflows", "TerminalDrops", "X2Dropped", "X3Dropped"}
		}
		for _, field := range fields {
			t.Run(map[bool]string{false: "client/", true: "queue/"}[queue]+field, func(t *testing.T) {
				c := NewClient(nil, DefaultClientConfig())
				q := newDestinationQueue(uuid.New(), 1)
				target := reflect.ValueOf(&c.stats).Elem()
				if queue {
					target = reflect.ValueOf(&q.stats).Elem()
				}
				target.FieldByName(field).SetUint(math.MaxUint64 - 1)
				epoch := c.Stats().CounterEpoch
				if queue {
					epoch = q.snapshot().CounterEpoch
				}
				for i := 0; i < 2; i++ {
					counterOutcome(c, q, field)
					var got uint64
					var saturated bool
					var current string
					if queue {
						s := q.snapshot()
						got = reflect.ValueOf(s).FieldByName(field).Uint()
						saturated = s.CountersSaturated
						current = s.CounterEpoch
					} else {
						s := c.Stats()
						got = reflect.ValueOf(s).FieldByName(field).Uint()
						saturated = s.CountersSaturated
						current = s.CounterEpoch
					}
					require.Equal(t, uint64(math.MaxUint64), got)
					require.Equal(t, i == 1, saturated)
					require.Equal(t, epoch, current)
				}
			})
		}
	}
}

func TestClientCountersTerminalTupleMapsAndOnceOnlyCustody(t *testing.T) {
	c := NewClient(nil, DefaultClientConfig())
	q := newDestinationQueue(uuid.New(), 2)
	c.stats.X3Dropped = math.MaxUint64 - 1
	c.stats.X3Failed = math.MaxUint64 - 1
	c.stats.DroppedBytes = math.MaxUint64 - 1
	c.outcomes["expired"] = math.MaxUint64 - 1
	c.outcomeBytes["expired"] = math.MaxUint64 - 1
	q.stats.TerminalDrops = math.MaxUint64 - 1
	q.stats.DroppedBytes = math.MaxUint64 - 1
	q.stats.X3Dropped = math.MaxUint64 - 1
	q.stats.X3Expired = math.MaxUint64 - 1
	q.stats.DroppedByReason["expired"] = math.MaxUint64 - 1
	q.stats.DroppedBytesByReason["expired"] = math.MaxUint64 - 1
	for i := 0; i < 2; i++ {
		item := &deliveryItem{pduType: PDUTypeX3, data: []byte{1}, queued: time.Unix(100, 0)}
		c.attachPayload(item)
		require.EqualValues(t, 1, c.Stats().PhysicalQueueBytes)
		c.recordTerminalDrop(q.did, q, item, "expired")
		c.recordTerminalDrop(q.did, q, item, "expired")
		s := c.Stats()
		qs := q.snapshot()
		require.Zero(t, s.PhysicalQueueBytes)
		require.Equal(t, i == 1, s.CountersSaturated)
		require.Equal(t, i == 1, qs.CountersSaturated)
		for _, v := range []uint64{s.X3Dropped, s.X3Failed, s.DroppedBytes, s.DroppedByReason["expired"], s.DroppedBytesByReason["expired"], qs.TerminalDrops, qs.DroppedBytes, qs.X3Expired, qs.DroppedByReason["expired"], qs.DroppedBytesByReason["expired"]} {
			require.Equal(t, uint64(math.MaxUint64), v)
		}
		require.Equal(t, time.Unix(100, 0), s.FirstDroppedAt)
		s.DroppedByReason["expired"] = 0
		qs.DroppedByReason["expired"] = 0
		require.Equal(t, uint64(math.MaxUint64), c.Stats().DroppedByReason["expired"])
		require.Equal(t, uint64(math.MaxUint64), q.snapshot().DroppedByReason["expired"])
	}
}

func TestClientCountersActualFanoutQueueUnitsAndLifetime(t *testing.T) {
	m, err := NewManager(testConfigWithCerts(t))
	require.NoError(t, err)
	defer m.Stop()
	cfg := DefaultClientConfig()
	cfg.QueueSize = 1
	c := NewClient(m, cfg)
	dids := []uuid.UUID{uuid.New(), uuid.New()}
	for _, did := range dids {
		require.NoError(t, m.AddDestination(&li.Destination{DID: did, Address: "127.0.0.1", Port: 1}))
	}
	require.NoError(t, c.SendX3(uuid.New(), dids, []byte{1}))
	require.EqualValues(t, 1, c.Stats().X3Queued, "successful call is one even with two copies")
	require.EqualValues(t, 2, c.Stats().QueueDepth)
	require.EqualValues(t, 1, c.Stats().PhysicalQueueBytes)
	old := c.queues[dids[0]]
	oldEpoch := old.snapshot().CounterEpoch
	clientEpoch := c.Stats().CounterEpoch
	require.NotEqual(t, oldEpoch, c.queues[dids[1]].snapshot().CounterEpoch)
	require.NoError(t, c.SendX3(uuid.New(), dids, []byte{2}))
	require.EqualValues(t, 2, c.Stats().X3Queued)
	require.EqualValues(t, 2, c.Stats().X3Dropped)
	require.EqualValues(t, 1, old.snapshot().QueueOverflows)
	// Claimed head refusal does not become an eviction diagnostic.
	require.NotNil(t, old.claim(PDUTypeX3))
	_, ok := old.enqueue(&deliveryItem{pduType: PDUTypeX3, data: []byte{3}})
	require.False(t, ok)
	require.EqualValues(t, 1, old.snapshot().QueueOverflows)
	old.mu.Lock()
	old.items[1].Front().Value.(*deliveryItem).claimed = false
	old.mu.Unlock()
	c.RemoveDestination(dids[0])
	fresh := c.getOrCreateQueue(dids[0])
	require.NotEqual(t, oldEpoch, fresh.snapshot().CounterEpoch)
	c.recordRetry(old, errors.New("late old owner"))
	require.EqualValues(t, 1, old.snapshot().Retries)
	require.Zero(t, fresh.snapshot().Retries)
	require.Equal(t, clientEpoch, c.Stats().CounterEpoch)
	c.Stop()
	require.Equal(t, clientEpoch, c.Stats().CounterEpoch)
	require.Equal(t, oldEpoch, old.snapshot().CounterEpoch)
	require.Zero(t, c.Stats().QueueDepth)
	require.Zero(t, c.Stats().QueueBytes)
	require.Zero(t, c.Stats().PhysicalQueueBytes)
	require.Empty(t, (&Client{}).Stats().CounterEpoch)
	require.Empty(t, (*Client)(nil).Stats().CounterEpoch)
	require.Empty(t, (&destinationQueue{}).snapshot().CounterEpoch)
	require.NotEqual(t, clientEpoch, NewClient(nil, DefaultClientConfig()).Stats().CounterEpoch)
}

func TestClientCountersConcurrentSnapshotsAndIndependentOwners(t *testing.T) {
	c := NewClient(nil, DefaultClientConfig())
	other := NewClient(nil, DefaultClientConfig())
	q := newDestinationQueue(uuid.New(), 1)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 100 {
				c.recordTerminalDrop(q.did, q, &deliveryItem{pduType: PDUTypeX3, data: []byte{1}}, "expired")
				s := c.Stats()
				if s.X3Dropped != s.X3Failed || s.X3Dropped != s.DroppedByReason["expired"] || s.DroppedBytes != s.X3Dropped {
					t.Error("incoherent terminal tuple")
				}
			}
		})
	}
	wg.Wait()
	require.EqualValues(t, 400, c.Stats().X3Dropped)
	require.EqualValues(t, 400, q.snapshot().TerminalDrops)
	require.Zero(t, other.Stats().X3Dropped)
	require.False(t, c.Stats().CountersSaturated)
	c.outcomesMu.Lock()
	c.addCounterLocked(&c.stats.X3Dropped, 0)
	c.outcomesMu.Unlock()
	require.EqualValues(t, 400, c.Stats().X3Dropped)
	require.NotEqual(t, c.Stats().CounterEpoch, other.Stats().CounterEpoch)
}

func TestClientCountersReasonMapsAndZeroByteOutcomes(t *testing.T) {
	for _, queue := range []bool{false, true} {
		for _, bytes := range []bool{false, true} {
			c := NewClient(nil, DefaultClientConfig())
			q := newDestinationQueue(uuid.New(), 1)
			target := c.outcomes
			if bytes {
				target = c.outcomeBytes
			}
			if queue {
				target = q.stats.DroppedByReason
				if bytes {
					target = q.stats.DroppedBytesByReason
				}
			}
			target["expired"] = math.MaxUint64 - 1
			for i := 0; i < 2; i++ {
				c.recordTerminalDrop(q.did, q, &deliveryItem{pduType: PDUTypeX3, data: []byte{1}}, "expired")
				require.Equal(t, uint64(math.MaxUint64), target["expired"])
				if queue {
					require.Equal(t, i == 1, q.snapshot().CountersSaturated)
					require.False(t, c.Stats().CountersSaturated)
				} else {
					require.Equal(t, i == 1, c.Stats().CountersSaturated)
					require.False(t, q.snapshot().CountersSaturated)
				}
			}
		}
	}
	c := NewClient(nil, DefaultClientConfig())
	q := newDestinationQueue(uuid.New(), 1)
	c.stats.UncertainBytes = math.MaxUint64
	q.stats.UncertainBytes = math.MaxUint64
	c.recordUncertain(q, 0)
	require.False(t, c.Stats().CountersSaturated)
	require.False(t, q.snapshot().CountersSaturated)
	require.Equal(t, uint64(math.MaxUint64), c.Stats().UncertainBytes)
}

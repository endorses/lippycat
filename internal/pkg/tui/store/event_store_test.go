//go:build tui || all

package store

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testEvent(id, source string, kind events.Kind) events.Event {
	env := events.Envelope{Timestamp: time.Unix(1, 0), EventID: id, ProducerSessionID: "session", EventSequence: 1, NodeID: "node", Provenance: events.SourceProvenance{CaptureSource: source}}
	switch kind {
	case events.KindDNS:
		return events.NewDNSEvent(env)
	case events.KindHTTP:
		return events.NewHTTPEvent(env)
	case events.KindFileContent:
		return events.NewFileContentEvent(env)
	default:
		return events.NewConnEvent(env)
	}
}

func TestEventStoreResizePreservesNewestArrivals(t *testing.T) {
	for _, tc := range []struct {
		name     string
		capacity int
		size     int
	}{
		{name: "grow wrapped", capacity: 3, size: 6},
		{name: "shrink wrapped", capacity: 3, size: 2},
		{name: "grow partial", capacity: 6, size: 8},
		{name: "shrink partial", capacity: 6, size: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := NewEventStore(tc.capacity)
			for _, id := range []string{"one", "two", "three", "four", "five"} {
				store.AddEvent(testEvent(id, "a", events.KindDNS))
			}
			require.True(t, store.SelectByID("four"))
			before := store.GetNewEvents(EventCursor{})
			stats := store.Stats()
			retained := min(len(before.Items), tc.size)

			store.ResizeBuffer(tc.size)

			after := store.GetNewEvents(before.Cursor)
			require.True(t, after.FullRefresh)
			assert.Equal(t, before.Items[len(before.Items)-retained:], after.Items)
			assert.Equal(t, before.Cursor.ArrivalSequence, after.Cursor.ArrivalSequence)
			assert.Equal(t, "four", after.SelectedID)
			stats.Evicted += uint64(len(before.Items) - retained)
			stats.Retained = uint64(retained)
			assert.Equal(t, stats, store.Stats())

			store.AddEvent(testEvent("six", "a", events.KindDNS))
			delta := store.GetNewEvents(after.Cursor)
			assert.False(t, delta.FullRefresh)
			require.Len(t, delta.Items, 1)
			assert.Equal(t, "six", delta.Items[0].Event.Envelope().EventID)
			assert.Equal(t, uint64(6), delta.Items[0].ArrivalSequence)
			assert.Equal(t, min(retained+1, tc.size), len(store.Events()))
			if retained == tc.size {
				assert.Equal(t, 1, delta.Trimmed)
				assert.Equal(t, "five", delta.SelectedID)
			} else {
				assert.Zero(t, delta.Trimmed)
				assert.Equal(t, "four", delta.SelectedID)
			}
		})
	}
}

func TestEventStoreResizePreservesFiltersAndInspection(t *testing.T) {
	store := NewEventStore(5)
	store.AddBatch([]events.Event{
		testEvent("one", "a", events.KindDNS),
		testEvent("two", "a", events.KindDNS),
		testEvent("three", "b", events.KindDNS),
		testEvent("four", "a", events.KindHTTP),
		testEvent("five", "a", events.KindDNS),
	})
	store.SetKindFilter([]events.Kind{events.KindDNS})
	store.SetSourceFilter([]string{"a"})
	require.NoError(t, store.AddUserFilter("kind:dns"))
	store.SetInspecting(true, "one")
	store.SetPaused(true)
	store.AddEvent(testEvent("paused", "a", events.KindDNS))
	store.RecordTransportLoss("subscriber_overflow", 3)
	before := store.GetNewEvents(EventCursor{})

	store.ResizeBuffer(4)

	after := store.GetNewEvents(before.Cursor)
	require.True(t, after.FullRefresh)
	require.Len(t, after.Items, 2)
	assert.Equal(t, "two", after.Items[0].Event.Envelope().EventID)
	assert.Equal(t, "five", after.Items[1].Event.Envelope().EventID)
	assert.Equal(t, "two", after.SelectedID, "evicted inspected selection moves to oldest visible arrival")
	assert.Equal(t, []string{"kind:dns"}, store.UserFilterDescriptions())
	assert.True(t, store.Paused())
	assert.Equal(t, EventStoreStats{
		Arrived: 6, Retained: 4, Evicted: 1, Paused: 1, TransportLost: 3,
		TransportLossByKind: map[string]uint64{"subscriber_overflow": 3},
	}, store.Stats())
	store.SetInspecting(false, "")
	assert.Equal(t, "five", store.SelectedID(), "inspection still restores following after resize")
	store.SetPaused(false)
	store.AddEvent(testEvent("six", "a", events.KindDNS))
	assert.Equal(t, "six", store.SelectedID())
}

func TestEventStoreResizeEmptyInvalidAndUnchangedCapacity(t *testing.T) {
	store := NewEventStore(3)
	before := store.GetNewEvents(EventCursor{})
	store.ResizeBuffer(3)
	assert.False(t, store.GetNewEvents(before.Cursor).FullRefresh)
	store.ResizeBuffer(0)
	after := store.GetNewEvents(before.Cursor)
	assert.True(t, after.FullRefresh)
	assert.Empty(t, after.Items)
	assert.Empty(t, after.SelectedID)
	store.AddBatch([]events.Event{testEvent("one", "a", events.KindDNS), testEvent("two", "a", events.KindDNS)})
	require.Len(t, store.Events(), 1)
	assert.Equal(t, "two", store.SelectedID())
	assert.Equal(t, uint64(1), store.Stats().Evicted)
	before = store.GetNewEvents(EventCursor{})
	store.ResizeBuffer(-1)
	assert.False(t, store.GetNewEvents(before.Cursor).FullRefresh, "invalid sizes clamp to the existing capacity of one")
}

func TestEventStoreSelectionSurvivesAppendAndEviction(t *testing.T) {
	store := NewEventStore(2)
	require.True(t, store.AddEvent(testEvent("one", "a", events.KindDNS)))
	require.True(t, store.AddEvent(testEvent("two", "a", events.KindHTTP)))
	require.True(t, store.SelectByID("two"))
	require.True(t, store.AddEvent(testEvent("three", "b", events.KindConn)))
	assert.Equal(t, "two", store.SelectedID())
	items := store.Events()
	require.Len(t, items, 2)
	assert.Equal(t, uint64(2), items[0].ArrivalSequence)
	assert.Equal(t, uint64(3), items[1].ArrivalSequence)
	assert.Equal(t, uint64(1), store.Stats().Evicted)

	require.True(t, store.AddEvent(testEvent("four", "b", events.KindConn)))
	assert.Equal(t, "three", store.SelectedID(), "evicted selection moves to the closest retained arrival")
}

func TestEventStoreFollowsLatestUntilUserNavigatesAway(t *testing.T) {
	store := NewEventStore(10)
	store.AddBatch([]events.Event{
		testEvent("one", "a", events.KindDNS),
		testEvent("two", "a", events.KindDNS),
	})
	assert.Equal(t, "two", store.SelectedID())

	store.AddEvent(testEvent("three", "a", events.KindDNS))
	assert.Equal(t, "three", store.SelectedID())

	store.SelectPrevious()
	assert.Equal(t, "two", store.SelectedID())
	store.AddEvent(testEvent("four", "a", events.KindDNS))
	assert.Equal(t, "two", store.SelectedID())

	store.SelectLast()
	store.AddEvent(testEvent("five", "a", events.KindDNS))
	assert.Equal(t, "five", store.SelectedID())
}

func TestEventStorePauseResetFiltersAndLoss(t *testing.T) {
	store := NewEventStore(4)
	store.SetPaused(true)
	assert.False(t, store.AddEvent(testEvent("paused", "a", events.KindDNS)))
	store.SetPaused(false)
	store.AddBatch([]events.Event{testEvent("dns", "a", events.KindDNS), testEvent("http", "b", events.KindHTTP)})
	assert.False(t, store.AddEvent(testEvent("content", "a", events.KindFileContent)))

	store.SetKindFilter([]events.Kind{events.KindHTTP})
	require.Len(t, store.Events(), 1)
	assert.Equal(t, "http", store.SelectedID())
	store.SetSourceFilter([]string{"a"})
	assert.Empty(t, store.Events())
	assert.Empty(t, store.SelectedID())

	store.RecordTransportLoss("subscriber_overflow", 3)
	stats := store.Stats()
	assert.Equal(t, uint64(3), stats.TransportLost)
	assert.Equal(t, uint64(1), stats.Paused)
	assert.Equal(t, uint64(3), stats.Arrived)
	assert.Equal(t, uint64(3), stats.TransportLossByKind["subscriber_overflow"])

	store.Reset()
	assert.Equal(t, EventStoreStats{TransportLossByKind: map[string]uint64{}}, store.Stats())
}

func TestEventStoreKindAndSourceProjections(t *testing.T) {
	store := NewEventStore(4)
	store.AddBatch([]events.Event{testEvent("one", "pcap", events.KindDNS), testEvent("two", "pcap", events.KindDNS), testEvent("three", "eth0", events.KindConn)})
	assert.Equal(t, uint64(2), store.CountByKind()[events.KindDNS])
	assert.Equal(t, uint64(2), store.CountBySource()["pcap"])
}

func TestEventStoreUserFiltersStackReprojectAndPreserveSelection(t *testing.T) {
	store := NewEventStore(4)
	store.AddBatch([]events.Event{testEvent("one", "pcap", events.KindDNS), testEvent("two", "eth0", events.KindHTTP), testEvent("three", "pcap", events.KindHTTP)})
	require.NoError(t, store.AddUserFilter("kind:http"))
	require.Len(t, store.Events(), 2)
	require.True(t, store.SelectByID("two"))
	require.NoError(t, store.AddUserFilter("source:pcap"))
	require.Len(t, store.Events(), 1)
	assert.Equal(t, "three", store.SelectedID())
	assert.Equal(t, uint64(3), store.Stats().Retained)
	assert.Equal(t, 2, store.UserFilterCount())

	require.Error(t, store.AddUserFilter("unknown:value"))
	assert.Equal(t, 2, store.UserFilterCount(), "invalid filters must not change the projection")
	require.True(t, store.RemoveLastUserFilter())
	require.Len(t, store.Events(), 2)
	store.ClearUserFilters()
	require.Len(t, store.Events(), 3)
}

func TestEventStoreProtocolScopeIntersectsUserFiltersAndNewArrivals(t *testing.T) {
	store := NewEventStore(4)
	store.SetKindFilter([]events.Kind{events.KindHTTP})
	require.NoError(t, store.AddUserFilter("source:pcap"))
	store.AddBatch([]events.Event{testEvent("dns", "pcap", events.KindDNS), testEvent("http-a", "eth0", events.KindHTTP), testEvent("http-b", "pcap", events.KindHTTP)})
	require.Len(t, store.Events(), 1)
	assert.Equal(t, "http-b", store.Events()[0].Event.Envelope().EventID)
}

func TestEventStorePreservesArrivalOrderAndExactEvictionAccounting(t *testing.T) {
	store := NewEventStore(3)
	batch := []events.Event{
		testEvent("one", "pcap", events.KindDNS),
		testEvent("two", "pcap", events.KindHTTP),
		testEvent("three", "eth0", events.KindConn),
		testEvent("four", "eth0", events.KindDNS),
		testEvent("five", "pcap", events.KindHTTP),
	}

	assert.Equal(t, len(batch), store.AddBatch(batch))
	items := store.Events()
	require.Len(t, items, 3)
	for i, want := range []string{"three", "four", "five"} {
		assert.Equal(t, want, items[i].Event.Envelope().EventID)
		assert.Equal(t, uint64(i+3), items[i].ArrivalSequence)
	}
	assert.Equal(t, EventStoreStats{
		Arrived:             5,
		Retained:            3,
		Evicted:             2,
		TransportLossByKind: map[string]uint64{},
	}, store.Stats())
}

func TestEventStoreRejectsUnsupportedEventsWithoutChangingRetention(t *testing.T) {
	store := NewEventStore(2)

	assert.Equal(t, 1, store.AddBatch([]events.Event{
		nil,
		testEvent("content", "pcap", events.KindFileContent),
		testEvent("dns", "pcap", events.KindDNS),
	}))

	items := store.Events()
	require.Len(t, items, 1)
	assert.Equal(t, "dns", items[0].Event.Envelope().EventID)
	assert.Equal(t, uint64(1), items[0].ArrivalSequence)
	assert.Equal(t, uint64(1), store.Stats().Arrived)
}

func TestEventStoreInspectionRestoresFollowingPreference(t *testing.T) {
	for _, following := range []bool{true, false} {
		t.Run(map[bool]string{true: "following", false: "manual"}[following], func(t *testing.T) {
			store := NewEventStore(4)
			store.AddBatch([]events.Event{testEvent("one", "a", events.KindDNS), testEvent("two", "a", events.KindDNS)})
			if !following {
				require.True(t, store.SelectByID("two"))
			}
			// The displayed event can lag behind the most recently ingested one.
			require.True(t, store.SetInspecting(true, "one"))
			require.Equal(t, "one", store.SelectedID())
			store.AddEvent(testEvent("three", "a", events.KindDNS))
			require.Equal(t, "one", store.SelectedID())
			require.False(t, store.SetInspecting(true, "two"))
			require.Equal(t, following, store.SetInspecting(false, ""))
			store.AddEvent(testEvent("four", "a", events.KindDNS))
			if following {
				require.Equal(t, "four", store.SelectedID())
			} else {
				require.Equal(t, "one", store.SelectedID())
			}
		})
	}
}

func TestEventStoreInspectionRestoresFollowingAfterEviction(t *testing.T) {
	store := NewEventStore(2)
	store.AddEvent(testEvent("one", "a", events.KindDNS))
	store.SetInspecting(true, "one")
	store.AddBatch([]events.Event{testEvent("two", "a", events.KindDNS), testEvent("three", "a", events.KindDNS)})
	require.Equal(t, "two", store.SelectedID())
	require.True(t, store.SetInspecting(false, ""))
	require.Equal(t, "three", store.SelectedID())
}

func TestRetainedTLSObservationCountsDoNotRecountDuplicateIDs(t *testing.T) {
	store := NewEventStore(3)
	first := events.NewTLSEvent(events.Envelope{EventID: "first"})
	first.ClientHelloCount, first.ECHOfferedCount = 2, 1
	unknown := events.NewTLSEvent(events.Envelope{EventID: "legacy"})
	store.AddBatch([]events.Event{first, first, unknown})
	stats := store.TLSObservations()
	require.Equal(t, uint64(2), stats.Rows)
	require.Equal(t, uint64(2), stats.ClientHellos)
	require.Equal(t, uint64(1), stats.ECHOffered)
	require.Equal(t, uint64(1), stats.Unavailable)
	store.AddBatch([]events.Event{unknown, unknown})
	stats = store.TLSObservations()
	require.Zero(t, stats.ClientHellos, "retained scope loses evidence when the last copy is evicted")
	require.Equal(t, uint64(1), stats.Unavailable)
	store.Reset()
	require.Zero(t, store.TLSObservations().Rows)
}

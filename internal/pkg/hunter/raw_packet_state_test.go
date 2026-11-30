//go:build hunter || all

package hunter

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRawPacketStatusReportsNoSpoolOwnerExplicitly(t *testing.T) {
	h := &Hunter{filterManager: filtering.New("edge", nil, nil)}
	got := h.rawPacketStatus()
	require.NotNil(t, got.SpoolStateReported)
	require.False(t, *got.SpoolStateReported)
	require.Equal(t, string(packetspool.OldestAgeUnavailable), got.OldestAgeState)
	require.Zero(t, got.OldestAgeNs)
	require.False(t, got.Closed)
	require.Nil(t, got.Delivery)
	require.Nil(t, got.SpoolLosses)
}

func TestRawPacketStatusPreservesRetainedStateWithoutExpiring(t *testing.T) {
	now := time.Unix(1700000000, 0)
	cfg := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private, MaxRecords: 1, MaxAge: time.Hour, Policy: packetspool.DropNew, Clock: func() time.Time { return now }}
	require.NoError(t, packetspool.Initialize(cfg))
	spool, err := packetspool.Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	h := &Hunter{packetSpool: spool, filterManager: filtering.New("edge", nil, nil)}
	empty := h.rawPacketStatus()
	require.Nil(t, empty.Delivery, "legacy embedding without counter owner stays unavailable")
	require.Equal(t, proto.Bool(true), empty.SpoolStateReported)
	require.Equal(t, string(packetspool.OldestAgeEmpty), empty.OldestAgeState)
	require.Zero(t, empty.OldestAgeNs)
	require.NotNil(t, empty.SpoolLosses)
	require.EqualValues(t, 1, empty.SpoolLosses.Version)
	require.NotEmpty(t, empty.SpoolLosses.CounterEpoch)
	for range 4 {
		_, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}}, {Data: []byte{2}}}})
		require.NoError(t, err)
	}
	now = now.Add(2 * time.Hour) // Diagnostic reads must not perform expiry work.
	for range 3 {
		got := h.rawPacketStatus()
		require.Equal(t, proto.Bool(true), got.SpoolStateReported)
		require.Equal(t, string(packetspool.OldestAgeKnown), got.OldestAgeState)
		require.GreaterOrEqual(t, got.OldestAgeNs, int64(0))
		require.Equal(t, uint64(1), got.QueuedRecords)
		require.Equal(t, uint64(4), got.LastSequence)
		require.Equal(t, uint64(1), got.PendingLossRanges, "three dropped sequences are one contiguous range")
		require.Equal(t, uint64(3), got.Dropped)
		require.True(t, proto.Equal(&management.RawPacketSpoolLossCounters{
			Version: 1, CounterEpoch: empty.SpoolLosses.CounterEpoch, ExhaustedPacketProducts: 6,
		}, got.SpoolLosses))
		require.Zero(t, got.AckedSequence)
		require.False(t, got.DurabilityUncertain)
		require.False(t, got.CleanupFault)
		require.False(t, got.Closed)
	}
	require.Equal(t, 1, spool.Status().PendingRecords, "sampling must not mutate retained expiry state")
	require.NoError(t, spool.Close())
	closed := h.rawPacketStatus()
	require.Equal(t, proto.Bool(true), closed.SpoolStateReported)
	require.True(t, closed.Closed)
	require.Equal(t, uint64(4), closed.LastSequence)
}

func TestRawPacketStatusRestoredAgeUnknownSurvivesWire(t *testing.T) {
	cfg := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(cfg))
	spool, err := packetspool.Open(cfg)
	require.NoError(t, err)
	_, err = spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("retained")}}})
	require.NoError(t, err)
	require.NoError(t, spool.Close())
	spool, err = packetspool.Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	h := &Hunter{packetSpool: spool, filterManager: filtering.New("edge", nil, nil)}
	got := h.rawPacketStatus()
	require.Equal(t, string(packetspool.OldestAgeRestoredUnknown), got.OldestAgeState)
	require.Zero(t, got.OldestAgeNs, "serialized wall age is not restored elapsed timing evidence")
	require.Equal(t, uint64(1), got.LastSequence)
	wire, err := proto.Marshal(got)
	require.NoError(t, err)
	var decoded management.RawPacketStatus
	require.NoError(t, proto.Unmarshal(wire, &decoded))
	require.True(t, proto.Equal(got, &decoded))
	*decoded.SpoolStateReported = false
	require.True(t, *got.SpoolStateReported, "wire snapshot must own optional presence storage")
}

func TestRawPacketDeliveryCounterOwnerSnapshotIsDetached(t *testing.T) {
	spool := finiteCompletionSpool(t, packetspool.DropNew)
	counters, err := packetforwarding.NewDeliveryCounters(spool)
	require.NoError(t, err)
	h := &Hunter{packetSpool: spool, packetDelivery: counters, filterManager: filtering.New("edge", nil, nil)}
	first := h.rawPacketStatus()
	require.NotNil(t, first.Delivery)
	require.Len(t, first.Delivery.Epoch, 32)
	second := h.rawPacketStatus()
	require.True(t, proto.Equal(first, second))
	first.Delivery.Epoch = "mutated"
	first.Delivery.BatchSendAttempts = 999
	first.SpoolLosses.ExhaustedPacketProducts = 42
	third := h.rawPacketStatus()
	require.True(t, proto.Equal(second, third), "diagnostic snapshot must not borrow the counter owner's state")
	replacement, err := packetforwarding.NewDeliveryCounters(spool)
	require.NoError(t, err)
	_, replacementSnapshot := replacement.SnapshotWithSpool()
	require.NotEqual(t, third.Delivery.Epoch, replacementSnapshot.Epoch, "a new object starts a separate process-local counter lifetime")
	require.Equal(t, third.ProducerSessionId, spool.Identity().SessionID, "counter epoch must not replace durable identity")
}

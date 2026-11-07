package eventforwarding

import (
	"context"
	"net/netip"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
)

func TestLossCallbacksCanObserveOwnSnapshotAfterAdmissionLocksRelease(t *testing.T) {
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir(), MaxBytes: 1, Policy: eventspool.DropNew})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	producer, err := events.NewLiveProducer("node")
	require.NoError(t, err)
	var client *Client
	var notices []lossNotification
	var snapshots []LossSnapshot
	var kindLockReleased []bool
	client, err = New(Config{SourceNodeID: "node", ProducerSessionID: producer.SessionID(), OnLoss: func(kind eventsv1.LossKind, count uint64) {
		notices = append(notices, lossNotification{kind: kind, count: count})
		snapshots = append(snapshots, client.LossMetadataSnapshot())
		unlocked := client.kindsMu.TryLock()
		kindLockReleased = append(kindLockReleased, unlocked)
		if unlocked {
			client.kindsMu.Unlock()
		}
	}}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, 1, 1)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() {
		// Unsupported encoding, a dispatcher drop, and spool exhaustion all
		// formerly called OnLoss while the sink admission lock was held.
		if err := sink.HandleEvent(context.Background(), producer.Assign(events.NewFileContentEvent(events.Envelope{}))); err != nil {
			done <- err
			return
		}
		sink.LockDropBoundary()
		sink.HandleDroppedEventLocked(producer.Assign(events.NewDNSEvent(events.Envelope{})), time.Now())
		sink.UnlockDropBoundary()
		dns := events.NewDNSEvent(events.Envelope{Timestamp: time.Unix(100, 0), CaptureScope: events.CaptureScopeFull, Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53}})
		dns.Query, dns.QType, dns.QClass = "example.test", 1, 1
		done <- sink.HandleEvent(context.Background(), producer.Assign(dns))
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("loss callback deadlocked while reading its own metadata snapshot")
	}
	require.Equal(t, []lossNotification{
		{kind: eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT, count: 1},
		{kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, count: 1},
		{kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, count: 1},
	}, notices, "deferring notifications must preserve exact callback order and units")
	require.Equal(t, []bool{true, true, true}, kindLockReleased)
	require.Len(t, snapshots, 3)
	for _, snapshot := range snapshots {
		require.True(t, snapshot.SinkAttached)
		require.Equal(t, "node", snapshot.SourceNodeID)
	}
}

//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func packetMaintenanceSpool(t *testing.T, clock func() time.Time, lossLimit int) (*packetspool.Spool, packetspool.Config) {
	t.Helper()
	cfg := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private, MaxAge: time.Second, MaxRecords: 1, MaxLossRanges: lossLimit, Policy: packetspool.DropNew, Clock: clock}
	require.NoError(t, packetspool.Initialize(cfg))
	spool, err := packetspool.Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	return spool, cfg
}

func TestPacketDestinationMaintenanceExpiresBlockedRestartWithoutConnection(t *testing.T) {
	var now atomic.Int64
	now.Store(time.Unix(100, 0).UnixNano())
	spool, cfg := packetMaintenanceSpool(t, func() time.Time { return time.Unix(0, now.Load()) }, 8)
	_, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("retained")}}})
	require.NoError(t, err)
	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	blocked := spool.Status().DestinationAccess
	id := spool.Identity()
	require.NoError(t, spool.Close())
	reopened, err := packetspool.Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h := &Hunter{ctx: ctx, cancel: cancel, packetSpool: reopened}
	stop := h.startPacketDestinationMaintenance()
	t.Cleanup(stop)
	now.Add(int64(2 * time.Second))
	require.Eventually(t, func() bool { return reopened.Status().PendingRecords == 0 }, 3*time.Second, time.Millisecond)
	stop()
	status := reopened.Status()
	require.Equal(t, id, status.Identity)
	require.Equal(t, blocked, status.DestinationAccess)
	require.EqualValues(t, 1, status.LastSequence)
	require.Zero(t, status.AckedSequence, "expiry is not destination custody")
	require.NoError(t, h.terminalError())
	losses, err := reopened.PendingLosses()
	require.NoError(t, err)
	require.Equal(t, []packetspool.LossRange{{First: 1, Last: 1, Reason: "expired"}}, losses.Ranges)
}

func TestPacketDestinationMaintenanceJoinsBeforeStoreClose(t *testing.T) {
	var hold atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	spool, _ := packetMaintenanceSpool(t, func() time.Time {
		if hold.CompareAndSwap(true, false) {
			close(entered)
			<-release
		}
		return time.Unix(100, 0)
	}, 8)
	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h := &Hunter{ctx: ctx, cancel: cancel, packetSpool: spool}
	hold.Store(true)
	stop := h.startPacketDestinationMaintenance()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		stop()
		t.Fatal("retention worker did not enter its storage observation")
	}
	joined := make(chan struct{})
	go func() { stop(); close(joined) }()
	select {
	case <-joined:
		t.Error("stop returned before the storage worker joined")
	default:
	}
	close(release)
	select {
	case <-joined:
	case <-time.After(3 * time.Second):
		t.Fatal("retention worker did not join")
	}
	require.NoError(t, spool.Close())
	require.NoError(t, h.terminalError())
}

func TestPacketDestinationMaintenanceStopsOnLossCapacityWithoutChangingCustody(t *testing.T) {
	var now atomic.Int64
	now.Store(time.Unix(100, 0).UnixNano())
	spool, _ := packetMaintenanceSpool(t, func() time.Time { return time.Unix(0, now.Load()) }, 1)
	for range 2 {
		_, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("bounded")}}})
		require.NoError(t, err)
	}
	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	before := spool.Status()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h := &Hunter{ctx: ctx, cancel: cancel, packetSpool: spool}
	now.Add(int64(2 * time.Second))
	stop := h.startPacketDestinationMaintenance()
	defer stop()
	select {
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("bounded retention fault did not stop the run")
	}
	stop()
	require.ErrorIs(t, h.terminalError(), packetspool.ErrLossCapacity)
	after := spool.Status()
	require.Equal(t, before.Identity, after.Identity)
	require.Equal(t, before.DestinationAccess, after.DestinationAccess)
	require.Equal(t, before.LastSequence, after.LastSequence)
	require.Equal(t, before.PendingRecords, after.PendingRecords)
	require.Equal(t, before.PendingLosses, after.PendingLosses)
	require.Equal(t, before.AckedSequence, after.AckedSequence)
}

func TestPacketDestinationMaintenanceCleanupClassificationPreservesIndependentFaults(t *testing.T) {
	cleanup := &securestore.CommitError{Outcome: securestore.Committed, Op: "packet spool cleanup", Err: packetspool.ErrCleanup}
	require.True(t, packetDestinationCleanupOnly(errors.Join(cleanup, cleanup)))
	for _, err := range []error{nil, packetspool.ErrCleanup, errors.Join(cleanup, packetspool.ErrUncertain), errors.Join(cleanup, packetspool.ErrLossCapacity), &securestore.CommitError{Outcome: securestore.Uncertain, Op: "packet spool cleanup", Err: packetspool.ErrCleanup}, &securestore.CommitError{Outcome: securestore.Committed, Op: "checkpoint", Err: errors.Join(packetspool.ErrCleanup, packetspool.ErrLossCapacity)}} {
		require.False(t, packetDestinationCleanupOnly(err))
	}
}

package eventforwarding

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
)

// This stream keeps Send and Recv independently owned until cancellation. The
// batch barrier proves the metric is recorded at handoff, not after Send returns.
type deliveryBlockedStream struct {
	entered, release, canceled chan struct{}
	recv                       atomic.Uint32
	sendErr                    error
}

func (s *deliveryBlockedStream) Send(m *eventsv1.EventIngressMessage) error {
	if m.GetOpen() != nil {
		return nil
	}
	close(s.entered)
	<-s.release
	return s.sendErr
}
func (s *deliveryBlockedStream) Recv() (*eventsv1.EventIngressControl, error) {
	if s.recv.Add(1) == 1 {
		return &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}, nil
	}
	<-s.canceled
	return nil, context.Canceled
}

func TestDeliveryAttemptsObserveActualHandoffAndSurviveStreamReplacement(t *testing.T) {
	client, spool, _ := pausedLossFixture(t, 1)
	epoch := client.DeliverySnapshot().CounterEpoch
	require.NotEmpty(t, epoch)
	// Both an event batch and a loss-only carrier are actually passed to Send.
	for pass := uint64(1); pass <= 2; pass++ {
		stream := &fakeStream{controls: make(chan *eventsv1.EventIngressControl, 4)}
		stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		var serveErr error
		go func() { defer close(done); serveErr = client.Serve(ctx, stream, fakeStreamCancel(stream)) }()
		stop := sync.OnceValue(func() error { cancel(); <-done; return serveErr })
		t.Cleanup(func() { stop() })
		require.Eventually(t, func() bool { return len(stream.messages()) == 3 }, time.Second, time.Millisecond)
		require.ErrorIs(t, stop(), context.Canceled)
		snap := client.DeliverySnapshot()
		require.Equal(t, epoch, snap.CounterEpoch)
		require.Equal(t, 2*pass, snap.BatchSendAttempts)
		require.Equal(t, pass, snap.EventProductSendAttempts)
		require.Equal(t, pass-1, snap.RepeatBatchSendAttempts, "only the highest attempted sequence is a known repeat")
		require.Equal(t, pass-1, snap.UnclassifiedBatchSendAttempts, "earlier retained history is deliberately not guessed")
		require.Equal(t, pass-1, snap.UnclassifiedEventProductSendAttempts)
		require.Zero(t, snap.AcknowledgedBatches)
		require.Len(t, spool.Batches(), 2)
	}
	replacement, err := New(client.config, spool)
	require.NoError(t, err)
	require.NotEqual(t, epoch, replacement.DeliverySnapshot().CounterEpoch)
	require.Zero(t, replacement.DeliverySnapshot().BatchSendAttempts)
	// Editing a returned value cannot rewrite the owner.
	snap := client.DeliverySnapshot()
	snap.BatchSendAttempts = 99
	require.EqualValues(t, 4, client.LossMetadataSnapshot().Delivery.BatchSendAttempts)
}

func TestDeliveryAttemptCountPrecedesBlockedFailingSendAndExcludesOpen(t *testing.T) {
	client, spool := newTestClient(t)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	_, err := client.Enqueue(ingressBatch(1))
	require.NoError(t, err)
	stream := &deliveryBlockedStream{entered: make(chan struct{}), release: make(chan struct{}), canceled: make(chan struct{}), sendErr: errors.New("uncertain send")}
	var release, stop sync.Once
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var result error
	go func() {
		defer close(done)
		result = client.Serve(ctx, stream, func() { stop.Do(func() { close(stream.canceled) }) })
	}()
	t.Cleanup(func() { cancel(); release.Do(func() { close(stream.release) }); <-done })
	<-stream.entered
	snap := client.DeliverySnapshot()
	require.EqualValues(t, 1, snap.BatchSendAttempts)
	require.Zero(t, snap.EventProductSendAttempts)
	require.Zero(t, snap.ACKControls)
	require.Len(t, spool.Batches(), 1)
	cancel()
	release.Do(func() { close(stream.release) })
	<-done
	require.ErrorContains(t, result, "uncertain send")
	require.EqualValues(t, 1, client.DeliverySnapshot().BatchSendAttempts)
	require.Len(t, spool.Batches(), 1, "attempt and cancellation do not grant receiver custody")
}

func TestDeliverySendFenceAndInvalidACKDoNotManufactureProgress(t *testing.T) {
	client, spool := newTestClient(t)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	_, err := client.Enqueue(ingressBatch(1))
	require.NoError(t, err)
	before := client.DeliverySnapshot()
	client.config.SendAllowed = func() bool { return false }
	stream := &fakeStream{controls: make(chan *eventsv1.EventIngressControl, 1)}
	require.ErrorIs(t, client.Serve(context.Background(), stream, fakeStreamCancel(stream)), context.Canceled)
	require.Empty(t, stream.messages())
	require.Equal(t, before, client.DeliverySnapshot())
	// Open may succeed but the final batch handoff remains fenced.
	var checks atomic.Uint32
	client.config.SendAllowed = func() bool { return checks.Add(1) == 1 }
	stream = &fakeStream{controls: make(chan *eventsv1.EventIngressControl, 1)}
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}
	require.ErrorIs(t, client.Serve(context.Background(), stream, fakeStreamCancel(stream)), context.Canceled)
	require.Len(t, stream.messages(), 1)
	require.Equal(t, before, client.DeliverySnapshot())
	_, _, _, err = client.handleControl(context.Background(), controlResult{control: &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: 2}}, false, 0)
	require.Error(t, err)
	require.Equal(t, before, client.DeliverySnapshot())
	require.Len(t, spool.Batches(), 1)
}

func TestDeliveryACKCountersUseActualRetirementAndIndependentObservations(t *testing.T) {
	client, spool, _ := pausedLossFixture(t, 2)
	require.NoError(t, spool.MarkOffered(client.config.SourceNodeID, client.ProducerSessionID(), 3))
	ack := func(sequence uint64) {
		t.Helper()
		_, _, _, err := client.handleControl(context.Background(), controlResult{control: &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: sequence}}, false, 3)
		require.NoError(t, err)
	}
	ack(0)
	snap := client.DeliverySnapshot()
	require.EqualValues(t, 1, snap.ACKControls)
	require.EqualValues(t, 1, snap.NonadvancingACKControls)
	require.Zero(t, snap.DuplicateACKControls)
	ack(2)
	snap = client.DeliverySnapshot()
	require.EqualValues(t, 2, snap.AcknowledgedBatches)
	require.EqualValues(t, 2, snap.AcknowledgedEventProducts)
	ack(2)
	snap = client.DeliverySnapshot()
	require.EqualValues(t, 1, snap.DuplicateACKControls)
	require.EqualValues(t, 2, snap.NonadvancingACKControls)
	ack(3)
	snap = client.DeliverySnapshot()
	require.EqualValues(t, 3, snap.AcknowledgedBatches)
	require.EqualValues(t, 2, snap.AcknowledgedEventProducts, "carrier observations are not event products")
	require.Zero(t, snap.BatchSendAttempts, "durable offer history does not invent this process's send attempts")
	require.Empty(t, spool.Batches())
	// Restored same-client metadata does not mean a new client's first ACK is a duplicate.
	next, err := New(client.config, spool)
	require.NoError(t, err)
	require.NoError(t, next.acknowledge(3))
	require.Zero(t, next.DeliverySnapshot().DuplicateACKControls)
	require.EqualValues(t, 1, next.DeliverySnapshot().NonadvancingACKControls)
}

func TestDeliveryACKCommittedCleanupErrorCountsExactlyOnce(t *testing.T) {
	directory := t.TempDir()
	spool, err := eventspool.Open(eventspool.Config{Directory: directory})
	require.NoError(t, err)
	client, err := New(Config{SourceNodeID: "hunter", ProducerSessionID: "session"}, spool)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	_, err = client.Enqueue(ingressBatch(1))
	require.NoError(t, err)
	require.NoError(t, spool.MarkOffered("hunter", "session", 1))
	paths, err := filepath.Glob(filepath.Join(directory, "*.eventbatch"))
	require.NoError(t, err)
	require.Len(t, paths, 1)
	require.NoError(t, os.Remove(paths[0]))
	require.NoError(t, os.Mkdir(paths[0], 0700))
	child := filepath.Join(paths[0], "keep")
	require.NoError(t, os.WriteFile(child, []byte("x"), 0600))
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(paths[0])) })
	require.Error(t, client.acknowledge(1))
	snap := client.LossMetadataSnapshot()
	require.Zero(t, snap.Spool.Status.PendingRecords)
	require.Positive(t, snap.Spool.Status.PhysicalBytes)
	require.EqualValues(t, 1, snap.Delivery.AcknowledgedBatches)
	require.EqualValues(t, 1, snap.Delivery.ACKControls)
	require.Zero(t, snap.Delivery.NonadvancingACKControls)
	require.NoError(t, client.acknowledge(1))
	require.EqualValues(t, 1, client.DeliverySnapshot().AcknowledgedBatches)
	require.EqualValues(t, 1, client.DeliverySnapshot().DuplicateACKControls)
}

func TestIndependentLossReportCountersAreSeparateFromCustodyAndCancellation(t *testing.T) {
	for _, success := range []bool{false, true} {
		t.Run(map[bool]string{false: "canceled", true: "success"}[success], func(t *testing.T) {
			client, spool, _ := pausedLossFixture(t, 1)
			stream := pausedReportStream()
			ctx, cancel := context.WithCancel(context.Background())
			entered := make(chan struct{})
			done := make(chan struct{})
			var serveErr error
			go func() {
				defer close(done)
				serveErr = client.ServeNegotiatedWithLossReporter(ctx, stream, fakeStreamCancel(stream), []eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_NTP}, func() error { return nil }, func(ctx context.Context, _ *eventsv1.ProtocolEventBatch) error {
					close(entered)
					if success {
						return nil
					}
					<-ctx.Done()
					return ctx.Err()
				})
			}()
			stop := sync.OnceValue(func() error { cancel(); <-done; return serveErr })
			t.Cleanup(func() { stop() })
			<-entered
			require.Eventually(t, func() bool {
				snap := client.DeliverySnapshot()
				return snap.IndependentLossReportAttempts == 1 && (!success || snap.IndependentLossReportSuccesses == 1)
			}, time.Second, time.Millisecond)
			require.ErrorIs(t, stop(), context.Canceled)
			snap := client.DeliverySnapshot()
			require.EqualValues(t, 1, snap.IndependentLossReportAttempts)
			if success {
				require.EqualValues(t, 1, snap.IndependentLossReportSuccesses)
			} else {
				require.Zero(t, snap.IndependentLossReportSuccesses)
			}
			require.Zero(t, snap.BatchSendAttempts)
			require.Zero(t, snap.ACKControls)
			require.Zero(t, snap.AcknowledgedBatches)
			require.Len(t, spool.Batches(), 2)
			require.Len(t, stream.messages(), 1)
		})
	}
}

func TestDeliveryCountersAllPopulationsSaturateWithoutInventingEpochs(t *testing.T) {
	require.Empty(t, (*Client)(nil).DeliverySnapshot().CounterEpoch)
	require.Empty(t, (&Client{}).DeliverySnapshot().CounterEpoch)
	typ := reflect.TypeOf(DeliverySnapshot{})
	var fields []string
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type.Kind() == reflect.Uint64 {
			fields = append(fields, f.Name)
		}
	}
	require.Len(t, fields, 13)
	for _, name := range fields {
		t.Run(name, func(t *testing.T) {
			d := newDeliveryCounters()
			value := reflect.ValueOf(&d.snapshot).Elem().FieldByName(name).Addr().Interface().(*uint64)
			d.add(value, math.MaxUint64)
			require.False(t, d.snapshot.CountersSaturated)
			require.Equal(t, uint64(math.MaxUint64), *value)
			d.add(value, 0)
			require.False(t, d.snapshot.CountersSaturated)
			d.add(value, 1)
			require.True(t, d.snapshot.CountersSaturated)
			require.Equal(t, uint64(math.MaxUint64), *value)
			d.add(value, 0)
			require.True(t, d.snapshot.CountersSaturated)
		})
	}
}

func TestDeliveryCoherentSnapshotBarrierUnderConcurrentAttemptsAndACKs(t *testing.T) {
	client, spool := newTestClient(t)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	_, err := client.Enqueue(ingressBatch(1))
	require.NoError(t, err)
	require.NoError(t, spool.MarkOffered("hunter", "session", 1))
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 100 {
			client.delivery.recordAttempt(1, 1)
		}
	}()
	go func() {
		defer wg.Done()
		for range 20 {
			if err := client.acknowledge(1); err != nil {
				t.Errorf("ack: %v", err)
			}
		}
	}()
	for range 100 {
		snap := client.LossMetadataSnapshot()
		require.Equal(t, snap.Delivery.BatchSendAttempts, snap.Delivery.EventProductSendAttempts)
		if snap.Spool.Status.PendingRecords == 0 {
			require.EqualValues(t, 1, snap.Delivery.AcknowledgedBatches)
		}
	}
	wg.Wait()
	snap := client.DeliverySnapshot()
	require.EqualValues(t, 100, snap.BatchSendAttempts)
	require.EqualValues(t, 99, snap.RepeatBatchSendAttempts)
	require.EqualValues(t, 20, snap.ACKControls)
	require.EqualValues(t, 19, snap.DuplicateACKControls)
	require.EqualValues(t, 19, snap.NonadvancingACKControls)
	require.False(t, snap.CountersSaturated)
	// Flow-only controls never become ACK/control counters.
	before := snap
	_, _, _, err = client.handleControl(context.Background(), controlResult{control: &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW, FlowControl: int32(data.FlowControl_FLOW_PAUSE)}}, false, 1)
	require.NoError(t, err)
	require.Equal(t, before, client.DeliverySnapshot())
}

func TestDeliveryRecordingBoundariesKeepExactMaxThenStickyOverflow(t *testing.T) {
	t.Run("wire attempts", func(t *testing.T) {
		d := newDeliveryCounters()
		d.snapshot.BatchSendAttempts = math.MaxUint64 - 1
		d.snapshot.EventProductSendAttempts = math.MaxUint64 - 1
		d.snapshot.RepeatBatchSendAttempts = math.MaxUint64 - 1
		d.snapshot.RepeatEventProductSendAttempts = math.MaxUint64 - 1
		d.highestAttempt, d.hasAttempt = 2, true
		d.recordAttempt(2, 1)
		require.False(t, d.snapshot.CountersSaturated)
		require.Equal(t, uint64(math.MaxUint64), d.snapshot.RepeatEventProductSendAttempts)
		d.recordAttempt(2, 1)
		require.True(t, d.snapshot.CountersSaturated)
		d = newDeliveryCounters()
		d.highestAttempt, d.hasAttempt = 2, true
		// Isolate the lower-history branch with a fresh diagnostic owner.
		d.snapshot.UnclassifiedBatchSendAttempts, d.snapshot.UnclassifiedEventProductSendAttempts = math.MaxUint64-1, math.MaxUint64-1
		d.recordAttempt(1, 1)
		require.False(t, d.snapshot.CountersSaturated)
		d.recordAttempt(1, 1)
		require.True(t, d.snapshot.CountersSaturated)
		require.Equal(t, uint64(math.MaxUint64), d.snapshot.UnclassifiedEventProductSendAttempts)
	})
	t.Run("committed ACKs", func(t *testing.T) {
		client, spool, _ := pausedLossFixture(t, 2)
		require.NoError(t, spool.MarkOffered(client.config.SourceNodeID, client.ProducerSessionID(), 3))
		d := &client.delivery
		d.snapshot.AcknowledgedBatches, d.snapshot.AcknowledgedEventProducts, d.snapshot.ACKControls = math.MaxUint64-1, math.MaxUint64-1, math.MaxUint64-1
		require.NoError(t, client.acknowledge(1))
		require.False(t, client.DeliverySnapshot().CountersSaturated)
		require.Equal(t, uint64(math.MaxUint64), client.DeliverySnapshot().AcknowledgedEventProducts)
		require.NoError(t, client.acknowledge(2))
		require.True(t, client.DeliverySnapshot().CountersSaturated)
		// Capped published counters cannot block a subsequent actual carrier retirement.
		require.NoError(t, client.acknowledge(3))
		require.Empty(t, spool.Batches())
		require.Equal(t, uint64(math.MaxUint64), client.DeliverySnapshot().AcknowledgedBatches)
	})
	t.Run("duplicate nonadvancing ACKs", func(t *testing.T) {
		client, spool := newTestClient(t)
		t.Cleanup(func() { require.NoError(t, spool.Close()) })
		require.NoError(t, client.acknowledge(0))
		client.delivery.snapshot.DuplicateACKControls, client.delivery.snapshot.NonadvancingACKControls = math.MaxUint64-1, math.MaxUint64-1
		require.NoError(t, client.acknowledge(0))
		require.False(t, client.DeliverySnapshot().CountersSaturated)
		require.NoError(t, client.acknowledge(0))
		require.True(t, client.DeliverySnapshot().CountersSaturated)
		require.Equal(t, uint64(math.MaxUint64), client.DeliverySnapshot().DuplicateACKControls)
	})
	t.Run("independent reporter", func(t *testing.T) {
		d := newDeliveryCounters()
		d.snapshot.IndependentLossReportAttempts, d.snapshot.IndependentLossReportSuccesses = math.MaxUint64-1, math.MaxUint64-1
		d.recordLossReport(false)
		d.recordLossReport(true)
		require.False(t, d.snapshot.CountersSaturated)
		d.recordLossReport(false)
		d.recordLossReport(true)
		require.True(t, d.snapshot.CountersSaturated)
		require.Equal(t, uint64(math.MaxUint64), d.snapshot.IndependentLossReportSuccesses)
	})
}

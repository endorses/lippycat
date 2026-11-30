//go:build all

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// Hold a real processor acknowledgment until the sending transport is lost.
// The receiver has already accepted the batch by the time this gate opens.
type heldReplayEventAck struct {
	eventsv1.EventService_StreamEventsClient
	entered chan struct{}
	once    sync.Once
}

func (s *heldReplayEventAck) Recv() (*eventsv1.EventIngressControl, error) {
	control, err := s.EventService_StreamEventsClient.Recv()
	if err != nil || control.Kind != eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK {
		return control, err
	}
	s.once.Do(func() { close(s.entered) })
	<-s.Context().Done()
	return nil, s.Context().Err()
}

func TestFiniteEventReconnectSettlesAcceptedFilePassBeforeRearm(t *testing.T) {
	input := finiteNTPPackets(t)
	times := []time.Time{time.Unix(100, 41).UTC(), time.Unix(90, 17).UTC()}
	path := filepath.Join(t.TempDir(), "two-times.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	write := pcapgo.NewWriterNanos(file)
	require.NoError(t, write.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, info := range input {
		physical := info.Packet.Metadata().CaptureInfo
		physical.Timestamp = times[i]
		require.NoError(t, write.WritePacket(physical, info.Packet.Data()))
	}
	require.NoError(t, file.Close())

	peer := newProtocolSpoolReceiver(t)
	policy := eventconfig.Default()
	passes := uint32(2)
	h, err := New(Config{HunterID: "finite-reconnect", ProcessorAddr: "unused.example:55555", BufferSize: 8,
		OfflineFiles: []string{path}, OfflinePasses: &passes, ForwardMode: "events", EventDeliveryProfile: "memory_only",
		NoFilterPolicy: "allow", EventSpoolDir: t.TempDir(), EventAnalysis: &policy})
	require.NoError(t, err)
	h.ctx, h.cancel = context.WithCancel(t.Context())
	t.Cleanup(func() {
		h.cancel()
		h.captureManager.Stop()
		h.wg.Wait()
		h.eventRuntime.Close()
		require.NoError(t, h.eventDispatcher.Close(context.Background()))
		require.NoError(t, h.eventSpool.Close())
		require.NoError(t, h.Close())
	})
	h.captureManager.SetOriginalRecordHandler(h.statsCollector.IncrementCaptured)
	require.NoError(t, h.prepareFiniteEventPass())
	require.NoError(t, h.initializeEventForwarding())

	ctx, cancel := context.WithTimeout(h.ctx, 5*time.Second)
	defer cancel()
	kinds := []eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_NTP, eventsv1.EventKind_EVENT_KIND_CONN}
	open := func(held chan struct{}) (context.CancelFunc, <-chan error) {
		t.Helper()
		streamCtx, stop := context.WithCancel(ctx)
		stream, err := peer.client.StreamEvents(streamCtx)
		require.NoError(t, err)
		if held != nil {
			stream = &heldReplayEventAck{EventService_StreamEventsClient: stream, entered: held}
		}
		ready := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- h.eventForwarder.ServeNegotiated(streamCtx, stream, stop, kinds, func() error {
				if err := h.eventForwarder.SetAcceptedKinds(kinds); err != nil {
					return err
				}
				close(ready)
				return nil
			})
		}()
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("event setup failed: %v", err)
		case <-ctx.Done():
			t.Fatal("event setup did not settle")
		}
		return stop, done
	}

	held := make(chan struct{})
	stopFirst, firstDone := open(held)
	defer stopFirst()
	require.NoError(t, h.startFiniteCaptureWithAuthority())
	h.wg.Go(h.analyzeEvents)
	first := h.captureManager.Completion()
	firstEpoch := h.captureManager.ActiveCaptureEpoch()
	require.NotEmpty(t, firstEpoch)
	require.NoError(t, first.Wait(ctx))
	select {
	case <-held:
	case <-ctx.Done():
		t.Fatal("processor did not acknowledge the first pass")
	}
	select {
	case <-h.finiteEventPassDone():
	case <-ctx.Done():
		t.Fatal("first event producer did not join")
	}
	target := h.eventSpool.CompletionSnapshot()
	require.Positive(t, target.Status.PendingRecords)
	var retained [][]byte
	for _, batch := range h.eventSpool.Batches() {
		wire, err := (proto.MarshalOptions{Deterministic: true}).Marshal(batch)
		require.NoError(t, err)
		retained = append(retained, wire)
	}
	stopFirst()
	select {
	case err := <-firstDone:
		require.ErrorIs(t, err, context.Canceled)
	case <-ctx.Done():
		t.Fatal("old transport did not join")
	}
	require.Len(t, h.eventSpool.Batches(), len(retained))
	for i, batch := range h.eventSpool.Batches() {
		wire, err := (proto.MarshalOptions{Deterministic: true}).Marshal(batch)
		require.NoError(t, err)
		require.Equal(t, retained[i], wire)
	}
	blocked, stopWait := context.WithTimeout(ctx, 15*time.Millisecond)
	err = h.completeFiniteEventOutput(blocked)
	stopWait()
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, first.Done(), h.captureManager.Completion().Done())
	require.Equal(t, firstEpoch, h.captureManager.ActiveCaptureEpoch())
	require.EqualValues(t, len(input), h.statsCollector.GetCaptured())

	stopSecond, secondDone := open(nil)
	defer func() {
		stopSecond()
		select {
		case err := <-secondDone:
			require.ErrorIs(t, err, context.Canceled)
		case <-t.Context().Done():
		case <-time.After(time.Second):
			t.Error("replacement transport did not join")
		}
	}()
	sourceErr, outputErr := h.settleFiniteCapturePass(ctx, first)
	require.NoError(t, sourceErr)
	require.NoError(t, outputErr)
	require.NoError(t, h.advanceFiniteCapturePass(ctx, first))
	second := h.captureManager.Completion()
	require.NotEqual(t, first.Done(), second.Done())
	require.NotEqual(t, firstEpoch, h.captureManager.ActiveCaptureEpoch())
	sourceErr, outputErr = h.settleFiniteCapturePass(ctx, second)
	require.NoError(t, sourceErr)
	require.NoError(t, outputErr)
	settled := h.eventSpool.CompletionSnapshot()
	require.Equal(t, target.ProducerSessionID, settled.ProducerSessionID)
	require.Greater(t, settled.LastEventSequence, target.LastEventSequence)
	require.Zero(t, settled.Status.PendingRecords)
	require.EqualValues(t, 2*len(input), h.statsCollector.GetCaptured())
	require.Zero(t, h.ForwardingPayloadSnapshot().Bytes)
	require.NoError(t, peer.dispatcher.Flush(ctx))

	var observed []events.Envelope
	for len(peer.delivered.Events()) > 0 {
		if event, ok := (<-peer.delivered.Events()).(events.NTPEvent); ok {
			observed = append(observed, event.Envelope())
		}
	}
	require.Len(t, observed, 4, "reconnect cannot republish an already accepted event")
	for i, env := range observed {
		require.Equal(t, times[i%len(times)], env.Timestamp)
		require.Equal(t, path, env.Provenance.InputFile)
		require.Equal(t, settled.ProducerSessionID, env.ProducerSessionID)
		if i > 0 {
			require.Greater(t, env.EventSequence, observed[i-1].EventSequence)
		}
	}
	require.NotEqual(t, observed[0].UID, observed[2].UID)
}

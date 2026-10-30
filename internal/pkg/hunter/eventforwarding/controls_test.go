package eventforwarding

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
)

func TestEventControlRejectsWholeEnvelopeBeforeMutation(t *testing.T) {
	for name, ctrl := range map[string]*eventsv1.EventIngressControl{
		"nil":          nil,
		"unknown kind": {Kind: eventsv1.EventIngressControlKind(99), CumulativeAckSequence: 1},
		"unknown flow": {Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: 1, FlowControl: 99},
		"error":        {Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: 1, Error: "rejected"},
		"future ack":   {Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: 2},
		"flow ack":     {Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW, CumulativeAckSequence: 1},
		"ack nack":     {Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: 1, NackBatchRanges: []*eventsv1.SequenceRange{{First: 1, Last: 1}}},
		"bad nack":     {Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_NACK, CumulativeAckSequence: 1, NackBatchRanges: []*eventsv1.SequenceRange{{First: 1, Last: 2}}, FlowControl: int32(data.FlowControl_FLOW_RESUME)},
	} {
		t.Run(name, func(t *testing.T) {
			client, spool := newTestClient(t)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			_, err := client.Enqueue(ingressBatch(1))
			require.NoError(t, err)
			_, err = client.Enqueue(ingressBatch(2))
			require.NoError(t, err)
			require.NoError(t, spool.MarkOffered("hunter", "session", 1))
			paused, highest, rewind, err := client.handleControl(context.Background(), controlResult{control: ctrl}, true, 1)
			require.Error(t, err)
			require.True(t, paused)
			require.Equal(t, uint64(1), highest)
			require.False(t, rewind)
			require.Len(t, spool.Batches(), 2)
		})
	}
}

func TestEventOfferHistorySurvivesRestart(t *testing.T) {
	for _, checkpointEvery := range []uint64{1, 128} {
		t.Run(fmt.Sprintf("checkpoint_%d", checkpointEvery), func(t *testing.T) {
			config := eventspool.Config{Directory: t.TempDir(), CheckpointEvery: checkpointEvery}
			spool, err := eventspool.Open(config)
			require.NoError(t, err)
			for seq := uint64(1); seq <= 3; seq++ {
				_, err = spool.Enqueue(ingressBatch(seq))
				require.NoError(t, err)
			}
			require.NoError(t, spool.MarkOffered("hunter", "session", 2))
			require.NoError(t, spool.Close())
			spool, err = eventspool.Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			client, err := New(Config{SourceNodeID: "hunter", ProducerSessionID: "session"}, spool)
			require.NoError(t, err)
			_, _, _, err = client.handleControl(context.Background(), controlResult{control: &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: 3}}, false, 0)
			require.ErrorContains(t, err, "offered history")
			require.Len(t, spool.Batches(), 3)
			// The new stream has not sent anything; the historical admission remains authoritative.
			_, _, _, err = client.handleControl(context.Background(), controlResult{control: &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: 2}}, false, 0)
			require.NoError(t, err)
			require.Len(t, spool.Batches(), 1)
			require.Equal(t, uint64(3), spool.Batches()[0].BatchSequence)
			_, highest, rewind, err := client.handleControl(context.Background(), controlResult{control: &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_NACK, NackBatchRanges: []*eventsv1.SequenceRange{{First: 1, Last: 2}}}}, false, 0)
			require.NoError(t, err)
			require.Zero(t, highest)
			require.False(t, rewind)
		})
	}
}

func TestEventInitialPausePreventsBacklogSend(t *testing.T) {
	client, spool := newTestClient(t)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	_, err := client.Enqueue(ingressBatch(1))
	require.NoError(t, err)
	stream := &fakeStream{controls: make(chan *eventsv1.EventIngressControl, 2)}
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE, FlowControl: int32(data.FlowControl_FLOW_PAUSE)}
	accepted := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- client.ServeNegotiated(ctx, stream, fakeStreamCancel(stream), nil, func() error { close(accepted); return nil })
	}()
	<-accepted
	require.Never(t, func() bool { return len(stream.messages()) > 1 }, 25*time.Millisecond, time.Millisecond)
	offered, err := spool.OfferedThrough("hunter", "session")
	require.NoError(t, err)
	require.Zero(t, offered)
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW, FlowControl: int32(data.FlowControl_FLOW_RESUME)}
	require.Eventually(t, func() bool { return len(stream.messages()) == 2 }, time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
}

// The prior storage format has the same version and batch records, but no
// offered_batch_sequence member. Until replay proves an offer, neither active
// records nor their enqueue high-water mark authorizes custody retirement.
func TestLegacyEventSpoolRequiresReplayBeforeAcknowledgement(t *testing.T) {
	for _, checkpointEvery := range []uint64{1, 128} {
		t.Run(fmt.Sprintf("checkpoint_%d", checkpointEvery), func(t *testing.T) {
			config := eventspool.Config{Directory: t.TempDir(), CheckpointEvery: checkpointEvery}
			spool, err := eventspool.Open(config)
			require.NoError(t, err)
			_, err = spool.Enqueue(ingressBatch(1))
			require.NoError(t, err)
			require.NoError(t, spool.Close())

			// Verify the actual persisted fixture omits the additive field in
			// both checkpoint JSON and all journal transactions, as old writers
			// did. Do not establish compatibility merely from an in-memory zero.
			manifestBytes, err := os.ReadFile(filepath.Join(config.Directory, "manifest.json"))
			require.NoError(t, err)
			var manifest map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(manifestBytes, &manifest))
			require.NotContains(t, manifest, "offered_batch_sequence")
			journals, err := filepath.Glob(filepath.Join(config.Directory, "journal*"))
			require.NoError(t, err)
			require.NotEmpty(t, journals)
			for _, path := range journals {
				journal, err := os.ReadFile(path)
				require.NoError(t, err)
				require.NotContains(t, string(journal), `"offered_batch_sequence"`)
			}

			spool, err = eventspool.Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			frontier, err := spool.OfferedThrough("hunter", "session")
			require.NoError(t, err)
			require.Zero(t, frontier)
			require.ErrorContains(t, spool.AckOffered("hunter", "session", 1), "offered history")
			require.Len(t, spool.Batches(), 1, "unproven ACK must preserve the recovered payload")

			replay, err := spool.BatchesAfter("hunter", "session", 0, 1)
			require.NoError(t, err)
			require.Len(t, replay, 1)
			require.NoError(t, spool.MarkOffered("hunter", "session", replay[0].BatchSequence))
			require.NoError(t, spool.AckOffered("hunter", "session", replay[0].BatchSequence))
			require.Empty(t, spool.Batches())
		})
	}
}

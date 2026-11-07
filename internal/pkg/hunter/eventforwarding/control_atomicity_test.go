package eventforwarding

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestEventNACKUnknownRangeDoesNotPublishFlowOrRewind(t *testing.T) {
	client, spool := newTestClient(t)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	for sequence := uint64(1); sequence <= 2; sequence++ {
		_, err := client.Enqueue(ingressBatch(sequence))
		require.NoError(t, err)
	}
	require.NoError(t, spool.MarkOffered("hunter", "session", 2))
	client.flowControl.Store(int32(data.FlowControl_FLOW_PAUSE))
	before := spool.Batches()
	rangeWithUnknown := &eventsv1.SequenceRange{First: 1, Last: 1}
	rangeWithUnknown.ProtoReflect().SetUnknown([]byte{0x18, 0x01})
	paused, highest, rewind, err := client.handleControl(context.Background(), controlResult{control: &eventsv1.EventIngressControl{
		Kind:            eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_NACK,
		FlowControl:     int32(data.FlowControl_FLOW_RESUME),
		NackBatchRanges: []*eventsv1.SequenceRange{{First: 2, Last: 2}, rangeWithUnknown},
	}}, true, 2)
	require.Error(t, err)
	require.True(t, paused)
	require.Equal(t, uint64(2), highest)
	require.False(t, rewind)
	require.Equal(t, int32(data.FlowControl_FLOW_PAUSE), client.flowControl.Load())
	retained := spool.Batches()
	require.Len(t, retained, len(before))
	for index, after := range retained {
		require.True(t, proto.Equal(before[index], after))
	}
	frontier, err := spool.OfferedThrough("hunter", "session")
	require.NoError(t, err)
	require.Equal(t, uint64(2), frontier)
}

func TestEventMalformedAcceptanceNeverCommitsCandidateOrOffersBacklog(t *testing.T) {
	for name, mutate := range map[string]func(*eventsv1.EventIngressControl){
		"ack": func(c *eventsv1.EventIngressControl) { c.CumulativeAckSequence = 1 },
		"nack": func(c *eventsv1.EventIngressControl) {
			c.NackBatchRanges = []*eventsv1.SequenceRange{{First: 1, Last: 1}}
		},
		"flow":  func(c *eventsv1.EventIngressControl) { c.FlowControl = 99 },
		"error": func(c *eventsv1.EventIngressControl) { c.Error = "rejected" },
		"kind": func(c *eventsv1.EventIngressControl) {
			c.Kind = eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK
		},
		"profile": func(c *eventsv1.EventIngressControl) {
			c.AcceptedProfile = eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY
		},
		"unknown": func(c *eventsv1.EventIngressControl) { c.ProtoReflect().SetUnknown([]byte{0x78, 0x01}) },
	} {
		t.Run(name, func(t *testing.T) {
			client, spool := newTestClient(t)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			original := ingressBatch(1)
			_, err := client.Enqueue(original)
			require.NoError(t, err)
			control := &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}
			mutate(control)
			stream := &fakeStream{controls: make(chan *eventsv1.EventIngressControl, 1)}
			stream.controls <- control
			committed := false
			err = client.ServeNegotiated(context.Background(), stream, fakeStreamCancel(stream), nil, func() error { committed = true; return nil })
			require.Error(t, err)
			require.False(t, committed)
			require.Len(t, stream.messages(), 1, "only Open may be sent")
			frontier, err := spool.OfferedThrough("hunter", "session")
			require.NoError(t, err)
			require.Zero(t, frontier)
			retained := spool.Batches()
			require.Len(t, retained, 1)
			require.True(t, proto.Equal(original, retained[0]))
		})
	}
}

func TestEventACKWrongClientIdentityCannotConsumeFixedSpool(t *testing.T) {
	for _, identity := range []Config{{SourceNodeID: "other", ProducerSessionID: "session"}, {SourceNodeID: "hunter", ProducerSessionID: "other"}} {
		t.Run(identity.SourceNodeID+"/"+identity.ProducerSessionID, func(t *testing.T) {
			owner, spool := newTestClient(t)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			original := ingressBatch(1)
			_, err := owner.Enqueue(original)
			require.NoError(t, err)
			require.NoError(t, spool.MarkOffered("hunter", "session", 1))
			wrong, err := New(identity, spool)
			require.NoError(t, err)
			wrong.flowControl.Store(int32(data.FlowControl_FLOW_PAUSE))
			ack := controlResult{control: &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: 1, FlowControl: int32(data.FlowControl_FLOW_RESUME)}}
			paused, highest, rewind, err := wrong.handleControl(context.Background(), ack, true, 1)
			require.ErrorContains(t, err, "identity mismatch")
			require.True(t, paused)
			require.Equal(t, uint64(1), highest)
			require.False(t, rewind)
			require.Equal(t, int32(data.FlowControl_FLOW_PAUSE), wrong.flowControl.Load())
			retained := spool.Batches()
			require.Len(t, retained, 1)
			require.True(t, proto.Equal(original, retained[0]))
			_, _, _, err = owner.handleControl(context.Background(), ack, true, 1)
			require.NoError(t, err)
			require.Empty(t, spool.Batches())
		})
	}
}

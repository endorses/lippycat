package eventforwarding

import (
	"context"
	"strings"
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

type unverifiedDestinationStream struct {
	*fakeStream
	headers metadata.MD
}

func (s *unverifiedDestinationStream) Header() (metadata.MD, error) { return s.headers, nil }
func (s *unverifiedDestinationStream) Context() context.Context     { return context.Background() }

func TestUnverifiedDestinationCannotOpenOfferOrReleaseAdmission(t *testing.T) {
	binding := eventdest.Binding{DestinationID: "receiver", AuthoritySPKIFingerprint: strings.Repeat("ab", 32)}
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir(), DestinationID: binding.DestinationID, AuthoritySPKIFingerprint: binding.AuthoritySPKIFingerprint})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	require.NoError(t, spool.BindSessionPolicy(eventspool.SessionPolicy{Version: 2, SourceNodeID: "hunter", ProducerSessionID: "session", DeliveryProfile: "reliable", SemanticRevision: 1, DestinationID: binding.DestinationID, AuthoritySPKIFingerprint: binding.AuthoritySPKIFingerprint}))
	client, err := New(Config{SourceNodeID: "hunter", ProducerSessionID: "session", Destination: binding, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}, spool)
	require.NoError(t, err)
	_, err = client.Enqueue(ingressBatch(1))
	require.NoError(t, err)
	headers, err := eventdest.ResponseHeaders(binding.DestinationID)
	require.NoError(t, err)
	for _, md := range []metadata.MD{nil, headers} {
		stream := &unverifiedDestinationStream{fakeStream: &fakeStream{controls: make(chan *eventsv1.EventIngressControl)}, headers: md}
		admitted := false
		err := client.ServeNegotiated(context.Background(), stream, fakeStreamCancel(stream.fakeStream), nil, func() error { admitted = true; return nil })
		require.Error(t, err)
		require.False(t, admitted)
		require.Empty(t, stream.messages())
		frontier, err := spool.OfferedThrough("hunter", "session")
		require.NoError(t, err)
		require.Zero(t, frontier)
		require.Len(t, spool.Batches(), 1)
	}
	_, err = New(Config{SourceNodeID: "hunter", ProducerSessionID: "session"}, spool)
	require.ErrorContains(t, err, "bound event spool")
}

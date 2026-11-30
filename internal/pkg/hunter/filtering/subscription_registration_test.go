//go:build hunter || all

package filtering

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type registrationFilterClient struct {
	management.ManagementServiceClient
	req    *management.FilterRequest
	stream *registrationFilterStream
}

func (c *registrationFilterClient) SubscribeFilters(ctx context.Context, req *management.FilterRequest, _ ...grpc.CallOption) (management.ManagementService_SubscribeFiltersClient, error) {
	c.req = req
	c.stream.ctx = ctx
	return c.stream, nil
}

type registrationFilterStream struct {
	grpc.ClientStream
	ctx       context.Context
	headers   metadata.MD
	headerErr error
	checked   bool
	reads     atomic.Uint32
}

func (s *registrationFilterStream) Header() (metadata.MD, error) {
	s.checked = true
	return s.headers, s.headerErr
}

func (s *registrationFilterStream) Recv() (*management.FilterUpdate, error) {
	if s.reads.Add(1) == 1 {
		return &management.FilterUpdate{Snapshot: true, Filters: []*management.Filter{{Id: "replacement", Type: management.FilterType_FILTER_SIP_USER, Pattern: "new", Enabled: true}}}, nil
	}
	<-s.ctx.Done()
	return nil, s.ctx.Err()
}

type subscriptionDisconnects struct{ calls atomic.Uint32 }

func (d *subscriptionDisconnects) MarkDisconnected() { d.calls.Add(1) }

type sharedSubscriptionConnection struct {
	grpc.ClientConnInterface
	method string
	ctx    context.Context
}

func (c *sharedSubscriptionConnection) NewStream(ctx context.Context, _ *grpc.StreamDesc, method string, _ ...grpc.CallOption) (grpc.ClientStream, error) {
	c.method, c.ctx = method, ctx
	return nil, status.Error(codes.Unavailable, "shared policy unavailable")
}

func TestSharedPolicySubscriptionUsesItsOwnRPCWithoutDirectRegistration(t *testing.T) {
	disconnected := &subscriptionDisconnects{}
	m := New("edge", &recordingRestarter{}, disconnected)
	shared := &sharedSubscriptionConnection{}
	m.sharedPolicy = &sharedPolicyConsumer{connection: shared}
	token := bytes.Repeat([]byte{8}, filterregistration.GenerationSize)
	m.Subscribe(t.Context(), filterregistration.WithGeneration(t.Context(), token), nil)
	require.Equal(t, management.FilterPolicyService_SubscribeSnapshots_FullMethodName, shared.method)
	require.Empty(t, filterregistration.Generation(shared.ctx))
	require.Equal(t, uint32(1), disconnected.calls.Load())
}

func TestFilterSubscriptionConfirmsRegistrationBeforeReceivingPolicy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		legacy     bool
		headers    metadata.MD
		headerErr  error
		wantUpdate bool
	}{
		{name: "confirmed", headers: filterregistration.Confirmation(), wantUpdate: true},
		{name: "missing confirmation"},
		{name: "duplicate confirmation", headers: metadata.Join(filterregistration.Confirmation(), filterregistration.Confirmation())},
		{name: "registration retired", headerErr: status.Error(codes.Aborted, "registration retired")},
		{name: "legacy", legacy: true, wantUpdate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			disconnects := &subscriptionDisconnects{}
			m := New("edge", &recordingRestarter{}, disconnects)
			previous := &management.Filter{Id: "existing", Type: management.FilterType_FILTER_SIP_USER, Pattern: "old", Enabled: true}
			require.NoError(t, m.SetInitialFilters([]*management.Filter{previous}))
			var token []byte
			if !tc.legacy {
				token = bytes.Repeat([]byte{5}, filterregistration.GenerationSize)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			registration := filterregistration.WithGeneration(ctx, token)
			stream := &registrationFilterStream{headers: tc.headers, headerErr: tc.headerErr}
			client := &registrationFilterClient{stream: stream}
			done := make(chan struct{})
			go func() {
				defer close(done)
				m.Subscribe(ctx, registration, client)
			}()
			if tc.wantUpdate {
				require.Eventually(t, func() bool {
					filters := m.GetFilters()
					return len(filters) == 1 && filters[0].Id == "replacement"
				}, time.Second, time.Millisecond)
				cancel()
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("filter subscription did not return")
			}
			require.Equal(t, token, client.req.GetFilterSubscriptionGeneration())
			require.Equal(t, !tc.legacy, stream.checked)
			if tc.wantUpdate {
				require.Zero(t, disconnects.calls.Load())
			} else {
				require.Zero(t, stream.reads.Load())
				require.Equal(t, uint32(1), disconnects.calls.Load())
				require.Equal(t, []*management.Filter{previous}, m.GetFilters())
			}
		})
	}
}

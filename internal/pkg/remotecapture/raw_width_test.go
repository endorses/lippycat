package remotecapture

import (
	"context"
	"errors"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type widthSubscriptionClient struct {
	data.DataServiceClient
	request *data.SubscribeRequest
}

func (c *widthSubscriptionClient) SubscribePackets(_ context.Context, req *data.SubscribeRequest, _ ...grpc.CallOption) (data.DataService_SubscribePacketsClient, error) {
	c.request = req
	return nil, errors.New("test subscription stopped")
}
func TestPacketSubscriptionAdvertisesFullWidth(t *testing.T) {
	for _, hunters := range [][]string{nil, {}, {"hunter"}} {
		sink := &widthSubscriptionClient{}
		client := &Client{ctx: t.Context(), dataClient: sink}
		require.ErrorContains(t, client.StreamPacketsWithFilter(hunters), "test subscription stopped")
		require.EqualValues(t, 32, sink.request.RawLinkTypeBits)
		require.EqualValues(t, 1, sink.request.PacketViewProfile)
		require.EqualValues(t, 1, sink.request.OfflineProvenanceVersion)
		require.Equal(t, hunters != nil, sink.request.HasHunterFilter)
		require.Equal(t, hunters, sink.request.HunterIds)
		client.streamCancel()
	}
}

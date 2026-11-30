//go:build processor || tap || all

package processor

import (
	"bytes"
	"context"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func registerFilterSubscriber(t *testing.T, ctx context.Context, client management.ManagementServiceClient, id string, version uint32) []byte {
	t.Helper()
	response, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: id, FilterSubscriptionVersion: version})
	require.NoError(t, err)
	require.True(t, response.GetAccepted(), response.GetError())
	require.Equal(t, version, response.GetFilterSubscriptionVersion())
	generation := response.GetFilterSubscriptionGeneration()
	if version == 0 {
		require.Empty(t, generation)
	} else {
		require.Len(t, generation, filterregistration.GenerationSize)
	}
	return generation
}

func subscribeForFilterSnapshot(t *testing.T, ctx context.Context, client management.ManagementServiceClient, id string, generation []byte) management.ManagementService_SubscribeFiltersClient {
	t.Helper()
	stream, err := client.SubscribeFilters(ctx, &management.FilterRequest{
		HunterId: id, SupportsSnapshot: true, FilterSubscriptionGeneration: generation,
	})
	require.NoError(t, err)
	return stream
}

func requireFilterSnapshot(t *testing.T, stream management.ManagementService_SubscribeFiltersClient, versioned bool, ids ...string) {
	t.Helper()
	snapshot, err := stream.Recv()
	require.NoError(t, err)
	require.True(t, snapshot.GetSnapshot())
	var got []string
	for _, filter := range snapshot.GetFilters() {
		got = append(got, filter.GetId())
	}
	require.ElementsMatch(t, ids, got)
	headers, err := stream.Header()
	require.NoError(t, err)
	if versioned {
		require.NoError(t, filterregistration.VerifyConfirmation(headers))
	} else {
		require.Error(t, filterregistration.VerifyConfirmation(headers))
	}
}

func requireFilterStreamCode(t *testing.T, stream management.ManagementService_SubscribeFiltersClient, code codes.Code) {
	t.Helper()
	update, err := stream.Recv()
	require.Equal(t, code, status.Code(err), "received update %v, error %v", update, err)
}

func TestFilterSubscriptionRPCRegistrationReplacement(t *testing.T) {
	f := newEventRegistrationFixture(t, false)
	cert, _, _ := f.pki.identity(t, "edge")
	client := management.NewManagementServiceClient(f.dial(t, cert))
	addFilter := func(id string) {
		t.Helper()
		_, err := f.p.UpdateFilter(f.ctx, &management.Filter{
			Id: id, Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true, TargetHunters: []string{"edge"},
		})
		require.NoError(t, err)
	}

	addFilter("initial")
	original := registerFilterSubscriber(t, f.ctx, client, "edge", filterregistration.Version)
	old := subscribeForFilterSnapshot(t, f.ctx, client, "edge", original)
	requireFilterSnapshot(t, old, true, "initial")

	// Re-register on the same mTLS connection. The idle stream must retire
	// even when there is no policy update and no replacement subscription yet.
	current := registerFilterSubscriber(t, f.ctx, client, "edge", filterregistration.Version)
	require.NotEqual(t, original, current)
	requireFilterStreamCode(t, old, codes.Aborted)
	fresh := subscribeForFilterSnapshot(t, f.ctx, client, "edge", current)
	requireFilterSnapshot(t, fresh, true, "initial")

	wrong := bytes.Clone(current)
	wrong[0] ^= 0xff
	for _, token := range [][]byte{original, nil, current[:len(current)-1], wrong} {
		delayed := subscribeForFilterSnapshot(t, f.ctx, client, "edge", token)
		requireFilterStreamCode(t, delayed, codes.Aborted)
	}

	// A second verified certificate cannot reuse the current token, even
	// when both certificates have the same DNS name.
	otherCert, _, _ := f.pki.identity(t, "edge")
	other := management.NewManagementServiceClient(f.dial(t, otherCert))
	requireFilterStreamCode(t, subscribeForFilterSnapshot(t, f.ctx, other, "edge", current), codes.PermissionDenied)

	_, err := client.RegisterHunter(f.ctx, &management.HunterRegistration{
		HunterId: "edge", FilterSubscriptionVersion: filterregistration.Version + 1,
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	addFilter("after-replacement")
	update, err := fresh.Recv()
	require.NoError(t, err)
	require.False(t, update.GetSnapshot())
	require.Equal(t, management.FilterUpdateType_UPDATE_ADD, update.GetUpdateType())
	require.Equal(t, "after-replacement", update.GetFilter().GetId())

	require.Equal(t, 1, f.p.hunterManager.MarkStale(0))
	require.Equal(t, []string{"edge"}, f.p.hunterManager.RemoveStale(0))
	requireFilterStreamCode(t, fresh, codes.Aborted)
	requireFilterStreamCode(t, subscribeForFilterSnapshot(t, f.ctx, client, "edge", current), codes.Aborted)
}

func TestFilterSubscriptionRPCLegacyAndDowngrade(t *testing.T) {
	f := newEventRegistrationFixture(t, false)
	cert, _, _ := f.pki.identity(t, "edge")
	client := management.NewManagementServiceClient(f.dial(t, cert))
	unregistered := subscribeForFilterSnapshot(t, f.ctx, client, "unregistered", nil)
	requireFilterSnapshot(t, unregistered, false)

	generation := registerFilterSubscriber(t, f.ctx, client, "edge", filterregistration.Version)
	versioned := subscribeForFilterSnapshot(t, f.ctx, client, "edge", generation)
	requireFilterSnapshot(t, versioned, true)
	registerFilterSubscriber(t, f.ctx, client, "edge", 0)
	requireFilterStreamCode(t, versioned, codes.Aborted)
	legacy := subscribeForFilterSnapshot(t, f.ctx, client, "edge", nil)
	requireFilterSnapshot(t, legacy, false)
	requireFilterStreamCode(t, subscribeForFilterSnapshot(t, f.ctx, client, "edge", generation), codes.Aborted)

	// The downgraded stream must still receive updates after the rejected
	// delayed versioned subscription.
	_, err := f.p.UpdateFilter(f.ctx, &management.Filter{
		Id: "legacy-update", Type: management.FilterType_FILTER_BPF, Pattern: "tcp", Enabled: true, TargetHunters: []string{"edge"},
	})
	require.NoError(t, err)
	update, err := legacy.Recv()
	require.NoError(t, err)
	require.Equal(t, "legacy-update", update.GetFilter().GetId())
}

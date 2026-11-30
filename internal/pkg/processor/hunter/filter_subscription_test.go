package hunter

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestFilterSubscriptionPinsPublicationAndOmitsPrivateStateFromSnapshots(t *testing.T) {
	m := NewManager("central", 2, nil)
	generation := bytes.Repeat([]byte{1}, filterregistration.GenerationSize)
	fingerprint := bytes.Repeat([]byte{2}, 32)
	contract := ForwardingContract{FilterSubscriptionGeneration: bytes.Clone(generation), LossReportPeerFingerprint: bytes.Clone(fingerprint)}
	_, _, err := m.Register("edge", "initial", nil, nil, contract)
	require.NoError(t, err)
	contract.FilterSubscriptionGeneration[0]++
	contract.LossReportPeerFingerprint[0]++
	require.Nil(t, m.GetAll("edge")[0].streamRegistration)

	ctx, cancel := context.WithCancel(t.Context())
	guard, err := m.PinFilterSubscription(ctx, "edge", generation, fingerprint)
	require.NoError(t, err)
	retired := guard.Retired()
	require.NotNil(t, retired)
	_, err = m.PinFilterSubscription(t.Context(), "edge", generation, contract.LossReportPeerFingerprint)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	called := false
	require.NoError(t, guard.Install(func() { called = true }))
	require.True(t, called)
	require.True(t, guard.RecordDelivery(true))
	failures, _ := m.GetFilterFailures("edge")
	require.EqualValues(t, 1, failures)
	require.True(t, guard.RecordDelivery(false))
	failures, _ = m.GetFilterFailures("edge")
	require.Zero(t, failures)
	fail := func() { t.Fatal("invalid filter subscription installed a channel") }
	cancel()
	require.ErrorIs(t, guard.Install(fail), context.Canceled)
	require.False(t, guard.RecordDelivery(true))

	_, _, err = m.RegisterContext(ctx, "edge", "canceled", nil, nil, contract)
	require.ErrorIs(t, err, context.Canceled)
	select {
	case <-retired:
		t.Fatal("a canceled registration retired the current subscriber")
	default:
	}
	guard, err = m.PinFilterSubscription(t.Context(), "edge", generation, fingerprint)
	require.NoError(t, err)
	now := time.Now()
	m.now = func() time.Time { return now }
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_ERROR, nil)
	now = now.Add(time.Minute)
	require.Equal(t, []string{"edge"}, m.RemoveStale(time.Second))
	select {
	case <-retired:
	default:
		t.Fatal("removal did not retire the subscriber")
	}
	require.ErrorIs(t, guard.Install(fail), ErrFilterSubscriptionRetired)
	_, err = m.PinFilterSubscription(t.Context(), "edge", generation, fingerprint)
	require.Equal(t, codes.Aborted, status.Code(err))
}

func TestDelayedUnregisteredFilterSubscriptionCannotInstallAfterRegistration(t *testing.T) {
	m := NewManager("central", 1, nil)
	legacy, err := m.PinFilterSubscription(t.Context(), "edge", nil, nil)
	require.NoError(t, err)
	require.Nil(t, legacy.Retired())
	generation := bytes.Repeat([]byte{1}, filterregistration.GenerationSize)
	_, _, err = m.Register("edge", "new", nil, nil, ForwardingContract{FilterSubscriptionGeneration: generation})
	require.NoError(t, err)
	require.ErrorIs(t, legacy.Install(func() { t.Fatal("delayed legacy subscription installed") }), ErrFilterSubscriptionRetired)
	_, err = m.PinFilterSubscription(t.Context(), "edge", nil, nil)
	require.Equal(t, codes.Aborted, status.Code(err))
}

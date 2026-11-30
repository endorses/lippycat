package hunter

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestPinEventRegistrationValidatesDetachedContract(t *testing.T) {
	m := NewManager("central", 4, nil)
	contract := ForwardingContract{
		Mode:          management.ForwardingMode_FORWARDING_MODE_EVENTS,
		EventAPIMajor: 1, SemanticProfileRevision: 2, EventKinds: []int32{4},
		LossReportPeerFingerprint: bytes.Repeat([]byte{1}, 32),
		EventStreamGeneration:     bytes.Repeat([]byte{2}, 32),
	}
	_, _, err := m.Register("edge", "host", nil, nil, contract)
	require.NoError(t, err)
	contract.EventStreamGeneration[0]++
	contract.EventKinds[0]++
	contract.LossReportPeerFingerprint[0]++
	for range 2 {
		guard, _, err := m.PinEventRegistration(t.Context(), "edge", func(c ForwardingContract) error {
			require.Equal(t, management.ForwardingMode_FORWARDING_MODE_EVENTS, c.Mode)
			require.EqualValues(t, 1, c.EventAPIMajor)
			require.EqualValues(t, 2, c.SemanticProfileRevision)
			require.Equal(t, []int32{4}, c.EventKinds)
			require.Equal(t, bytes.Repeat([]byte{1}, 32), c.LossReportPeerFingerprint)
			require.Equal(t, bytes.Repeat([]byte{2}, 32), c.EventStreamGeneration)
			c.EventStreamGeneration[0]++
			c.EventKinds[0]++
			c.LossReportPeerFingerprint[0]++
			return nil
		})
		require.NoError(t, err)
		expected := errors.New("admission returned an error")
		require.ErrorIs(t, guard(t.Context(), func() error { return expected }), expected)
		require.Equal(t, codes.Internal, status.Code(guard(t.Context(), nil)))
	}
	require.Nil(t, m.GetAll("edge")[0].streamRegistration)

	deny := status.Error(codes.PermissionDenied, "peer mismatch")
	guard, _, err := m.PinEventRegistration(t.Context(), "edge", func(ForwardingContract) error { return deny })
	require.Nil(t, guard)
	require.ErrorIs(t, err, deny)
	_, _, err = m.Register("packet-edge", "host", nil, nil)
	require.NoError(t, err)
	for _, id := range []string{"packet-edge", "absent"} {
		guard, _, err = m.PinEventRegistration(t.Context(), id, func(ForwardingContract) error { t.Fatal("validation ran on unavailable registration"); return nil })
		require.Nil(t, guard)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
	}
}

func TestEventRegistrationHoldsThroughAdmissionAndRejectsRetiredOwner(t *testing.T) {
	for _, transition := range []string{"replacement", "remove stale", "canceled replacement"} {
		t.Run(transition, func(t *testing.T) {
			m := NewManager("central", 1, nil)
			contract := ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_EVENTS}
			registered, _, err := m.Register("edge", "first", nil, nil, contract)
			require.NoError(t, err)
			check := func(ForwardingContract) error { return nil }
			guard, _, err := m.PinEventRegistration(t.Context(), "edge", check)
			require.NoError(t, err)
			m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_ERROR, nil)
			open, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			t.Cleanup(unblock)
			workDone := make(chan error, 1)
			go func() { workDone <- guard(t.Context(), func() error { close(open); <-release; return nil }) }()
			<-open
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			published := make(chan error, 1)
			go func() {
				if transition == "remove stale" {
					if len(m.RemoveStale(0)) != 1 {
						published <- errors.New("stale hunter retained")
						return
					}
					published <- nil
					return
				}
				_, _, err := m.RegisterContext(ctx, "edge", "replacement", nil, nil, contract)
				published <- err
			}()
			require.Eventually(t, func() bool {
				if registered.streamRegistration.admission.TryRLock() {
					registered.streamRegistration.admission.RUnlock()
					return false
				}
				return true
			}, time.Second, time.Millisecond, "transition should wait for the in-flight admission")
			require.True(t, m.mu.TryLock(), "other manager work can proceed during local disk I/O")
			m.mu.Unlock()
			if transition == "canceled replacement" {
				cancel()
			}
			select {
			case <-published:
				t.Fatal("registration retired during admission")
			default:
			}
			unblock()
			require.NoError(t, <-workDone)
			if transition == "canceled replacement" {
				require.ErrorIs(t, <-published, context.Canceled)
				require.NoError(t, guard(t.Context(), func() error { return nil }))
				return
			}
			require.NoError(t, <-published)
			if transition == "remove stale" {
				_, _, err = m.Register("edge", "after removal", nil, nil, contract)
				require.NoError(t, err)
			}
			calls := 0
			run := func() error { calls++; return nil }
			require.Equal(t, codes.Aborted, status.Code(guard(t.Context(), run)))
			current, _, err := m.PinEventRegistration(t.Context(), "edge", check)
			require.NoError(t, err)
			cancel()
			require.Equal(t, codes.Canceled, status.Code(current(ctx, run)))
			require.Zero(t, calls)
			require.NoError(t, current(t.Context(), run))
			require.Equal(t, 1, calls)
		})
	}
}

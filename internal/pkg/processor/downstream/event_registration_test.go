package downstream

import (
	"context"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestPinRelayEventRegistrationValidatesDetachedContract(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { m.Shutdown(time.Second) })
	accept := func(ForwardingContract) error { return nil }
	_, _, err := m.PinEventRegistration(t.Context(), "relay", accept)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	contract := ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_EVENTS, EventAPIMajor: 1,
		EventKinds: []int32{2}, SemanticProfileRevision: 1, LossReportPeerFingerprint: []byte("leaf"), EventStreamGeneration: []byte("generation")}
	require.NoError(t, m.Register("relay", "127.0.0.1:1", "first", contract))
	contract.EventKinds[0]++
	contract.EventStreamGeneration[0]++
	contract.LossReportPeerFingerprint[0]++
	info := m.Get("relay")
	require.Empty(t, info.GetForwardingContract().EventStreamGeneration)
	require.Empty(t, info.GetForwardingContract().LossReportPeerFingerprint)
	reject := status.Error(codes.PermissionDenied, "wrong event profile")
	guard, _, err := m.PinEventRegistration(t.Context(), "relay", func(c ForwardingContract) error {
		require.EqualValues(t, 1, c.EventAPIMajor)
		require.EqualValues(t, 1, c.SemanticProfileRevision)
		require.Equal(t, []int32{2}, c.EventKinds)
		require.Equal(t, []byte("leaf"), c.LossReportPeerFingerprint)
		require.Equal(t, []byte("generation"), c.EventStreamGeneration)
		c.LossReportPeerFingerprint[0]++
		c.EventStreamGeneration[0]++
		c.EventKinds[0]++
		return reject
	})
	require.Nil(t, guard)
	require.ErrorIs(t, err, reject)
	guard, _, err = m.PinEventRegistration(t.Context(), "relay", func(c ForwardingContract) error {
		require.Equal(t, []int32{2}, c.EventKinds)
		require.Equal(t, []byte("leaf"), c.LossReportPeerFingerprint)
		require.Equal(t, []byte("generation"), c.EventStreamGeneration)
		return nil
	})
	require.NoError(t, err)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	failIfCalled := func() error { t.Fatal("unexpected callback"); return nil }
	require.Equal(t, codes.Canceled, status.Code(guard(canceled, failIfCalled)))
	_, _, err = m.PinEventRegistration(canceled, "relay", accept)
	require.Equal(t, codes.Canceled, status.Code(err))
	writeErr := errors.New("local append failed")
	require.ErrorIs(t, guard(t.Context(), func() error {
		// The relay stays pinned without holding the map during disk I/O.
		require.True(t, m.mu.TryLock())
		m.mu.Unlock()
		if info.mu.TryLock() {
			info.mu.Unlock()
			t.Fatal("relay record was released before admission completed")
		}
		return writeErr
	}), writeErr)
	// Removal and re-creation restart the numeric generation at one.
	m.Unregister("relay")
	require.Equal(t, codes.Aborted, status.Code(guard(t.Context(), failIfCalled)))
	require.NoError(t, m.Register("relay", "127.0.0.1:1", "replacement", contract))
	require.Equal(t, info.GetForwardingContract().PacketGeneration, m.Get("relay").GetForwardingContract().PacketGeneration)
	require.Equal(t, codes.Aborted, status.Code(guard(t.Context(), failIfCalled)))
	require.NoError(t, m.Register("relay", "127.0.0.1:1", "packet-mode"))
	_, _, err = m.PinEventRegistration(t.Context(), "relay", accept)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestPinnedRelayEventCommitCompletesBeforeReregistration(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { m.Shutdown(time.Second) })
	contract := ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_EVENTS, EventAPIMajor: 1}
	require.NoError(t, m.Register("relay", "127.0.0.1:1", "initial", contract))
	info := m.Get("relay")
	guard, _, err := m.PinEventRegistration(t.Context(), "relay", func(ForwardingContract) error { return nil })
	require.NoError(t, err)
	entered, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	t.Cleanup(resume)
	committed := make(chan error, 1)
	go func() {
		committed <- guard(t.Context(), func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	replaced := make(chan error, 1)
	go func() { replaced <- m.Register("relay", "127.0.0.1:1", "identical-contract", contract) }()
	require.Eventually(t, func() bool {
		if m.mu.TryRLock() {
			m.mu.RUnlock()
			return false
		}
		return true
	}, time.Second, time.Millisecond, "replacement acquired the map lock and still needs the held relay")
	select {
	case <-replaced:
		t.Fatal("replacement completed before the local admission callback")
	default:
	}
	resume()
	require.NoError(t, <-committed)
	require.NoError(t, <-replaced)
	require.Same(t, info, m.Get("relay"))
	called := false
	err = guard(t.Context(), func() error { called = true; return nil })
	require.Equal(t, codes.Aborted, status.Code(err))
	require.False(t, called)
	info.mu.Lock()
	info.PacketGeneration = math.MaxUint64
	info.mu.Unlock()
	last, _, err := m.PinEventRegistration(t.Context(), "relay", func(ForwardingContract) error { return nil })
	require.NoError(t, err)
	require.ErrorContains(t, m.Register("relay", "127.0.0.1:1", "exhausted", contract), "generation exhausted")
	require.NoError(t, last(t.Context(), func() error { return nil }))
}

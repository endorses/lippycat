package downstream

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestPacketOpenRegistrationOwnership(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { m.Shutdown(time.Second) })
	ctx := t.Context()
	token := bytes.Repeat([]byte{1}, streamregistration.GenerationSize)
	leaf := bytes.Repeat([]byte{2}, 32)
	metadataOut, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(ctx, token))
	open := metadata.NewIncomingContext(ctx, metadataOut)
	register := func(mode management.ForwardingMode, gen, fingerprint []byte) {
		t.Helper()
		require.NoError(t, m.Register("relay", "127.0.0.1:1", "", ForwardingContract{
			Mode: mode, PacketStreamGeneration: gen, LossReportPeerFingerprint: fingerprint,
		}))
	}
	check := func(ctx context.Context, fingerprint []byte, want codes.Code) *PacketStreamContract {
		t.Helper()
		pin, profile, err := m.PinPacketOpen(ctx, "relay", fingerprint)
		require.Equal(t, want, status.Code(err), "%v", err)
		require.Empty(t, profile.PacketStreamGeneration)
		require.Empty(t, profile.LossReportPeerFingerprint)
		if err == nil {
			require.Equal(t, pin.generation, profile.PacketGeneration)
		}
		return pin
	}

	check(open, leaf, codes.Aborted)
	check(ctx, nil, codes.FailedPrecondition)
	const packets = management.ForwardingMode_FORWARDING_MODE_PACKETS
	storedToken, storedLeaf := bytes.Clone(token), bytes.Clone(leaf)
	register(packets, storedToken, storedLeaf)
	clear(storedToken)
	clear(storedLeaf)
	first := check(open, leaf, codes.OK)
	check(ctx, leaf, codes.Aborted)
	check(open, nil, codes.PermissionDenied)
	cancelled, cancel := context.WithCancel(open)
	cancel()
	check(cancelled, leaf, codes.Canceled)
	register(management.ForwardingMode_FORWARDING_MODE_EVENTS, nil, nil)
	check(open, leaf, codes.Aborted)
	m.Unregister("relay")
	check(open, leaf, codes.Aborted)
	register(packets, nil, nil)
	check(open, leaf, codes.Aborted)
	second := check(ctx, nil, codes.OK)
	require.Equal(t, first.generation, second.generation)
	require.ErrorIs(t, m.WithPacketCustodyRegistration(ctx, "relay", first, func() error {
		t.Fatal("re-created relay admitted old registration")
		return nil
	}), ErrPacketStreamRegistration)
}

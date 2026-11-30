package hunter

import (
	"bytes"
	"context"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestPacketOpenRegistrationOwnership(t *testing.T) {
	m := NewManager("processor", 5, nil)
	ctx := t.Context()
	token := bytes.Repeat([]byte{1}, streamregistration.GenerationSize)
	leaf := bytes.Repeat([]byte{2}, 32)
	metadataOut, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(ctx, token))
	open := metadata.NewIncomingContext(ctx, metadataOut)
	check := func(ctx context.Context, fingerprint []byte, want codes.Code) *PacketStreamContract {
		t.Helper()
		contract, err := m.PinPacketOpen(ctx, "edge", fingerprint)
		require.Equal(t, want, status.Code(err), "%v", err)
		return contract
	}
	register := func(mode management.ForwardingMode, token, leaf []byte) {
		t.Helper()
		_, _, err := m.Register("edge", "", nil, nil, ForwardingContract{
			Mode: mode, PacketStreamGeneration: token, LossReportPeerFingerprint: leaf,
		})
		require.NoError(t, err)
	}
	check(open, leaf, codes.Aborted)
	check(ctx, nil, codes.FailedPrecondition)

	const packets = management.ForwardingMode_FORWARDING_MODE_PACKETS
	storedToken, storedLeaf := bytes.Clone(token), bytes.Clone(leaf)
	register(packets, storedToken, storedLeaf)
	clear(storedToken)
	clear(storedLeaf)
	current := check(open, leaf, codes.OK)
	require.True(t, m.ValidatePacketStream("edge", current))
	require.Nil(t, m.GetAll("edge")[0].streamRegistration)
	check(ctx, leaf, codes.Aborted)
	check(open, nil, codes.PermissionDenied)
	cancelled, cancel := context.WithCancel(open)
	cancel()
	check(cancelled, leaf, codes.Canceled)
	register(management.ForwardingMode_FORWARDING_MODE_EVENTS, nil, nil)
	require.False(t, m.ValidatePacketStream("edge", current))
	check(open, leaf, codes.Aborted)
	register(packets, nil, leaf)
	check(open, leaf, codes.Aborted)
	check(ctx, nil, codes.OK)
	register(packets, token, nil)
	check(open, nil, codes.OK)
}

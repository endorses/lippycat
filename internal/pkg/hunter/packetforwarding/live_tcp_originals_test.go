//go:build hunter || all

package packetforwarding

import (
	"bytes"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

func TestReliableLiveTCPRequiresExactSignedReadiness(t *testing.T) {
	t.Run("v1", func(t *testing.T) {
		checkReliableLiveTCPRequiresExactSignedReadiness(t, packetwire.LiveTCPOriginalsVersion, 0)
	})
	t.Run("v2", func(t *testing.T) {
		checkReliableLiveTCPRequiresExactSignedReadiness(t, packetwire.LiveTCPFragmentOriginalsVersion, packetwire.LiveTCPFragmentOriginalsVersion)
	})
}

func checkReliableLiveTCPRequiresExactSignedReadiness(t *testing.T, version, signedVersion uint32) {
	t.Helper()
	fixture := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
	require.NoError(t, fixture.spool.PrepareLiveTCPOriginals(version))
	_, err := OpenWithSource(t.Context(), nil, fixture.spool, fixture.stream.verifier, pipeline.SourceLiveCapture)
	require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)

	ctx := streamregistration.Packet.WithGeneration(t.Context(), bytes.Repeat([]byte{1}, streamregistration.GenerationSize))
	if version == packetwire.LiveTCPFragmentOriginalsVersion {
		_, err := OpenWithSource(ctx, nil, fixture.spool, fixture.stream.verifier, pipeline.SourcePCAPReplay)
		require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
		require.Zero(t, fixture.spool.OfflineProvenanceVersion(), "refusal must precede file preparation")
	}
	outgoing, _ := metadata.FromOutgoingContext(ctx)
	headers := streamregistration.Packet.Confirmation(metadata.NewIncomingContext(t.Context(), outgoing))
	client := &captureSourceClient{ClientStream: liveFragmentConfirmation{headers: headers}}
	stream, err := OpenWithSource(ctx, captureSourceConnection{stream: client}, fixture.spool, fixture.stream.verifier, pipeline.SourceLiveCapture)
	require.NoError(t, err)
	t.Cleanup(stream.cancel)
	require.NoError(t, stream.Send(&data.PacketBatch{}))
	require.Len(t, client.messages, 1)
	require.Equal(t, version, client.messages[0].LiveTcpOriginalsVersion)
	require.Zero(t, client.messages[0].OfflineProvenanceVersion)
	require.Zero(t, client.messages[0].FragmentOriginalsVersion)
	require.Zero(t, client.messages[0].LiveFragmentOriginalsVersion)
	require.Empty(t, client.messages[0].LearnedEvidenceVersions)

	receipt := &data.RawPacketReceipt{Identity: stream.identity, LiveTcpOriginalsVersion: signedVersion}
	require.NoError(t, fixture.signer.Sign(receipt))
	ready := &data.ReliablePacketControl{
		ProtocolVersion: 1, Identity: stream.identity, Receipt: receipt,
		PacketViewProfile: packetwire.OriginalPacketViewProfile, LiveTcpOriginalsVersion: version,
		Control: &data.StreamControl{},
	}
	wire := &rawControlStream{control: ready}
	stream.ReliablePacketService_StreamReliablePacketsClient = wire
	for name, mutate := range map[string]func(*data.ReliablePacketControl){
		"omitted profile":   func(c *data.ReliablePacketControl) { c.LiveTcpOriginalsVersion = 0 },
		"unknown profile":   func(c *data.ReliablePacketControl) { c.LiveTcpOriginalsVersion++ },
		"missing signature": func(c *data.ReliablePacketControl) { c.Receipt = nil },
		"invalid signature": func(c *data.ReliablePacketControl) { c.Receipt.Signature[0] ^= 0xff },
		"wrong signed selection": func(c *data.ReliablePacketControl) {
			c.Receipt.LiveTcpOriginalsVersion = packetwire.LiveTCPFragmentOriginalsVersion - signedVersion
			require.NoError(t, fixture.signer.Sign(c.Receipt))
		},
		"learned evidence": func(c *data.ReliablePacketControl) { c.LearnedEvidenceVersions = []uint32{1} },
		"nested negotiation": func(c *data.ReliablePacketControl) {
			c.Control.LiveTcpOriginalsVersion = version
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := proto.Clone(ready).(*data.ReliablePacketControl)
			mutate(candidate)
			wire.control = candidate
			_, err := stream.Recv()
			require.Error(t, err)
			require.False(t, stream.ready)
			require.Zero(t, stream.liveTCPVersion)
			require.Zero(t, fixture.spool.Status().AckedSequence)
		})
	}
	wire.control = ready
	control, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, version, control.LiveTcpOriginalsVersion)
	_, err = stream.Recv()
	require.ErrorContains(t, err, "changed after readiness")
}

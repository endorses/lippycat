//go:build hunter || all

package packetforwarding

import (
	"bytes"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

type liveFragmentConfirmation struct {
	grpc.ClientStream
	headers metadata.MD
}

func (c liveFragmentConfirmation) Header() (metadata.MD, error) { return c.headers, nil }

func reliableLiveSidecar(t *testing.T) *data.CapturedPacket {
	t.Helper()
	packet := offlineTransportPacket(t)
	packet.LiveFragmentOriginals = &data.LiveFragmentOriginals{Version: packetwire.LiveFragmentOriginalsVersion, CaptureEpoch: "native-activation", PolicyGeneration: 7, OriginalLinkType: packet.LinkType,
		Records: []*data.OfflineFragmentRecord{{Data: packet.Data, Capture: packet.OfflineProvenance.OriginalCapture, PhysicalOrdinal: 5}}}
	packet.OfflineProvenance = nil
	packet.InterfaceName = "eth0"
	packet.OriginalLength = packet.CaptureLength
	return packet
}

func TestReliableLiveFragmentsRequireSignedReadinessAndKeepCustodyBytes(t *testing.T) {
	for _, preparedFile := range []bool{false, true} {
		t.Run(map[bool]string{false: "live only", true: "both storage profiles"}[preparedFile], func(t *testing.T) {
			f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
			require.NoError(t, f.spool.PrepareLiveFragmentOriginals(packetwire.LiveFragmentOriginalsVersion))
			if preparedFile {
				require.NoError(t, f.spool.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
			}
			result, err := f.spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{reliableLiveSidecar(t)}})
			require.NoError(t, err)
			require.True(t, result.Stored)
			digest, err := packetreceipt.BatchDigest(result.Batch)
			require.NoError(t, err)
			_, err = OpenWithSource(t.Context(), nil, f.spool, f.stream.verifier, pipeline.SourceLiveCapture)
			require.ErrorIs(t, err, packetwire.ErrLiveFragmentOriginalsUnsupported, "reject before opening an unversioned stream")

			ctx := streamregistration.Packet.WithGeneration(t.Context(), bytes.Repeat([]byte{1}, streamregistration.GenerationSize))
			outgoing, _ := metadata.FromOutgoingContext(ctx)
			confirmation := streamregistration.Packet.Confirmation(metadata.NewIncomingContext(t.Context(), outgoing))
			client := &captureSourceClient{ClientStream: liveFragmentConfirmation{headers: confirmation}}
			stream, err := OpenWithSource(ctx, captureSourceConnection{stream: client}, f.spool, f.stream.verifier, pipeline.SourceLiveCapture)
			require.NoError(t, err)
			t.Cleanup(stream.cancel)
			require.NoError(t, stream.Send(&data.PacketBatch{}))
			require.Len(t, client.messages, 1)
			open := client.messages[0]
			require.EqualValues(t, 1, open.LiveFragmentOriginalsVersion)
			require.Equal(t, preparedFile, open.OfflineProvenanceVersion != 0)
			require.Equal(t, preparedFile, open.FragmentOriginalsVersion != 0)
			require.Equal(t, preparedFile, open.SessionRetirementVersion != 0)
			require.Empty(t, open.LearnedEvidenceVersions)
			require.ErrorIs(t, stream.Send(result.Batch), packetwire.ErrLiveFragmentOriginalsUnsupported)
			require.Len(t, client.messages, 1)

			receipt := &data.RawPacketReceipt{Identity: stream.identity}
			require.NoError(t, f.signer.Sign(receipt))
			ready := &data.ReliablePacketControl{ProtocolVersion: 1, Identity: stream.identity, PacketViewProfile: open.PacketViewProfile, LiveFragmentOriginalsVersion: open.LiveFragmentOriginalsVersion,
				OfflineProvenanceVersion: open.OfflineProvenanceVersion, FragmentOriginalsVersion: open.FragmentOriginalsVersion, FragmentViewRecipeVersion: open.FragmentViewRecipeVersion, SessionRetirementVersion: open.SessionRetirementVersion, Control: &data.StreamControl{}, Receipt: receipt}
			wire := &rawControlStream{control: ready}
			clientTransport := stream.ReliablePacketService_StreamReliablePacketsClient
			stream.ReliablePacketService_StreamReliablePacketsClient = wire
			for _, mutate := range []func(*data.ReliablePacketControl){
				func(c *data.ReliablePacketControl) { c.LiveFragmentOriginalsVersion = 0 },
				func(c *data.ReliablePacketControl) { c.LiveFragmentOriginalsVersion = 2 },
				func(c *data.ReliablePacketControl) { c.Receipt = nil },
				func(c *data.ReliablePacketControl) { c.Receipt.Signature[0] ^= 0xff },
				func(c *data.ReliablePacketControl) { c.LearnedEvidenceVersions = []uint32{1} },
				func(c *data.ReliablePacketControl) { c.Control.LiveFragmentOriginalsVersion = 1 },
			} {
				candidate := proto.Clone(ready).(*data.ReliablePacketControl)
				mutate(candidate)
				wire.control = candidate
				_, err := stream.Recv()
				require.Error(t, err)
				require.False(t, stream.ready)
				require.Zero(t, stream.liveFragmentVersion)
				require.Zero(t, f.spool.Status().AckedSequence)
				require.Equal(t, 1, f.spool.Status().PendingRecords)
			}
			wire.control = ready
			selected, err := stream.Recv()
			require.NoError(t, err)
			require.EqualValues(t, 1, selected.LiveFragmentOriginalsVersion)
			_, err = stream.Recv()
			require.ErrorContains(t, err, "changed after readiness")
			stream.ReliablePacketService_StreamReliablePacketsClient = clientTransport
			require.NoError(t, stream.Send(result.Batch))
			require.Len(t, client.messages, 2)
			payload := client.messages[1]
			require.False(t, payload.CurrentCapture)
			require.Zero(t, payload.LiveFragmentOriginalsVersion)
			require.True(t, proto.Equal(result.Batch, payload.Batch))
			after, err := packetreceipt.BatchDigest(payload.Batch)
			require.NoError(t, err)
			require.Equal(t, digest, after)
			require.Equal(t, 1, f.spool.Status().PendingRecords)
		})
	}
}

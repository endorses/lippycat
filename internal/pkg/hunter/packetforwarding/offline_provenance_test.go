//go:build hunter || all

package packetforwarding

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func offlineTransportPacket(t *testing.T) *data.CapturedPacket {
	t.Helper()
	raw := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2}
	at := time.Date(2500, 1, 1, 0, 0, 0, 123, time.UTC)
	ci := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw) + 7, InterfaceIndex: 3}
	sidecar, err := packetwire.OfflineProvenanceToProto(packetwire.OfflineProvenance{CaptureEpoch: "physical", ObservationTime: at, ObservationTimeKnown: true, Representation: packetwire.OfflineOriginal, Packet: offline.PacketProvenance{
		Context:    offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureBigEndian, SectionID: 2, InterfaceID: 3, LinkType: uint32(layers.LinkTypeRaw), Snaplen: 65535, TimestampResolutionBase: 2, TimestampResolutionExponent: 10, TimestampOffset: -42},
		SourcePath: "duplicate.pcapng", SourceIndex: 1, PhysicalOrdinal: 17, LogicalSequence: 11, OriginalCapture: ci, EffectiveCapture: ci, OriginalLinkType: layers.LinkTypeRaw, EffectiveLinkType: layers.LinkTypeRaw}})
	require.NoError(t, err)
	return &data.CapturedPacket{Data: raw, LinkType: uint32(layers.LinkTypeRaw), CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length), InterfaceIndex: 3, OfflineProvenance: sidecar}
}

func TestOfflineReadinessRequiresIndependentWholeSelection(t *testing.T) {
	id := &data.RawPacketIdentity{SourceId: "hunter"}
	for name, mutate := range map[string]func(*data.ReliablePacketControl){
		"legacy":                 func(c *data.ReliablePacketControl) { c.OfflineProvenanceVersion = 0 },
		"future":                 func(c *data.ReliablePacketControl) { c.OfflineProvenanceVersion = 2 },
		"no original views":      func(c *data.ReliablePacketControl) { c.PacketViewProfile = 0 },
		"no retirement":          func(c *data.ReliablePacketControl) { c.SessionRetirementVersion = 0 },
		"nested negotiation":     func(c *data.ReliablePacketControl) { c.Control.OfflineProvenanceVersion = 1 },
		"finite fragment recipe": func(c *data.ReliablePacketControl) { c.Control.FragmentViewRecipeVersion = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			c := &data.ReliablePacketControl{ProtocolVersion: 1, Identity: id, PacketViewProfile: 1, RawLinkTypeBits: 32, OfflineProvenanceVersion: 1, SessionRetirementVersion: 1, Control: &data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME}}
			mutate(c)
			s := &Stream{identity: id, offlineOffer: 1, retirementOffer: 1, flow: data.FlowControl_FLOW_PAUSE, ReliablePacketService_StreamReliablePacketsClient: &rawControlStream{control: c}}
			_, err := s.Recv()
			require.Error(t, err)
			require.False(t, s.ready)
			require.Zero(t, s.offlineVersion)
			require.Zero(t, s.packetViewProfile)
			require.Zero(t, s.retirementVersion)
			require.Zero(t, s.rawLinkTypeBits)
			require.Equal(t, data.FlowControl_FLOW_PAUSE, s.flow)
		})
	}
	c := &data.ReliablePacketControl{ProtocolVersion: 1, Identity: id, PacketViewProfile: 1, OfflineProvenanceVersion: 1, SessionRetirementVersion: 1, Control: &data.StreamControl{}}
	wire := &rawControlStream{control: c}
	s := &Stream{identity: id, offlineOffer: 1, retirementOffer: 1, ReliablePacketService_StreamReliablePacketsClient: wire}
	selected, err := s.Recv()
	require.NoError(t, err)
	require.EqualValues(t, 1, selected.OfflineProvenanceVersion)
	require.EqualValues(t, 1, s.OfflineProvenanceVersion())
	c.PacketViewProfile, c.SessionRetirementVersion = 0, 0
	_, err = s.Recv()
	require.Error(t, err, "selection cannot change after readiness")
	require.EqualValues(t, 1, s.OfflineProvenanceVersion())
	c.OfflineProvenanceVersion = 0
	_, err = s.Recv()
	require.NoError(t, err)
	// Understanding the format never permits an unsolicited upgrade of live input.
	s = &Stream{identity: id, ReliablePacketService_StreamReliablePacketsClient: &rawControlStream{control: &data.ReliablePacketControl{ProtocolVersion: 1, Identity: id, OfflineProvenanceVersion: 1, Control: &data.StreamControl{}}}}
	_, err = s.Recv()
	require.Error(t, err)
	require.False(t, s.ready)
}

func TestOfflineRefusalRetainsExactCustodyAndNeverGrantsCurrentCapture(t *testing.T) {
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "hunter", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	require.NoError(t, spool.PrepareOfflineProvenance(1))
	result, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{offlineTransportPacket(t)}})
	require.NoError(t, err)
	digest, err := packetreceipt.BatchDigest(result.Batch)
	require.NoError(t, err)
	id := spool.Identity()
	identity := &data.RawPacketIdentity{SourceId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, DestinationId: id.DestinationID, AckScope: id.AckScope}
	wire := &recordingCaptureSend{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &Stream{identity: identity, spool: spool, packetViewProfile: 1, rawLinkTypeBits: 32, cancel: cancel, ReliablePacketService_StreamReliablePacketsClient: wire}
	_, err = s.SendNext(ctx, func(context.Context) error { return nil }, time.Second)
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
	require.Empty(t, wire.messages)
	require.Nil(t, s.expected)
	require.Equal(t, 1, spool.Status().PendingRecords)
	require.Zero(t, spool.Status().AckedSequence)
	require.Zero(t, spool.Status().DroppedRecords)
	require.NoError(t, spool.Close())
	spool, err = packetspool.Open(config)
	require.NoError(t, err)
	defer func() { require.NoError(t, spool.Close()) }()
	batches, err := spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	// A recovered prepared spool offers the same contract even through a live-configured reconnect.
	client := &captureSourceClient{}
	recovered, err := OpenWithSource(t.Context(), captureSourceConnection{stream: client}, spool, nil, pipeline.SourceLiveCapture)
	require.NoError(t, err)
	defer recovered.cancel()
	require.NoError(t, recovered.Send(&data.PacketBatch{}))
	require.EqualValues(t, 1, client.messages[0].OfflineProvenanceVersion)
	require.EqualValues(t, 1, client.messages[0].SessionRetirementVersion)
	s.spool, s.offlineVersion = spool, 1
	require.NoError(t, s.Send(batches[0]))
	require.Len(t, wire.messages, 1)
	require.False(t, wire.messages[0].CurrentCapture)
	require.True(t, proto.Equal(batches[0], wire.messages[0].Batch))
	after, err := packetreceipt.BatchDigest(wire.messages[0].Batch)
	require.NoError(t, err)
	require.Equal(t, digest, after)
	// Actual file facts remain historical even above this connection's backlog boundary.
	next := proto.Clone(batches[0]).(*data.PacketBatch)
	next.Sequence++
	require.NoError(t, s.Send(next))
	require.False(t, wire.messages[1].CurrentCapture)
	require.Equal(t, 1, spool.Status().PendingRecords)
}

func TestOfflineSourcePreparesStoreBeforeFirstWireOffer(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
	client := &captureSourceClient{}
	s, err := OpenWithSource(t.Context(), captureSourceConnection{stream: client}, f.spool, nil, pipeline.SourcePCAPReplay)
	require.NoError(t, err)
	defer s.cancel()
	require.EqualValues(t, 1, f.spool.OfflineProvenanceVersion())
	require.NoError(t, s.Send(&data.PacketBatch{}))
	require.Len(t, client.messages, 1)
	require.EqualValues(t, 1, client.messages[0].OfflineProvenanceVersion)
}

func TestOfflinePreparationFailureDoesNotOpenTransport(t *testing.T) {
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "hunter", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	require.NoError(t, spool.Close())
	// A nil connection would panic if RPC construction preceded durable preparation.
	stream, err := OpenWithSource(t.Context(), nil, spool, nil, pipeline.SourcePCAPReplay)
	require.ErrorIs(t, err, packetspool.ErrClosed)
	require.Nil(t, stream)
}

func TestPreparedFragmentStoreRequiresAuthenticatedReadiness(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
	f.enqueue(t, 7)
	require.NoError(t, f.spool.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
	client := &captureSourceClient{}
	recovered, err := OpenWithSource(t.Context(), captureSourceConnection{stream: client}, f.spool, f.stream.verifier, pipeline.SourceLiveCapture)
	require.NoError(t, err)
	defer recovered.cancel()
	require.NoError(t, recovered.Send(&data.PacketBatch{}))
	require.Len(t, client.messages, 1)
	require.EqualValues(t, 1, client.messages[0].FragmentOriginalsVersion)
	require.EqualValues(t, 1, client.messages[0].FragmentViewRecipeVersion)
	batches, err := f.spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	require.ErrorIs(t, recovered.Send(batches[0]), errRegistrationNotReady)
	require.Len(t, client.messages, 1)

	receipt := &data.RawPacketReceipt{Identity: recovered.identity}
	require.NoError(t, f.signer.Sign(receipt))
	control := &data.ReliablePacketControl{ProtocolVersion: 1, Identity: recovered.identity, PacketViewProfile: 1, OfflineProvenanceVersion: 1, SessionRetirementVersion: 1, Receipt: receipt, Control: &data.StreamControl{}}
	recovered.ReliablePacketService_StreamReliablePacketsClient = &rawControlStream{control: control}
	_, err = recovered.Recv()
	require.ErrorIs(t, err, packetwire.ErrFragmentOriginalsUnsupported)
	control.FragmentOriginalsVersion = 1
	_, err = recovered.Recv()
	require.ErrorIs(t, err, packetwire.ErrFragmentViewRecipeUnsupported)
	control.FragmentViewRecipeVersion = 1
	control.Receipt = nil
	_, err = recovered.Recv()
	require.ErrorIs(t, err, packetwire.ErrFragmentOriginalsUnsupported)
	require.False(t, recovered.ready)
	require.Zero(t, f.spool.Status().AckedSequence)
	require.Equal(t, 1, f.spool.Status().PendingRecords)

	control.Receipt = receipt
	selected, err := recovered.Recv()
	require.NoError(t, err)
	require.EqualValues(t, 1, selected.FragmentOriginalsVersion)
	require.EqualValues(t, 1, selected.FragmentViewRecipeVersion)
	_, err = recovered.Recv()
	require.ErrorContains(t, err, "changed after readiness")
}

package upstream

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func testOfflineTCPRelayOpen() *data.BestEffortReplayRelayOpen {
	open := testReplayRelayOpen(0, 0)
	open.OfflineTcpOriginalsVersion = packetwire.OfflineTCPOriginalsVersion
	return open
}

func TestOfflineTCPReplayRelayRegistration(t *testing.T) {
	for _, test := range []struct {
		name             string
		baseVersion      uint32
		tcpVersion       uint32
		authenticated    bool
		wantRegistration bool
	}{
		{"selected", 1, 1, true, true},
		{"ordinary finite route", 1, 0, true, true},
		{"no finite route", 0, 1, true, false},
		{"future TCP version", 1, 2, true, false},
		{"insecure unsolicited selection", 0, 1, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newReplayRelayFixture(test.baseVersion)
			f.registration.OfflineTcpOriginalsVersion = test.tcpVersion
			var manager *Manager
			if test.authenticated {
				manager = startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, time.Second)
			} else {
				manager = startPacketRegistrationService(t, f.packetRegistrationService)
			}
			require.False(t, manager.SupportsOfflineTCPOriginals())
			err := manager.connectAndRegister()
			if test.authenticated {
				require.Equal(t, packetwire.OfflineTCPOriginalsVersion, f.offlineTCPReplayOffer.Load())
			} else {
				require.Zero(t, f.offlineTCPReplayOffer.Load())
			}
			if !test.wantRegistration {
				require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
				require.False(t, manager.IsConnected())
				require.False(t, manager.SupportsOfflineTCPOriginals())
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.tcpVersion != 0, manager.SupportsOfflineTCPOriginals())
			if test.tcpVersion == 0 {
				relay, _, err := manager.OpenBestEffortReplayRelay(t.Context(), testOfflineTCPRelayOpen(), ReplayRelayRoute{})
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
				require.Nil(t, relay)
				require.Empty(t, f.opens)
			}
		})
	}
}

func TestOfflineTCPReplayRelayProfileRemainsPinnedAfterReadiness(t *testing.T) {
	for _, test := range []struct {
		name           string
		request        uint32
		ready          uint32
		unexpectedLate bool
	}{
		{"readiness downgrade", 1, 0, false},
		{"unsolicited readiness", 0, 1, false},
		{"late TCP profile", 1, 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newReplayRelayFixture(1)
			f.registration.OfflineTcpOriginalsVersion = packetwire.OfflineTCPOriginalsVersion
			f.serve = func(stream data.RelayDataService_StreamRelayPacketsServer, open *data.RelayPacketMessage) error {
				ready := replayRelayReady(open)
				ready.OfflineTcpOriginalsVersion = test.ready
				if err := stream.Send(ready); err != nil {
					return err
				}
				if test.unexpectedLate {
					return stream.Send(&data.StreamControl{AckSequence: 1, OfflineTcpOriginalsVersion: 1})
				}
				return nil
			}
			manager := startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, time.Second)
			require.NoError(t, manager.connectAndRegister())
			open := testOfflineTCPRelayOpen()
			open.OfflineTcpOriginalsVersion = test.request
			relay, _, err := manager.OpenBestEffortReplayRelay(t.Context(), open, ReplayRelayRoute{})
			if test.unexpectedLate {
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, relay.Close()) })
				_, err = relay.Recv()
			} else {
				require.Nil(t, relay)
			}
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			require.Empty(t, f.payloads)
		})
	}
}

func TestOfflineTCPReplayRelayHandsOffPhysicalRecordsAndJoinsEOF(t *testing.T) {
	f := newReplayRelayFixture(1)
	f.registration.OfflineTcpOriginalsVersion = packetwire.OfflineTCPOriginalsVersion
	manager := startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, time.Second)
	require.NoError(t, manager.connectAndRegister())
	open := testOfflineTCPRelayOpen()
	relay, ack, err := manager.OpenBestEffortReplayRelay(t.Context(), open, ReplayRelayRoute{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, relay.Close()) })
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, ack.OfflineTcpOriginalsVersion)
	require.True(t, proto.Equal(open, (<-f.opens).GetBestEffortReplayOpen()))

	batch := testOfflineTCPRelayBatch(t, open)
	invalid := proto.Clone(batch).(*data.PacketBatch)
	invalid.Packets[0].OfflineTcpOriginals.Records[0].Capture = nil
	require.Error(t, relay.Send(invalid))
	require.Empty(t, f.payloads)
	invalid = proto.Clone(batch).(*data.PacketBatch)
	invalid.SignedCapturePolicy = []byte{1}
	require.ErrorIs(t, relay.Send(invalid), packetwire.ErrOfflineTCPOriginalsUnsupported)
	require.Empty(t, f.payloads)
	invalid.SignedCapturePolicy, err = proto.Marshal(&management.SignedPolicySnapshot{Snapshot: &management.PolicySnapshot{OwnerKind: "li"}})
	require.NoError(t, err)
	require.ErrorIs(t, relay.Send(invalid), packetwire.ErrOfflineTCPOriginalsUnsupported)
	require.Empty(t, f.payloads)
	batch.SignedCapturePolicy, err = proto.Marshal(&management.SignedPolicySnapshot{Snapshot: &management.PolicySnapshot{OwnerKind: "shared"}})
	require.NoError(t, err)
	require.NoError(t, relay.Send(batch))
	handedOff := <-f.payloads
	require.True(t, proto.Equal(&data.RelayPacketMessage{ProtocolVersion: 1, RelayId: "relay", Batch: batch}, handedOff))

	require.NoError(t, relay.CloseSend())
	flow, err := relay.Recv()
	require.NoError(t, err)
	require.Zero(t, flow.AckSequence)
	ack, err = relay.Recv()
	require.NoError(t, err)
	require.Equal(t, batch.Sequence, ack.AckSequence)
	_, err = relay.Recv()
	require.ErrorIs(t, err, io.EOF)
	require.True(t, manager.SupportsOfflineTCPOriginals())

	ordinary, _, err := manager.OpenBestEffortReplayRelay(t.Context(), testReplayRelayOpen(0, 0), relay.Route())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ordinary.Close()) })
	require.ErrorIs(t, ordinary.Send(batch), packetwire.ErrOfflineTCPOriginalsUnsupported)
	require.Empty(t, f.payloads)
}

func testOfflineTCPRelayBatch(t *testing.T, open *data.BestEffortReplayRelayOpen) *data.PacketBatch {
	t.Helper()
	link := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	tcp := &layers.TCP{SrcPort: 5060, DstPort: 5060, Seq: 1}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	payload := []byte("INVITE sip:relay@example.test SIP/2.0\r\nCall-ID: relay-test\r\nContent-Length: 0\r\n\r\n")
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, link, ip, tcp, gopacket.Payload(payload)))
	batch := testReplayRelayBatch(open)
	p := batch.Packets[0]
	p.Data, p.LinkType = buf.Bytes(), uint32(layers.LinkTypeEthernet)
	p.CaptureLength, p.OriginalLength = uint32(len(p.Data)), uint32(len(p.Data))
	p.Metadata = &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "relay-test", Method: "INVITE"}}
	p.OfflineFragmentOriginals = nil
	facts := &data.OfflineCaptureInfo{Timestamp: &data.OfflineCaptureTime{Seconds: 2}, CaptureLength: p.CaptureLength, OriginalLength: p.OriginalLength}
	p.OfflineProvenance.OriginalCapture, p.OfflineProvenance.EffectiveCapture = facts, facts
	p.OfflineProvenance.OriginalLinkType, p.OfflineProvenance.EffectiveLinkType, p.OfflineProvenance.Context.LinkType = p.LinkType, p.LinkType, p.LinkType
	p.OfflineTcpOriginals = &data.OfflineTCPOriginals{
		Version: packetwire.OfflineTCPOriginalsVersion,
		Records: []*data.OfflineTCPRecord{{Data: p.Data, Capture: facts}},
	}
	return batch
}

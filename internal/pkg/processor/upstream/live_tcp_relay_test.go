package upstream

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestBestEffortLiveTCPRelayRegistrationIsIndependent(t *testing.T) {
	for _, test := range []struct {
		name                string
		tcp, fragment, view uint32
		mtls, accepted      bool
	}{
		{"independent TCP selection", 1, 0, 1, true, true},
		{"fragment-only peer", 0, 1, 1, true, true},
		{"future TCP selection", 2, 0, 1, true, false},
		{"missing original view", 1, 0, 0, true, false},
		{"insecure unsolicited selection", 1, 0, 1, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newLiveRelayFixture(test.fragment, nil)
			f.registration.BestEffortLiveTcpOriginalsVersion = test.tcp
			f.registration.PacketViewProfile = test.view
			var manager *Manager
			if test.mtls {
				manager = startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, time.Second)
			} else {
				manager = startPacketRegistrationService(t, f.packetRegistrationService)
			}
			require.False(t, manager.SupportsBestEffortLiveTCPOriginals())
			err := manager.connectAndRegister()
			if !test.accepted {
				require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
				require.False(t, manager.IsConnected())
				require.False(t, manager.SupportsBestEffortLiveTCPOriginals())
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.tcp != 0, manager.SupportsBestEffortLiveTCPOriginals())
			if test.tcp == 0 {
				relay, err := manager.OpenLiveTCPRelay(t.Context(), "origin")
				require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
				require.Nil(t, relay)
				require.Empty(t, f.opens)
			}
			manager.Disconnect()
			require.False(t, manager.SupportsBestEffortLiveTCPOriginals())
		})
	}
}

func TestBestEffortLiveTCPRelayRejectsIncompatibleReadiness(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*data.StreamControl)
	}{
		{"omitted TCP profile", func(ack *data.StreamControl) { ack.LiveTcpOriginalsVersion = 0 }},
		{"mixed fragment profile", func(ack *data.StreamControl) { ack.LiveFragmentOriginalsVersion = 1 }},
		{"file provenance", func(ack *data.StreamControl) { ack.OfflineProvenanceVersion = 1 }},
		{"learned evidence", func(ack *data.StreamControl) { ack.LearnedEvidenceVersions = []uint32{1} }},
		{"positive sequence", func(ack *data.StreamControl) { ack.AckSequence = 1 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			ready := &data.StreamControl{PacketViewProfile: 1, LiveTcpOriginalsVersion: 1, RawLinkTypeBits: 32}
			test.edit(ready)
			f := newLiveRelayFixture(0, ready)
			f.registration.BestEffortLiveTcpOriginalsVersion = 1
			manager := startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, time.Second)
			require.NoError(t, manager.connectAndRegister())
			relay, err := manager.OpenLiveTCPRelay(t.Context(), "origin")
			require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
			require.Nil(t, relay)
			require.Empty(t, f.payloads)
		})
	}
}

func TestBestEffortLiveTCPRelayDeliveryAndLateProfile(t *testing.T) {
	f := newLiveRelayFixture(0, &data.StreamControl{PacketViewProfile: 1, LiveTcpOriginalsVersion: 1, RawLinkTypeBits: 8})
	f.registration.BestEffortLiveTcpOriginalsVersion = 1
	manager := startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, time.Second)
	var handedOff atomic.Uint64
	manager.config.RecordPacketHandoff = func(packets uint64) { handedOff.Add(packets) }
	require.NoError(t, manager.connectAndRegister())
	relay, err := manager.OpenLiveTCPRelay(t.Context(), "origin")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, relay.CloseSend()) })
	open := &data.RelayPacketMessage{RelayId: "relay", ProtocolVersion: 1, PacketViewProfile: 1, RawLinkTypeBits: 32, LiveTcpOriginalsVersion: 1, LiveTcpOrigin: "origin"}
	require.True(t, proto.Equal(open, <-f.opens))
	require.EqualValues(t, 8, relay.RawLinkTypeBits())

	batch := testLiveTCPRelayBatch(t)
	for _, edit := range []func(*data.PacketBatch){
		func(b *data.PacketBatch) { b.HunterId = "other" },
		func(b *data.PacketBatch) { b.Sequence = 0 },
		func(b *data.PacketBatch) { b.LearnedEvidenceVersions = []uint32{1} },
		func(b *data.PacketBatch) {
			b.MonitorEventAnalysis = data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_CLIENT_REQUIRED
		},
		func(b *data.PacketBatch) { b.Packets[0].CaptureSelectionProof = []byte{1} },
		func(b *data.PacketBatch) { b.Packets[0].LiveFragmentOriginals = new(data.LiveFragmentOriginals) },
		func(b *data.PacketBatch) { b.Packets[0].LiveTcpOriginals.Records[0].Capture = nil },
	} {
		invalid := proto.CloneOf(batch)
		edit(invalid)
		require.Error(t, relay.Send(invalid))
	}
	require.Zero(t, handedOff.Load())
	require.Empty(t, f.payloads)
	require.NoError(t, relay.Send(batch))
	ack, err := relay.Recv()
	require.NoError(t, err)
	require.Equal(t, batch.Sequence, ack.AckSequence)
	require.True(t, proto.Equal(&data.RelayPacketMessage{RelayId: "relay", ProtocolVersion: 1, Batch: batch}, <-f.payloads))
	ordinary := proto.CloneOf(batch)
	ordinary.Sequence = 3
	ordinary.Packets[0].LiveTcpOriginals = nil
	require.NoError(t, relay.Send(ordinary))
	_, err = relay.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.ErrorContains(t, err, "negotiation changed")
	require.EqualValues(t, 2, handedOff.Load())
}

func testLiveTCPRelayBatch(t *testing.T) *data.PacketBatch {
	t.Helper()
	batch := testOfflineTCPRelayBatch(t, testOfflineTCPRelayOpen())
	batch.ProducerSessionId, batch.CaptureEpoch = "", ""
	p := batch.Packets[0]
	record := p.OfflineTcpOriginals.Records[0]
	p.OfflineProvenance, p.OfflineTcpOriginals = nil, nil
	p.InterfaceName = "capture0"
	p.LiveTcpOriginals = &data.LiveTCPOriginals{
		Version: 1, CaptureEpoch: "live-epoch", PolicyGeneration: 1, OriginalLinkType: p.LinkType,
		Records: []*data.LiveTCPRecord{{Data: record.Data, Capture: record.Capture}},
	}
	return batch
}

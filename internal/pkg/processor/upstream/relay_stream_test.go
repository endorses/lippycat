package upstream

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
)

func TestOrdinaryRelayRejectsOfflineTCPOriginalsAtReadiness(t *testing.T) {
	f := newReplayRelayFixture(packetwire.BestEffortReplayRelayVersion)
	f.registration.OfflineTcpOriginalsVersion = packetwire.OfflineTCPOriginalsVersion
	f.relayHandler = func(stream data.RelayDataService_StreamRelayPacketsServer) error {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		return stream.Send(&data.StreamControl{OfflineTcpOriginalsVersion: packetwire.OfflineTCPOriginalsVersion})
	}
	manager := startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, time.Second)
	require.ErrorIs(t, manager.connectAndRegister(), packetwire.ErrOfflineTCPOriginalsUnsupported)
	require.False(t, manager.IsConnected())
}

func TestOrdinaryRelayRejectsLiveTCPOriginalsAtReadiness(t *testing.T) {
	f := newReplayRelayFixture(packetwire.BestEffortReplayRelayVersion)
	f.relayHandler = func(stream data.RelayDataService_StreamRelayPacketsServer) error {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		return stream.Send(&data.StreamControl{LiveTcpOriginalsVersion: packetwire.LiveTCPOriginalsVersion})
	}
	manager := startAuthenticatedPacketRegistrationService(t, f.packetRegistrationService, time.Second)
	require.ErrorIs(t, manager.connectAndRegister(), packetwire.ErrLiveTCPOriginalsUnsupported)
	require.False(t, manager.IsConnected())
}

type ordinaryRelayControlSource struct {
	data.RelayDataService_StreamRelayPacketsClient
	control *data.StreamControl
}

func (s ordinaryRelayControlSource) Recv() (*data.StreamControl, error) {
	return s.control, nil
}

func TestOrdinaryRelayRejectsOfflineTCPOriginalsAfterReadiness(t *testing.T) {
	stream := &relayStream{RelayDataService_StreamRelayPacketsClient: ordinaryRelayControlSource{
		control: &data.StreamControl{AckSequence: 4, OfflineTcpOriginalsVersion: packetwire.OfflineTCPOriginalsVersion},
	}}
	control, err := stream.Recv()
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
	require.Nil(t, control)
}

func TestOrdinaryRelayRejectsLiveTCPOriginalsAfterReadiness(t *testing.T) {
	stream := &relayStream{RelayDataService_StreamRelayPacketsClient: ordinaryRelayControlSource{
		control: &data.StreamControl{AckSequence: 4, LiveTcpOriginalsVersion: packetwire.LiveTCPOriginalsVersion},
	}}
	control, err := stream.Recv()
	require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
	require.Nil(t, control)
}

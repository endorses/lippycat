//go:build hunter || all

package connection

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func TestLiveFragmentRegistrationRequiresExactVersionAndScope(t *testing.T) {
	for _, test := range []struct {
		name             string
		version, binding uint32
		file, view       uint32
		ok               bool
	}{
		{"legacy", 0, 1, 0, 1, false}, {"future", 2, 1, 0, 1, false}, {"missing binding", 1, 0, 0, 1, false},
		{"file profile", 1, 1, 1, 1, false}, {"missing original view", 1, 1, 0, 0, false}, {"coherent", 1, 1, 0, 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, client := newLegacyProcessorManager("packets", false)
			m.config.VoIPMode, m.config.PreserveLiveFragmentOriginals = true, true
			m.config.TLSEnabled, m.config.TLSCertFile, m.config.TLSKeyFile = true, "cert.pem", "key.pem"
			client.response = &management.RegistrationResponse{Accepted: true, AssignedId: m.config.HunterID, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
				PacketViewProfile: test.view, OfflineProvenanceVersion: test.file, LiveFragmentOriginalsVersion: test.version, PacketStreamRegistrationVersion: test.binding}
			if test.binding != 0 {
				client.response.PacketStreamGeneration = make([]byte, streamregistration.GenerationSize)
			}
			err := m.register()
			require.Equal(t, packetwire.LiveFragmentOriginalsVersion, client.request.LiveFragmentOriginalsVersion)
			require.Zero(t, client.request.OfflineProvenanceVersion)
			if !test.ok {
				require.ErrorIs(t, err, packetwire.ErrLiveFragmentOriginalsUnsupported)
				require.Nil(t, m.registration)
				return
			}
			require.NoError(t, err)
			probe, replay, err := m.packetStreamProbe(nil)
			require.NoError(t, err)
			require.Nil(t, replay)
			require.Empty(t, probe.Packets)
			require.Empty(t, probe.LearnedEvidenceVersions)
		})
	}

	for _, control := range []*data.StreamControl{
		{LiveFragmentOriginalsVersion: packetwire.LiveFragmentOriginalsVersion},
		{OfflineTcpOriginalsVersion: packetwire.OfflineTCPOriginalsVersion},
	} {
		wire := &widthProbeStream{control: control}
		stream := &liveFragmentStream{DataService_StreamPacketsClient: wire, bits: packetwire.FullLinkTypeBits}
		_, err := stream.Recv()
		require.ErrorContains(t, err, "changed after readiness")
	}
}

func TestReliableRegistrationOffersStoredLiveAndFileProfiles(t *testing.T) {
	m, client := newLegacyProcessorManager("packets", false)
	m.config.OpenPacketStream = func(context.Context, context.Context, grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
		return nil, nil
	}
	m.config.PreserveLiveFragmentOriginals = true
	m.config.PreserveFragmentOriginals = true
	m.config.TLSEnabled, m.config.TLSCertFile, m.config.TLSKeyFile = true, "cert.pem", "key.pem"
	client.response = &management.RegistrationResponse{
		Accepted: true, AssignedId: m.config.HunterID, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
		PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		FragmentOriginalsVersion: packetwire.FragmentOriginalsVersion, FragmentViewRecipeVersion: packetwire.FragmentViewRecipeVersion,
		LiveFragmentOriginalsVersion:    packetwire.LiveFragmentOriginalsVersion,
		PacketStreamRegistrationVersion: streamregistration.Version, PacketStreamGeneration: make([]byte, streamregistration.GenerationSize),
	}

	require.NoError(t, m.register())
	require.True(t, client.request.ReliableLiveFragmentCapture)
	require.True(t, client.request.ReliableFragmentReplay)
	require.Equal(t, packetwire.LiveFragmentOriginalsVersion, client.request.LiveFragmentOriginalsVersion)
	require.Equal(t, packetwire.OfflineProvenanceVersion, client.request.OfflineProvenanceVersion)
}

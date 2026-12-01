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
	"google.golang.org/grpc/metadata"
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
		{LiveTcpOriginalsVersion: packetwire.LiveTCPOriginalsVersion},
	} {
		wire := &widthProbeStream{control: control}
		stream := &liveOriginalsStream{DataService_StreamPacketsClient: wire, bits: packetwire.FullLinkTypeBits}
		_, err := stream.Recv()
		require.ErrorContains(t, err, "changed after readiness")
	}
}

func TestLiveTCPOriginalsRequireExactRegistrationAndReadiness(t *testing.T) {
	t.Run("v1", func(t *testing.T) {
		checkLiveTCPOriginalsRegistrationAndReadiness(t, packetwire.LiveTCPOriginalsVersion, packetwire.LiveTCPFragmentOriginalsVersion)
	})
	t.Run("v2", func(t *testing.T) {
		checkLiveTCPOriginalsRegistrationAndReadiness(t, packetwire.LiveTCPFragmentOriginalsVersion, packetwire.LiveTCPOriginalsVersion)
	})
}

func checkLiveTCPOriginalsRegistrationAndReadiness(t *testing.T, version, otherVersion uint32) {
	t.Helper()
	for _, row := range []struct {
		name                string
		offered             bool
		selected, readiness uint32
		registration, ready bool
	}{
		{"unsolicited registration", false, version, 0, false, false},
		{"legacy registration", true, 0, 0, false, false},
		{"different registration", true, otherVersion, 0, false, false},
		{"unsolicited readiness", false, 0, version, true, false},
		{"legacy readiness", true, version, 0, true, false},
		{"different readiness", true, version, otherVersion, true, false},
		{"exact", true, version, version, true, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			m, client := newLegacyProcessorManager("packets", false)
			m.connCtx = t.Context()
			m.config.VoIPMode, m.config.PreserveLiveTCPOriginals = true, row.offered
			m.config.PreserveFragmentedTCPOriginals = row.offered && version == packetwire.LiveTCPFragmentOriginalsVersion
			m.config.TLSEnabled, m.config.TLSCertFile, m.config.TLSKeyFile = true, "cert.pem", "key.pem"
			client.response = &management.RegistrationResponse{
				Accepted: true, AssignedId: m.config.HunterID, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
				PacketViewProfile: packetwire.OriginalPacketViewProfile, LiveTcpOriginalsVersion: row.selected,
				RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketStreamRegistrationVersion: streamregistration.Version,
				PacketStreamGeneration: make([]byte, streamregistration.GenerationSize),
			}
			err := m.register()
			require.Equal(t, row.offered, client.request.GetLiveTcpOriginalsVersion() == version)
			if row.offered {
				require.Zero(t, client.request.GetOfflineProvenanceVersion())
				require.Zero(t, client.request.GetOfflineTcpOriginalsVersion())
			}
			if !row.registration {
				require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
				require.Nil(t, m.registration)
				return
			}
			require.NoError(t, err)
			wire := &widthProbeStream{headers: metadata.Pairs("lippycat-packet-stream-registration", "1"), control: &data.StreamControl{
				RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile, LiveTcpOriginalsVersion: row.readiness,
			}}
			m.dataClient = &widthProbeClient{stream: wire}
			err = m.startStreaming()
			require.Len(t, wire.sent, 1)
			require.Empty(t, wire.sent[0].Packets)
			require.Empty(t, wire.sent[0].CaptureEpoch)
			if row.offered {
				require.Empty(t, wire.sent[0].LearnedEvidenceVersions)
			}
			if !row.ready {
				require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
				require.Nil(t, m.firstControl)
				return
			}
			require.NoError(t, err)
			stream, ok := m.stream.(*liveOriginalsStream)
			require.True(t, ok)
			require.Equal(t, version, stream.LiveTCPOriginalsVersion())
			require.Zero(t, stream.LiveFragmentOriginalsVersion())
			wire.control = &data.StreamControl{LiveTcpOriginalsVersion: version}
			_, err = stream.Recv()
			require.ErrorContains(t, err, "changed after readiness")
		})
	}
}

func TestReliableRegistrationOffersStoredLiveAndFileProfiles(t *testing.T) {
	m, client := newLegacyProcessorManager("packets", false)
	m.config.OpenPacketStream = func(context.Context, context.Context, grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
		return nil, nil
	}
	m.config.PreserveLiveFragmentOriginals = true
	m.config.PreserveFragmentOriginals = true
	m.config.PreserveTCPOriginals = true
	m.config.TLSEnabled, m.config.TLSCertFile, m.config.TLSKeyFile = true, "cert.pem", "key.pem"
	client.response = &management.RegistrationResponse{
		Accepted: true, AssignedId: m.config.HunterID, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
		PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		FragmentOriginalsVersion: packetwire.FragmentOriginalsVersion, FragmentViewRecipeVersion: packetwire.FragmentViewRecipeVersion,
		LiveFragmentOriginalsVersion:    packetwire.LiveFragmentOriginalsVersion,
		OfflineTcpOriginalsVersion:      packetwire.OfflineTCPOriginalsVersion,
		PacketStreamRegistrationVersion: streamregistration.Version, PacketStreamGeneration: make([]byte, streamregistration.GenerationSize),
	}

	require.NoError(t, m.register())
	require.True(t, client.request.ReliableLiveFragmentCapture)
	require.True(t, client.request.ReliableFragmentReplay)
	require.True(t, client.request.ReliableOfflineTcpOriginals)
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, client.request.OfflineTcpOriginalsVersion)
	require.Equal(t, packetwire.LiveFragmentOriginalsVersion, client.request.LiveFragmentOriginalsVersion)
	require.Equal(t, packetwire.OfflineProvenanceVersion, client.request.OfflineProvenanceVersion)
}

func TestReliableLiveTCPFragmentedRegistrationOffersOnlyLiveV2(t *testing.T) {
	m, client := newLegacyProcessorManager("packets", false)
	m.config.OpenPacketStream = func(context.Context, context.Context, grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
		t.Fatal("registration must precede raw stream opening")
		return nil, nil
	}
	m.config.VoIPMode = true
	m.config.PreserveLiveTCPOriginals, m.config.PreserveFragmentedTCPOriginals = true, true
	m.config.TLSEnabled, m.config.TLSCertFile, m.config.TLSKeyFile = true, "cert.pem", "key.pem"
	version := packetwire.LiveTCPFragmentOriginalsVersion
	client.response = &management.RegistrationResponse{
		Accepted: true, AssignedId: m.config.HunterID, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
		PacketViewProfile: packetwire.OriginalPacketViewProfile, LiveTcpOriginalsVersion: version,
		RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketStreamRegistrationVersion: streamregistration.Version,
		PacketStreamGeneration: make([]byte, streamregistration.GenerationSize),
	}
	require.NoError(t, m.register())
	require.True(t, client.request.ReliableLiveTcpCapture)
	require.Equal(t, version, client.request.GetLiveTcpOriginalsVersion())
	require.Zero(t, client.request.GetOfflineProvenanceVersion())
	require.Zero(t, client.request.GetOfflineTcpOriginalsVersion())
	require.Zero(t, client.request.GetFragmentOriginalsVersion())
	require.Zero(t, client.request.GetLiveFragmentOriginalsVersion())
	m.config.PreserveLiveFragmentOriginals = true
	require.ErrorIs(t, m.register(), packetwire.ErrLiveTCPOriginalsUnsupported)
}

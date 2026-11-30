package upstream

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"os"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

func TestReliableRelayLiveFragmentRegistration(t *testing.T) {
	token := bytes.Repeat([]byte{1}, streamregistration.GenerationSize)
	for _, test := range []struct {
		name                    string
		version, view, expected uint32
		authenticated, accepted bool
	}{
		{"authenticated live only", 1, 1, 1, true, true},
		{"legacy selection", 0, 0, 1, true, true},
		{"no credentials", 1, 1, 0, false, false},
		{"future version", 2, 1, 1, true, false},
		{"missing original view", 1, 0, 1, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &packetRegistrationService{expected: token, candidateService: candidateService{registration: &management.ProcessorRegistrationResponse{
				Accepted: true, RawRelayVersion: 1, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS, PacketStreamRegistrationVersion: streamregistration.Version, PacketStreamGeneration: token,
				PacketViewProfile: test.view, LiveFragmentOriginalsVersion: test.version,
			}}}
			config := Config{ProcessorID: "relay", ListenAddress: "localhost:55555"}
			var opts []grpc.ServerOption
			if test.authenticated {
				security := eventDestinationConfig(t)
				config.TLSEnabled = true
				config.TLSCAFile, config.TLSCertFile, config.TLSKeyFile = security.TLSCAFile, security.TLSCertFile, security.TLSKeyFile
				pair, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile)
				require.NoError(t, err)
				payload, err := os.ReadFile(config.TLSCAFile)
				require.NoError(t, err)
				roots := x509.NewCertPool()
				require.True(t, roots.AppendCertsFromPEM(payload))
				opts = append(opts, grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})))
			}
			config.Failover.AttemptTimeout = 3 * time.Second
			manager := startPacketRegistrationServiceWithConfig(t, service, config, opts...)
			err := manager.connectAndRegister()
			require.Equal(t, test.expected, service.liveOffer.Load())
			if !test.accepted {
				require.ErrorIs(t, err, packetwire.ErrLiveFragmentOriginalsUnsupported)
				require.False(t, manager.IsConnected())
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.version, manager.generation.registrationLiveFragments)
			require.Zero(t, manager.generation.registrationFragments)
			require.Zero(t, manager.generation.registrationOffline)
		})
	}
}

func TestReliableRelayLiveFragmentReadiness(t *testing.T) {
	ctx := streamregistration.Packet.WithGeneration(t.Context(), bytes.Repeat([]byte{1}, streamregistration.GenerationSize))
	outgoing, _ := metadata.FromOutgoingContext(ctx)
	headers := streamregistration.Packet.Confirmation(metadata.NewIncomingContext(t.Context(), outgoing))
	open := &data.ReliablePacketMessage{PacketViewProfile: 1, LiveFragmentOriginalsVersion: 1}
	for _, test := range []struct {
		name                                   string
		registered, offered, selected, view    uint32
		offerLearned, readyLearned, nestedLive bool
		wantOpen, wantReady                    bool
	}{
		{"confirmed", 1, 1, 1, 1, false, false, false, true, true},
		{"ordinary on capable route", 1, 0, 0, 1, true, true, false, true, true},
		{"not registered", 0, 1, 1, 1, false, false, false, false, false},
		{"future offer", 1, 2, 1, 1, false, false, false, false, false},
		{"offer learned", 1, 1, 1, 1, true, false, false, false, false},
		{"unsolicited readiness", 1, 0, 1, 1, false, false, false, true, false},
		{"downgraded readiness", 1, 1, 0, 1, false, false, false, true, false},
		{"future readiness", 1, 1, 2, 1, false, false, false, true, false},
		{"unconfirmed original view", 1, 1, 1, 0, false, false, false, true, false},
		{"select learned", 1, 1, 1, 1, false, true, false, true, false},
		{"nested selection", 1, 1, 1, 1, false, false, true, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			sink := &fragmentReliableSink{headers: headers}
			sink.control = &data.ReliablePacketControl{PacketViewProfile: test.view, LiveFragmentOriginalsVersion: test.selected}
			if test.readyLearned {
				sink.control.LearnedEvidenceVersions = []uint32{1}
			}
			if test.nestedLive {
				sink.control.Control = &data.StreamControl{LiveFragmentOriginalsVersion: 1}
			}
			stream := &reliableGenerationStream{ReliablePacketService_StreamReliablePacketsClient: sink, registrationCtx: ctx, registrationBits: 32, registrationProfile: 1, registrationLiveFragments: test.registered}
			message := proto.Clone(open).(*data.ReliablePacketMessage)
			message.LiveFragmentOriginalsVersion = test.offered
			if test.offerLearned {
				message.LearnedEvidenceVersions = []uint32{1}
			}
			batch := &data.ReliablePacketMessage{Batch: reliableRelayLiveFragmentBatch()}
			require.Error(t, stream.Send(batch))
			if !test.wantOpen {
				require.ErrorIs(t, stream.Send(message), packetwire.ErrLiveFragmentOriginalsUnsupported)
				require.Empty(t, sink.sent)
				require.False(t, stream.opened)
				return
			}
			require.NoError(t, stream.Send(message))
			require.Error(t, stream.Send(batch))
			_, err := stream.Recv()
			if !test.wantReady {
				require.Error(t, err)
				require.Zero(t, stream.selectedLiveFragments)
				require.Error(t, stream.Send(batch))
				require.Len(t, sink.sent, 1)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.selected, stream.selectedLiveFragments)
			require.Zero(t, stream.OfflineProvenanceVersion())
			if test.selected == 0 {
				require.ErrorIs(t, stream.Send(batch), packetwire.ErrLiveFragmentOriginalsUnsupported)
				require.Len(t, sink.sent, 1)
				return
			}
			before := proto.Clone(batch.Batch)
			require.NoError(t, stream.Send(batch))
			require.Same(t, batch, sink.sent[1])
			require.True(t, proto.Equal(before, sink.sent[1].Batch))
			malformed := proto.Clone(batch).(*data.ReliablePacketMessage)
			malformed.Batch.Packets[0].LiveFragmentOriginals.Records[0].Data = nil
			require.Error(t, stream.Send(malformed))
			require.ErrorIs(t, stream.Send(&data.ReliablePacketMessage{Batch: batch.Batch, CurrentCapture: true}), packetwire.ErrLiveFragmentOriginalsUnsupported)
			require.ErrorIs(t, stream.Send(message), packetwire.ErrLiveFragmentOriginalsUnsupported)
			require.ErrorIs(t, stream.Send(&data.ReliablePacketMessage{LearnedEvidenceVersions: []uint32{1}}), packetwire.ErrLiveFragmentOriginalsUnsupported)
			for _, control := range []*data.ReliablePacketControl{
				{LiveFragmentOriginalsVersion: 1},
				{LearnedEvidenceVersions: []uint32{1}},
				{Control: &data.StreamControl{LiveFragmentOriginalsVersion: 1}},
				{Control: &data.StreamControl{LearnedEvidenceVersions: []uint32{1}}},
			} {
				sink.control = control
				_, err = stream.Recv()
				require.Error(t, err)
			}
			require.Len(t, sink.sent, 2)
		})
	}
}

func reliableRelayLiveFragmentBatch() *data.PacketBatch {
	batch := reliableRelayFragmentBatch()
	batch.HunterId = "origin"
	packet := batch.Packets[0]
	packet.InterfaceName = "port"
	packet.LiveFragmentOriginals = &data.LiveFragmentOriginals{
		Version: 1, CaptureEpoch: "native-capture", PolicyGeneration: 2, OriginalLinkType: packet.LinkType,
		Records: packet.OfflineFragmentOriginals.Records,
	}
	packet.OfflineProvenance = nil
	packet.OfflineFragmentOriginals = nil
	return batch
}

//go:build hunter || all

package connection

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

func TestRegisterNegotiatesPacketStreamBeforePolicyAndReadiness(t *testing.T) {
	token := bytes.Repeat([]byte{9}, streamregistration.GenerationSize)
	packets := management.ForwardingMode_FORWARDING_MODE_PACKETS
	events := management.ForwardingMode_FORWARDING_MODE_EVENTS
	for _, tc := range []struct {
		name, requested string
		mode            management.ForwardingMode
		version         uint32
		token           []byte
		invalid         bool
	}{
		{"packets", "packets", packets, streamregistration.Version, token, false},
		{"event fallback", "events", packets, streamregistration.Version, token, false},
		{"legacy", "packets", packets, 0, nil, false},
		{"events", "events", events, 0, nil, false},
		{"wrong mode", "events", events, streamregistration.Version, token, true},
		{"unspecified mode", "packets", management.ForwardingMode_FORWARDING_MODE_UNSPECIFIED, streamregistration.Version, token, true},
		{"wrong size", "packets", packets, streamregistration.Version, token[1:], true},
		{"unselected generation", "packets", packets, 0, token, true},
		{"unknown version", "packets", packets, streamregistration.Version + 1, token, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, client := newLegacyProcessorManager(tc.requested, true)
			m.SetEventForwarder(testEventClient(t))
			client.response.AcceptedForwardingMode = tc.mode
			client.response.AcceptedEventApiMajor = 1
			client.response.AcceptedSemanticProfileRevision = 1
			client.response.AcceptedEventKinds = []int32{1, 2, 3, 4, 5, 6, 7}
			client.response.PacketStreamRegistrationVersion = tc.version
			client.response.PacketStreamGeneration = tc.token
			client.response.Filters = []*management.Filter{{Id: "registered"}}
			err := m.register()
			require.Equal(t, uint32(streamregistration.Version), client.request.GetPacketStreamRegistrationVersion())
			if tc.invalid {
				require.ErrorContains(t, err, "packet stream selection")
				require.Nil(t, m.registration)
				require.Zero(t, m.filterManager.GetFilterCount())
				require.Empty(t, m.modeReady)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.token, m.registration.GetPacketStreamGeneration())
			require.Equal(t, tc.mode, <-m.modeReady)
		})
	}
}

type registrationProbeStream struct {
	widthProbeStream
	ctx           context.Context
	confirmed     bool
	readReadiness bool
	readHeaders   bool
}

func (s *registrationProbeStream) Recv() (*data.StreamControl, error) {
	s.readReadiness = true
	return s.widthProbeStream.Recv()
}

func (s *registrationProbeStream) Header() (metadata.MD, error) {
	s.readHeaders = true
	if !s.readReadiness {
		return nil, errors.New("headers requested before packet readiness")
	}
	if !s.confirmed {
		return nil, nil
	}
	md, _ := metadata.FromOutgoingContext(s.ctx)
	return streamregistration.Packet.Confirmation(metadata.NewIncomingContext(s.ctx, md)), nil
}

type registrationProbeClient struct {
	data.DataServiceClient
	stream *registrationProbeStream
}

func (c registrationProbeClient) StreamPackets(ctx context.Context, _ ...grpc.CallOption) (data.DataService_StreamPacketsClient, error) {
	c.stream.ctx = ctx
	return c.stream, nil
}

func TestDirectPacketReadinessRequiresRegistrationConfirmation(t *testing.T) {
	for _, replay := range []bool{false, true} {
		for _, test := range []struct {
			name              string
			selected, confirm bool
		}{{"confirmed", true, true}, {"missing", true, false}, {"legacy", false, false}} {
			t.Run(map[bool]string{true: "replay", false: "live"}[replay]+"/"+test.name, func(t *testing.T) {
				m, _, _ := bestEffortReplayManager(t)
				control := &data.StreamControl{RawLinkTypeBits: 32, PacketViewProfile: 1}
				if replay {
					control.OfflineProvenanceVersion = 1
				} else {
					m.config.BestEffortReplayIdentity = nil
				}
				if test.selected {
					m.registration.PacketStreamRegistrationVersion = streamregistration.Version
					m.registration.PacketStreamGeneration = bytes.Repeat([]byte{3}, streamregistration.GenerationSize)
				}
				prior := bytes.Repeat([]byte{1}, streamregistration.GenerationSize)
				m.connCtx = streamregistration.Packet.WithGeneration(t.Context(), prior)
				s := &registrationProbeStream{widthProbeStream: widthProbeStream{control: control}, confirmed: test.confirm}
				m.dataClient = registrationProbeClient{stream: s}
				authenticated := false
				m.config.PreparePacketAccess = func(data.DataService_StreamPacketsClient) (PacketAccessAttempt, error) {
					return PacketAccessAttempt{Authenticate: func(ctx context.Context, _ grpc.ClientConnInterface) (destinationaccess.Reason, error) {
						require.False(t, streamregistration.Packet.Required(ctx), "registration is scoped to the packet stream RPC")
						authenticated = true
						return "", nil
					}}, nil
				}
				setup, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				err := m.startStreamingWithSetup(setup)
				outgoing, _ := metadata.FromOutgoingContext(s.ctx)
				require.NoError(t, streamregistration.Packet.ValidateOpen(metadata.NewIncomingContext(t.Context(), outgoing), m.registration.GetPacketStreamGeneration()))
				require.Equal(t, test.selected, s.readHeaders)
				require.Len(t, s.sent, 1)
				probe := s.sent[0]
				require.Empty(t, probe.Packets)
				if replay {
					_, isReplay, err := packetwire.ParseBestEffortReplayOpen(probe)
					require.NoError(t, err)
					require.True(t, isReplay)
				} else if test.selected {
					require.True(t, proto.Equal(probe, &data.PacketBatch{HunterId: m.config.HunterID, LearnedEvidenceVersions: []uint32{learnedwire.EvidenceVersion}}))
				} else {
					require.NotZero(t, probe.TimestampNs)
				}
				if test.selected && !test.confirm {
					require.ErrorContains(t, err, "confirmation")
					require.False(t, authenticated)
					require.Nil(t, m.firstControl)
					_, adopted := m.stream.(*bestEffortReplayStream)
					require.False(t, adopted)
					return
				}
				require.NoError(t, err)
				require.True(t, authenticated)
				require.Same(t, control, m.firstControl)
			})
		}
	}
}

func TestReplacementFilePassRequiresFreshStreamConfirmation(t *testing.T) {
	m, _, replay := bestEffortReplayManager(t)
	m.registration.PacketStreamRegistrationVersion = streamregistration.Version
	m.registration.PacketStreamGeneration = bytes.Repeat([]byte{3}, streamregistration.GenerationSize)
	control := &data.StreamControl{RawLinkTypeBits: 32, PacketViewProfile: 1, OfflineProvenanceVersion: 1}
	first := &registrationProbeStream{widthProbeStream: widthProbeStream{control: control}, confirmed: true}
	m.dataClient = registrationProbeClient{stream: first}
	require.NoError(t, m.startStreamingWithSetup(t.Context()))
	m.cancelPacketPass(m.packetPassSnapshot())

	replay.ProducerSessionID = "second-pass"
	second := &registrationProbeStream{widthProbeStream: widthProbeStream{control: control}}
	m.dataClient = registrationProbeClient{stream: second}
	next, err := m.installPacketPass(t.Context(), false)
	require.ErrorContains(t, err, "confirmation")
	require.Nil(t, next)
	require.True(t, first.readHeaders)
	require.True(t, second.readHeaders)
	require.Len(t, second.sent, 1)
	id, isReplay, err := packetwire.ParseBestEffortReplayOpen(second.sent[0])
	require.NoError(t, err)
	require.True(t, isReplay)
	require.Equal(t, *replay, id)
	outgoing, _ := metadata.FromOutgoingContext(second.ctx)
	require.NoError(t, streamregistration.Packet.ValidateOpen(metadata.NewIncomingContext(t.Context(), outgoing), m.registration.GetPacketStreamGeneration()))
}

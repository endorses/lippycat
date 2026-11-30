//go:build hunter || all

package connection

import (
	"bytes"
	"context"
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

func TestRegisterNegotiatesEventStreamGenerationBeforePolicy(t *testing.T) {
	valid := bytes.Repeat([]byte{7}, eventregistration.GenerationSize)
	packets := management.ForwardingMode_FORWARDING_MODE_PACKETS
	events := management.ForwardingMode_FORWARDING_MODE_EVENTS
	for _, tc := range []struct {
		name, requested string
		accepted        management.ForwardingMode
		version         uint32
		generation      []byte
		wantError       bool
	}{
		{"bound events", "events", events, eventregistration.Version, valid, false},
		{"legacy events", "events", events, 0, nil, false},
		{"legacy packets", "packets", packets, 0, nil, false},
		{"missing generation", "events", events, eventregistration.Version, nil, true},
		{"wrong size", "events", events, eventregistration.Version, valid[:31], true},
		{"unsupported version", "events", events, eventregistration.Version + 1, valid, true},
		{"generation without version", "events", events, 0, valid, true},
		{"unexpected events", "packets", events, eventregistration.Version, valid, true},
		{"generation on fallback", "events", packets, eventregistration.Version, valid, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, client := newLegacyProcessorManager(tc.requested, true)
			m.SetEventForwarder(testEventClient(t))
			resp := client.response
			resp.AcceptedForwardingMode = tc.accepted
			resp.AcceptedEventApiMajor = 1
			resp.AcceptedSemanticProfileRevision = 1
			resp.AcceptedEventKinds = []int32{1, 2, 3, 4, 5, 6, 7}
			resp.EventStreamRegistrationVersion = tc.version
			resp.EventStreamGeneration = tc.generation
			err := m.register()
			require.EqualValues(t, eventregistration.Version, client.request.GetEventForwarding().GetEventStreamRegistrationVersion())
			if tc.wantError {
				require.ErrorContains(t, err, "registration event stream selection")
				require.Nil(t, m.registration)
				require.Empty(t, m.modeReady)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.accepted, <-m.modeReady)
			require.Equal(t, tc.generation, m.registration.GetEventStreamGeneration())
		})
	}
}

func TestStartEventStreamingBindsOrdinaryStreamToCurrentRegistration(t *testing.T) {
	for _, tc := range []struct {
		name           string
		bound, confirm bool
	}{
		{"versioned accepted", true, true},
		{"versioned confirmation missing", true, false},
		{"legacy after prior registration", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, _, stream := eventAccessFixture(t)
			prior := bytes.Repeat([]byte{3}, eventregistration.GenerationSize)
			m.connCtx = eventregistration.WithGeneration(m.connCtx, prior)
			m.registration = &management.RegistrationResponse{}
			if tc.bound {
				m.registration.EventStreamRegistrationVersion = eventregistration.Version
				m.registration.EventStreamGeneration = bytes.Repeat([]byte{5}, eventregistration.GenerationSize)
			}
			underlying := m.eventClient
			m.eventClient = eventAccessService{open: func(ctx context.Context) (eventsv1.EventService_StreamEventsClient, error) {
				md, _ := metadata.FromOutgoingContext(ctx)
				in := metadata.NewIncomingContext(t.Context(), md)
				require.NoError(t, eventregistration.ValidateOpen(in, m.registration.GetEventStreamGeneration()))
				if tc.confirm {
					stream.headers = metadata.Join(stream.headers, eventregistration.Confirmation(in))
				}
				return underlying.StreamEvents(ctx)
			}}
			err := m.startEventStreaming()
			if tc.bound && !tc.confirm {
				require.ErrorContains(t, err, "event stream registration confirmation")
				require.Nil(t, m.eventSetupCommit)
				return
			}
			require.NoError(t, err)
			require.NoError(t, m.eventSetupCommit())
		})
	}
}

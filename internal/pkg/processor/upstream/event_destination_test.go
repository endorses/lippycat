package upstream

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/eventregistration"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

func eventDestinationConfig(t *testing.T) Config {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "event-receiver"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:        true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	require.NoError(t, err)
	key, err := x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)
	dir := privateUpstreamSpoolRoot(t)
	certPath, keyPath := filepath.Join(dir, "certificate.pem"), filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))
	binding, err := eventdest.LoadBinding("logical-upstream", certPath)
	require.NoError(t, err)
	return Config{ForwardMode: "events", TLSEnabled: true, TLSCAFile: certPath, TLSCertFile: certPath, TLSKeyFile: keyPath, EventDestination: binding, ProcessorID: "relay", ListenAddress: "localhost:55555"}
}

func boundEventManager(t *testing.T) *Manager {
	t.Helper()
	m := NewManager(eventDestinationConfig(t), nil)
	t.Cleanup(m.Disconnect)
	return m
}

type destinationEventService struct {
	management.UnimplementedManagementServiceServer
	eventsv1.UnimplementedEventServiceServer
	destination          string
	headers              metadata.MD
	headerGate           <-chan struct{}
	entered              chan struct{}
	messages             chan *eventsv1.EventIngressMessage
	ack                  bool
	rejectRouteHeaders   bool
	streams              atomic.Uint64
	offeredStreamVersion atomic.Uint32
	streamVersion        uint32
	streamGeneration     []byte
	omitConfirmation     bool
}

func (s *destinationEventService) RegisterProcessor(_ context.Context, req *management.ProcessorRegistration) (*management.ProcessorRegistrationResponse, error) {
	s.offeredStreamVersion.Store(req.GetEventForwarding().GetEventStreamRegistrationVersion())
	return &management.ProcessorRegistrationResponse{EventStreamRegistrationVersion: s.streamVersion, EventStreamGeneration: s.streamGeneration, Accepted: true, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_EVENTS, AcceptedEventApiMajor: 1, AcceptedSemanticProfileRevision: 1, AcceptedEventKinds: []int32{1, 2, 3, 4, 5, 6, 7}}, nil
}

func (s *destinationEventService) StreamEvents(stream eventsv1.EventService_StreamEventsServer) error {
	streamNumber := s.streams.Add(1)
	if err := eventdest.ValidateRequest(stream.Context(), s.destination); err != nil {
		return err
	}
	if s.entered != nil {
		select {
		case s.entered <- struct{}{}:
		default:
		}
	}
	if s.headerGate != nil {
		select {
		case <-s.headerGate:
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
	headers := s.headers
	if s.streamVersion == eventregistration.Version {
		expected := s.streamGeneration
		if streamNumber == 1 {
			expected = nil // The header-only destination probe has no producer registration.
		}
		if err := eventregistration.ValidateOpen(stream.Context(), expected); err != nil {
			return err
		}
		if !s.omitConfirmation {
			headers = metadata.Join(headers, eventregistration.Confirmation(stream.Context()))
		}
	}
	if s.rejectRouteHeaders && streamNumber > 1 {
		headers = metadata.MD{}
	}
	if err := stream.SendHeader(headers); err != nil {
		return err
	}
	for {
		message, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		s.messages <- proto.Clone(message).(*eventsv1.EventIngressMessage)
		if message.GetOpen() != nil {
			if err := stream.Send(&eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}); err != nil {
				return err
			}
		} else if s.ack && message.GetBatch() != nil {
			batch := message.GetBatch()
			if err := stream.Send(&eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: batch.BatchSequence}); err != nil {
				return err
			}
		}
	}
}

func startDestinationEventService(t *testing.T, config Config, service *destinationEventService) string {
	t.Helper()
	certificate, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile)
	require.NoError(t, err)
	payload, err := os.ReadFile(config.TLSCAFile)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(payload))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})))
	management.RegisterManagementServiceServer(server, service)
	eventsv1.RegisterEventServiceServer(server, service)
	go func() {
		if err := server.Serve(listener); err != nil {
			t.Logf("event destination server ended: %v", err)
		}
	}()
	t.Cleanup(server.Stop)
	return listener.Addr().String()
}

func newDestinationEventService(t *testing.T, binding eventdest.Binding) *destinationEventService {
	t.Helper()
	headers, err := eventdest.ResponseHeaders(binding.DestinationID)
	require.NoError(t, err)
	return &destinationEventService{destination: binding.DestinationID, headers: headers, messages: make(chan *eventsv1.EventIngressMessage, 16)}
}

func TestReliableEventRouterRequiresBindingBeforeSpoolEffects(t *testing.T) {
	for _, profile := range []eventsv1.IngressProfile{eventsv1.IngressProfile_INGRESS_PROFILE_UNSPECIFIED, eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE} {
		m := NewManager(Config{ForwardMode: "events"}, nil)
		directory := filepath.Join(privateUpstreamSpoolRoot(t), "absent")
		router, err := NewEventRouter(m, EventRouterConfig{SpoolDirectory: directory, Profile: profile})
		require.Nil(t, router)
		require.ErrorContains(t, err, "explicit destination")
		_, err = os.Stat(directory)
		require.ErrorIs(t, err, os.ErrNotExist)
		m.Disconnect()
	}
}

func TestBoundEventTransportRejectsUnsafeConfigurationBeforeEffects(t *testing.T) {
	for _, change := range []func(*Config){
		func(c *Config) { c.TLSEnabled = false },
		func(c *Config) { c.TLSCertFile, c.TLSKeyFile = "", "" },
		func(c *Config) { c.EventDestination.AuthoritySPKIFingerprint = "invalid" },
		func(c *Config) { c.EventFallbackToPackets = true },
	} {
		config := eventDestinationConfig(t)
		change(&config)
		m := NewManager(config, nil)
		t.Cleanup(m.Disconnect)
		directory := filepath.Join(privateUpstreamSpoolRoot(t), "absent")
		router, err := NewEventRouter(m, EventRouterConfig{SpoolDirectory: directory})
		require.Nil(t, router)
		require.Error(t, err)
		_, err = os.Stat(directory)
		require.ErrorIs(t, err, os.ErrNotExist)
		require.Zero(t, m.GetPoolStats().TotalConnections)
	}
}

func TestUpstreamDestinationRejectsHeadersAndPeerBeforeReadinessOrOpen(t *testing.T) {
	for _, mutation := range []string{"missing", "duplicate", "unknown", "destination", "authority"} {
		t.Run(mutation, func(t *testing.T) {
			config := eventDestinationConfig(t)
			service := newDestinationEventService(t, config.EventDestination)
			switch mutation {
			case "missing":
				service.headers = metadata.MD{}
			case "duplicate":
				service.headers.Append(eventdest.VersionKey, eventdest.Version)
			case "unknown":
				service.headers.Set("lippycat-event-destination-extra", "1")
			case "destination":
				service.headers.Set(eventdest.DestinationKey, "other")
			case "authority":
				config.EventDestination.AuthoritySPKIFingerprint = strings.Repeat("0", 64)
			}
			address := startDestinationEventService(t, config, service)
			config.Address = address
			config.Failover.AttemptTimeout = 2 * time.Second
			m := NewManager(config, nil)
			t.Cleanup(m.Disconnect)
			err := m.connectAndRegister()
			require.ErrorContains(t, err, "authenticate upstream event destination")
			require.False(t, m.IsConnected())
			require.Empty(t, service.messages, "neither Open nor payload may precede authentication")
			require.Nil(t, m.generation)
		})
	}
}

func TestUpstreamDestinationHeadersGateReadiness(t *testing.T) {
	config := eventDestinationConfig(t)
	service := newDestinationEventService(t, config.EventDestination)
	gate := make(chan struct{})
	service.headerGate, service.entered = gate, make(chan struct{}, 1)
	config.Address = startDestinationEventService(t, config, service)
	config.Failover.AttemptTimeout = 2 * time.Second
	m := NewManager(config, nil)
	t.Cleanup(m.Disconnect)
	done := make(chan error, 1)
	go func() { done <- m.connectAndRegister() }()
	select {
	case <-service.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("probe did not reach receiver")
	}
	require.False(t, m.IsConnected())
	require.Empty(t, service.messages)
	close(gate)
	require.NoError(t, <-done)
	require.True(t, m.IsConnected())
	require.Empty(t, service.messages, "readiness probe must not open a producer or advance history")
}

func TestBoundEventRouterRejectsChangedDestinationAndAuthorityAfterDrain(t *testing.T) {
	manager := boundEventManager(t)
	directory := privateUpstreamSpoolRoot(t)
	config := EventRouterConfig{SpoolDirectory: directory, Policy: eventspool.DropOldest}
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	const node, session = "relay-source", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, session, 1)))
	route := router.routes[eventRouteKey{node, session}]
	require.NoError(t, route.spool.Ack(node, session, 1))
	require.NoError(t, router.Close(t.Context()))
	for _, field := range []string{"destination", "authority"} {
		changed := manager.config
		if field == "destination" {
			changed.EventDestination.DestinationID = "other"
		} else {
			changed.EventDestination.AuthoritySPKIFingerprint = strings.Repeat("0", 64)
		}
		other := NewManager(changed, nil)
		failed, err := NewEventRouter(other, config)
		require.Nil(t, failed)
		require.ErrorIs(t, err, eventspool.ErrDestinationBinding)
		other.Disconnect()
	}
	reopened, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	require.NoError(t, reopened.Close(t.Context()))
}

func TestUpstreamRouteReauthenticatesBeforeOpenAndOfferedHistory(t *testing.T) {
	config := eventDestinationConfig(t)
	service := newDestinationEventService(t, config.EventDestination)
	service.rejectRouteHeaders = true
	config.Address = startDestinationEventService(t, config, service)
	config.Failover.AttemptTimeout = 2 * time.Second
	m := NewManager(config, nil)
	t.Cleanup(m.Disconnect)
	router, err := NewEventRouter(m, EventRouterConfig{SpoolDirectory: privateUpstreamSpoolRoot(t)})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	const node, session = "source", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, session, 1)))
	require.NoError(t, m.connectAndRegister(), "readiness probe authenticates successfully")
	require.Eventually(t, func() bool { return service.streams.Load() > 1 && !m.IsConnected() }, 2*time.Second, time.Millisecond)
	route := router.routes[eventRouteKey{node, session}]
	frontier, err := route.spool.OfferedThrough(node, session)
	require.NoError(t, err)
	require.Zero(t, frontier)
	require.True(t, route.spool.HasPending())
	require.Empty(t, service.messages, "actual route cannot trust the earlier readiness probe")
}

func nextDestinationBatch(t *testing.T, service *destinationEventService) *eventsv1.ProtocolEventBatch {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case message := <-service.messages:
			if message.GetBatch() != nil {
				return message.GetBatch()
			}
		case <-deadline.C:
			t.Fatal("receiver did not receive retained batch")
			return nil
		}
	}
}

func TestUpstreamBoundReplaySurvivesEquivalentEndpointAndRouterRestart(t *testing.T) {
	config := eventDestinationConfig(t)
	first, second := newDestinationEventService(t, config.EventDestination), newDestinationEventService(t, config.EventDestination)
	second.ack = true
	firstAddress := startDestinationEventService(t, config, first)
	secondAddress := startDestinationEventService(t, config, second)
	config.Endpoints = []failover.Endpoint{{Address: firstAddress}, {Address: secondAddress}}
	config.Failover.AttemptTimeout = 2 * time.Second
	m := NewManager(config, nil)
	t.Cleanup(m.Disconnect)
	routerConfig := EventRouterConfig{SpoolDirectory: privateUpstreamSpoolRoot(t)}
	router, err := NewEventRouter(m, routerConfig)
	require.NoError(t, err)
	const node, session = "source", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, session, 1)))
	require.NoError(t, m.connectEndpoint(config.Endpoints[0]))
	before := nextDestinationBatch(t, first)
	route := router.routes[eventRouteKey{node, session}]
	require.True(t, route.spool.HasPending(), "Send without ACK retains local custody")
	policy, ok := route.spool.SessionPolicy()
	require.True(t, ok)
	require.Equal(t, config.EventDestination.DestinationID, policy.DestinationID)
	require.Equal(t, config.EventDestination.AuthoritySPKIFingerprint, policy.AuthoritySPKIFingerprint)
	require.NoError(t, router.Close(context.Background()))
	m.cleanup()
	recovered, err := NewEventRouter(m, routerConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, recovered.Close(context.Background())) })
	recoveredRoute := recovered.routes[eventRouteKey{node, session}]
	require.NotNil(t, recoveredRoute)
	frontier, err := recoveredRoute.spool.OfferedThrough(node, session)
	require.NoError(t, err)
	require.Equal(t, uint64(1), frontier)
	require.NoError(t, m.connectEndpoint(config.Endpoints[1]))
	after := nextDestinationBatch(t, second)
	require.True(t, proto.Equal(before, after), "equivalent endpoint replays the exact retained producer identity and content")
	require.Eventually(t, func() bool { return !recoveredRoute.spool.HasPending() }, 2*time.Second, time.Millisecond)
}

func TestUpstreamEventRegistrationGatesRetainedPayload(t *testing.T) {
	for _, test := range []struct {
		name                string
		omitConfirmation    bool
		malformedGeneration bool
	}{
		{name: "confirmed"},
		{name: "missing stream confirmation", omitConfirmation: true},
		{name: "invalid registration response", malformedGeneration: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := eventDestinationConfig(t)
			service := newDestinationEventService(t, config.EventDestination)
			service.streamVersion = eventregistration.Version
			service.streamGeneration = make([]byte, eventregistration.GenerationSize)
			service.streamGeneration[0] = 42
			if test.malformedGeneration {
				service.streamGeneration = service.streamGeneration[1:]
			}
			service.omitConfirmation = test.omitConfirmation
			service.ack = true
			config.Address = startDestinationEventService(t, config, service)
			config.Failover.AttemptTimeout = 2 * time.Second
			m := NewManager(config, nil)
			t.Cleanup(m.Disconnect)
			router, err := NewEventRouter(m, EventRouterConfig{SpoolDirectory: privateUpstreamSpoolRoot(t)})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
			const node, session = "source", "30313233343536373839616263646566"
			require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, session, 1)))
			err = m.connectAndRegister()
			require.EqualValues(t, eventregistration.Version, service.offeredStreamVersion.Load())
			spool := router.routes[eventRouteKey{node, session}].spool
			if test.malformedGeneration {
				require.ErrorContains(t, err, "event stream registration selection")
				require.False(t, m.IsConnected())
				require.Zero(t, service.streams.Load())
				require.True(t, spool.HasPending())
				return
			}
			require.NoError(t, err)
			if test.omitConfirmation {
				require.Eventually(t, func() bool { return service.streams.Load() >= 2 && !m.IsConnected() }, 3*time.Second, time.Millisecond)
				offered, err := spool.OfferedThrough(node, session)
				require.NoError(t, err)
				require.Zero(t, offered)
				require.True(t, spool.HasPending())
				return
			}
			batch := nextDestinationBatch(t, service)
			require.Equal(t, node, batch.SourceNodeId)
			require.Equal(t, session, batch.ProducerSessionId)
			require.Eventually(t, func() bool { return !spool.HasPending() }, time.Second, time.Millisecond)
		})
	}
}

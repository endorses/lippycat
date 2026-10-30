//go:build cli || hunter || processor || tap || tui || all

package tlsutil_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterclient"
	"github.com/endorses/lippycat/internal/pkg/remotecapture"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/endorses/lippycat/internal/pkg/tlsutil"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/resolver"
)

type clientTransportResolver struct{ started atomic.Int32 }

func (*clientTransportResolver) Scheme() string { return "production-client-preflight" }
func (r *clientTransportResolver) Build(resolver.Target, resolver.ClientConn, resolver.BuildOptions) (resolver.Resolver, error) {
	r.started.Add(1)
	return nil, errors.New("preflight must reject before resolver starts")
}

var transportResolver = &clientTransportResolver{}

func init() { resolver.Register(transportResolver) }

func TestTypedClientsRejectUnsafeProductionBeforeDial(t *testing.T) {
	for _, tc := range []struct {
		name, production      string
		tls, skip, deprecated bool
	}{
		{name: "plaintext", production: " TrUe "},
		{name: "skip verification", production: "TRUE", tls: true, skip: true},
		{name: "malformed plaintext", production: "sensitive-invalid"},
		{name: "malformed TLS", production: "sensitive-invalid", tls: true},
		{name: "deprecated plaintext", production: "true", deprecated: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LIPPYCAT_PRODUCTION", tc.production)
			const address = "production-client-preflight:///blocked"
			transportResolver.started.Store(0)
			if !tc.deprecated {
				filter, err := filterclient.NewFilterClient(filterclient.ClientConfig{Address: address, TLSEnabled: tc.tls, TLSSkipVerify: tc.skip})
				if filter != nil {
					t.Cleanup(func() { require.NoError(t, filter.Close()) })
				}
				require.ErrorContains(t, err, "LIPPYCAT_PRODUCTION")
				require.NotContains(t, err.Error(), "sensitive-invalid")
				require.Nil(t, filter)
				status, err := statusclient.NewStatusClient(statusclient.ClientConfig{Address: address, TLSEnabled: tc.tls, TLSSkipVerify: tc.skip})
				if status != nil {
					t.Cleanup(func() { require.NoError(t, status.Close()) })
				}
				require.ErrorContains(t, err, "LIPPYCAT_PRODUCTION")
				require.NotContains(t, err.Error(), "sensitive-invalid")
				require.Nil(t, status)
			}
			var remote *remotecapture.Client
			var err error
			if tc.deprecated {
				remote, err = remotecapture.NewClient(address, &types.NoopEventHandler{})
			} else {
				remote, err = remotecapture.NewClientWithConfig(&remotecapture.ClientConfig{Address: address, TLSEnabled: tc.tls, TLSSkipVerify: tc.skip}, &types.NoopEventHandler{})
			}
			if remote != nil {
				t.Cleanup(remote.Close)
			}
			require.ErrorContains(t, err, "LIPPYCAT_PRODUCTION")
			require.NotContains(t, err.Error(), "sensitive-invalid")
			require.Nil(t, remote)
			require.Zero(t, transportResolver.started.Load(), "no rejected constructor may start name resolution or dialing")
		})
	}
}

type verifiedTransportService struct {
	management.UnimplementedManagementServiceServer
	calls atomic.Int32
}

func (s *verifiedTransportService) GetHunterStatus(ctx context.Context, _ *management.StatusRequest) (*management.StatusResponse, error) {
	if err := s.verified(ctx); err != nil {
		return nil, err
	}
	return &management.StatusResponse{ProcessorStats: &management.ProcessorStats{ProcessorId: "verified-server"}}, nil
}
func (s *verifiedTransportService) GetFiltersFromProcessor(ctx context.Context, _ *management.ProcessorFilterQuery) (*management.FilterResponse, error) {
	if err := s.verified(ctx); err != nil {
		return nil, err
	}
	return &management.FilterResponse{}, nil
}
func (s *verifiedTransportService) verified(ctx context.Context) error {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return errors.New("missing TLS peer")
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || info.State.Version != tls.VersionTLS13 {
		return errors.New("TLS 1.3 required")
	}
	if len(info.State.PeerCertificates) != 0 {
		return errors.New("test must not authenticate with a client certificate")
	}
	s.calls.Add(1)
	return nil
}

func transportServerCredentials(t *testing.T) (credentials.TransportCredentials, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "transport-test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	encoded, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	require.NoError(t, err)
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: encoded})
	keyBytes, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	directory := t.TempDir()
	certFile, keyFile := filepath.Join(directory, "server.pem"), filepath.Join(directory, "server.key")
	require.NoError(t, os.WriteFile(certFile, certificatePEM, 0600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}), 0600))
	server, err := tlsutil.BuildServerCredentials(tlsutil.ServerConfig{CertFile: certFile, KeyFile: keyFile})
	require.NoError(t, err)
	return server, certFile
}

func TestTypedClientsAllowVerifiedTLSWithoutClientCertificateInProduction(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", " TrUe ")
	transport, ca := transportServerCredentials(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(transport))
	service := &verifiedTransportService{}
	management.RegisterManagementServiceServer(server, service)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-done) })
	address := listener.Addr().String()
	filter, err := filterclient.NewFilterClient(filterclient.ClientConfig{Address: address, TLSEnabled: true, TLSCAFile: ca, Timeout: time.Second})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, filter.Close()) })
	_, err = filter.List(filterclient.ListOptions{})
	require.NoError(t, err)
	status, err := statusclient.NewStatusClient(statusclient.ClientConfig{Address: address, TLSEnabled: true, TLSCAFile: ca, Timeout: time.Second})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, status.Close()) })
	response, err := status.GetStatus()
	require.NoError(t, err)
	require.Equal(t, "verified-server", response.GetProcessorStats().GetProcessorId())
	remote, err := remotecapture.NewClientWithConfig(&remotecapture.ClientConfig{Address: address, TLSEnabled: true, TLSCAFile: ca}, &types.NoopEventHandler{})
	require.NoError(t, err)
	t.Cleanup(remote.Close)
	require.Equal(t, remotecapture.NodeTypeProcessor, remote.GetNodeType())
	require.Equal(t, int32(3), service.calls.Load())
}

type reusedTransportService struct {
	management.UnimplementedManagementServiceServer
	calls    atomic.Int32
	messages atomic.Int32
	streams  atomic.Int32
}

func (s *reusedTransportService) GetHunterStatus(context.Context, *management.StatusRequest) (*management.StatusResponse, error) {
	s.calls.Add(1)
	return &management.StatusResponse{ProcessorStats: &management.ProcessorStats{ProcessorId: "reuse-server"}}, nil
}
func (s *reusedTransportService) GetFiltersFromProcessor(context.Context, *management.ProcessorFilterQuery) (*management.FilterResponse, error) {
	s.calls.Add(1)
	return &management.FilterResponse{}, nil
}
func (s *reusedTransportService) stream(_ any, stream grpc.ServerStream) error {
	s.streams.Add(1)
	for {
		var message management.StatusRequest
		if err := stream.RecvMsg(&message); err != nil {
			return err
		}
		s.messages.Add(1)
		if err := stream.SendMsg(&management.StatusResponse{}); err != nil {
			return err
		}
	}
}

func TestTypedClientReusedConnectionsGuardRPCsAndStreamWrites(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "false")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	service := &reusedTransportService{}
	server := grpc.NewServer(grpc.UnknownServiceHandler(service.stream))
	management.RegisterManagementServiceServer(server, service)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-done) })
	address := listener.Addr().String()
	filter, err := filterclient.NewFilterClient(filterclient.ClientConfig{Address: address, Timeout: time.Second})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, filter.Close()) })
	_, err = filter.List(filterclient.ListOptions{})
	require.NoError(t, err)
	status, err := statusclient.NewStatusClient(statusclient.ClientConfig{Address: address, Timeout: time.Second})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, status.Close()) })
	_, err = status.GetStatus()
	require.NoError(t, err)
	remote, err := remotecapture.NewClient(address, &types.NoopEventHandler{})
	require.NoError(t, err)
	t.Cleanup(remote.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	description := &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}
	stream, err := remote.GetConn().NewStream(ctx, description, "/test.Policy/Stream")
	require.NoError(t, err)
	require.NoError(t, stream.SendMsg(&management.StatusRequest{}))
	require.NoError(t, stream.RecvMsg(&management.StatusResponse{}))
	require.Equal(t, int32(3), service.calls.Load())
	require.Equal(t, int32(1), service.streams.Load())
	require.Equal(t, int32(1), service.messages.Load())
	for _, production := range []string{" TrUe ", "sensitive-invalid"} {
		t.Setenv("LIPPYCAT_PRODUCTION", production)
		_, err = filter.List(filterclient.ListOptions{})
		require.ErrorContains(t, err, "LIPPYCAT_PRODUCTION")
		require.NotContains(t, err.Error(), "sensitive-invalid")
		_, err = status.GetStatus()
		require.ErrorContains(t, err, "LIPPYCAT_PRODUCTION")
		require.NotContains(t, err.Error(), "sensitive-invalid")
		err = remote.GetConn().Invoke(ctx, "/lippycat.management.ManagementService/GetHunterStatus", &management.StatusRequest{}, &management.StatusResponse{})
		require.ErrorContains(t, err, "LIPPYCAT_PRODUCTION")
		require.NotContains(t, err.Error(), "sensitive-invalid")
		rejected, err := remote.GetConn().NewStream(ctx, description, "/test.Policy/Stream")
		require.Nil(t, rejected)
		require.ErrorContains(t, err, "LIPPYCAT_PRODUCTION")
		require.ErrorContains(t, stream.SendMsg(&management.StatusRequest{}), "LIPPYCAT_PRODUCTION")
		require.ErrorContains(t, stream.CloseSend(), "LIPPYCAT_PRODUCTION")
		require.Equal(t, int32(3), service.calls.Load())
		require.Equal(t, int32(1), service.streams.Load())
		require.Equal(t, int32(1), service.messages.Load())
	}
}

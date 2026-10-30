//go:build hunter || all

package connection

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/auth"
	"github.com/endorses/lippycat/internal/pkg/tlsutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestValidateAPIKey(t *testing.T) {
	for _, key := range []string{"", "a", " !~", strings.Repeat("a", 4096)} {
		require.NoError(t, ValidateAPIKey(key))
	}
	for _, key := range []string{"sensitive\n", "sensitive\x00", "sensitive\t", "sensitive\x7f", "sensitiveé", strings.Repeat("sensitive", 513)} {
		err := ValidateAPIKey(key)
		require.ErrorContains(t, err, "printable ASCII")
		require.NotContains(t, err.Error(), "sensitive")
	}
}

func TestValidateSecurityTransportPolicy(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	require.NoError(t, ValidateSecurityConfig(Config{}))
	require.ErrorContains(t, ValidateSecurityConfig(Config{APIKey: "secret"}), "requires TLS")
	require.ErrorContains(t, ValidateSecurityConfig(Config{TLSKeyFile: "key"}), "require TLS")
	for _, value := range []string{"true", "TRUE", "True"} {
		t.Setenv("LIPPYCAT_PRODUCTION", value)
		require.ErrorContains(t, ValidateSecurityConfig(Config{}), "PRODUCTION")
		require.ErrorContains(t, ValidateSecurityConfig(Config{TLSEnabled: true, TLSSkipVerify: true}), "PRODUCTION")
	}
}

// Exercise the exact options used for both transports on every new generation.
// The server authenticates the metadata and verifies actual mutual TLS 1.3.
func TestAPIKeyDialOptionsCoverAllRPCsAndReconnects(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "True")
	certFile, keyFile := newAuthenticationCertificate(t)
	serverCredentials, err := tlsutil.BuildServerCredentials(tlsutil.ServerConfig{CertFile: certFile, KeyFile: keyFile, CAFile: certFile, ClientAuth: true})
	require.NoError(t, err)
	validator := auth.NewValidator(auth.Config{Enabled: true, APIKeys: []auth.APIKey{{Key: "first-key", Role: auth.RoleHunter}, {Key: "next-key", Role: auth.RoleHunter}}})
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(grpc.Creds(serverCredentials), grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		if _, err := validator.ValidateContext(stream.Context(), auth.RoleHunter); err != nil {
			return status.Error(codes.Unauthenticated, "authentication failed")
		}
		p, ok := peer.FromContext(stream.Context())
		if !ok {
			return status.Error(codes.Internal, "missing authenticated peer")
		}
		info, ok := p.AuthInfo.(credentials.TLSInfo)
		if !ok || info.State.Version != tls.VersionTLS13 || len(info.State.VerifiedChains) == 0 {
			return status.Error(codes.Internal, "verified mutual TLS 1.3 required")
		}
		return status.Error(codes.FailedPrecondition, "authenticated method reached")
	}))
	t.Cleanup(server.Stop)
	serveError := make(chan error, 1)
	go func() { serveError <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		require.NoError(t, <-serveError)
	})

	methods := []struct {
		name   string
		stream bool
	}{
		{management.ManagementService_RegisterHunter_FullMethodName, false},
		{management.ManagementService_Heartbeat_FullMethodName, true},
		{management.ManagementService_GetFilters_FullMethodName, false},
		{management.ManagementService_SubscribeFilters_FullMethodName, true},
		{management.FilterPolicyService_GetSnapshot_FullMethodName, false},
		{management.FilterPolicyService_SubscribeSnapshots_FullMethodName, true},
		{management.MediaControlService_SubscribeMediaRules_FullMethodName, true},
		{management.MediaControlService_ReportMediaRuleStatus_FullMethodName, false},
		{data.DataService_StreamPackets_FullMethodName, true},
		{data.ReliablePacketService_StreamReliablePackets_FullMethodName, true},
		{eventsv1.EventService_StreamEvents_FullMethodName, true},
	}
	for _, key := range []string{"first-key", "next-key", "", "invalid-key"} {
		t.Run(key, func(t *testing.T) {
			m := &Manager{config: Config{APIKey: key, TLSEnabled: true, TLSCAFile: certFile, TLSCertFile: certFile, TLSKeyFile: keyFile, TLSServerNameOverride: "processor"}}
			opts, err := m.dialOptions()
			require.NoError(t, err)
			opts = append(opts, grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
			conn, err := grpc.NewClient("passthrough:///processor", opts...)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, conn.Close()) })
			for _, method := range methods {
				t.Run(method.name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					var callErr error
					if method.stream {
						stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, method.name)
						require.NoError(t, err)
						callErr = stream.RecvMsg(&emptypb.Empty{})
					} else {
						callErr = conn.Invoke(ctx, method.name, &emptypb.Empty{}, &emptypb.Empty{})
					}
					if key == "" || key == "invalid-key" {
						require.Equal(t, codes.Unauthenticated, status.Code(callErr), callErr)
					} else {
						require.Equal(t, codes.FailedPrecondition, status.Code(callErr), callErr)
						require.ErrorContains(t, callErr, "authenticated method reached")
					}
				})
			}
		})
	}
}

func newAuthenticationCertificate(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "processor"}, DNSNames: []string{"processor"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	encodedKey, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	directory := t.TempDir()
	certFile, keyFile := filepath.Join(directory, "cert.pem"), filepath.Join(directory, "key.pem")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: encodedKey}), 0600))
	return certFile, keyFile
}

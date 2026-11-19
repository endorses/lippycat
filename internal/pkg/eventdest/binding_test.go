package eventdest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	fixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

func boundFixture(t *testing.T) (Binding, *peer.Peer) {
	cfg, _ := fixture.Config(t)
	b, err := LoadBinding("receiver", cfg.TrustedCertFile)
	require.NoError(t, err)
	encoded, err := os.ReadFile(cfg.TrustedCertFile)
	require.NoError(t, err)
	block, _ := pem.Decode(encoded)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return b, &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}}}
}
func TestBindingRequiresExactMetadataAndVerifiedPinnedTLS(t *testing.T) {
	b, p := boundFixture(t)
	headers, err := ResponseHeaders(b.DestinationID)
	require.NoError(t, err)
	require.NoError(t, VerifyPeerResponse(headers, b, p))
	for _, change := range []func(metadata.MD){func(md metadata.MD) { md.Append(VersionKey, "1") }, func(md metadata.MD) { md.Append(DestinationKey, "receiver") }, func(md metadata.MD) { md.Set(VersionKey, "2") }, func(md metadata.MD) { md.Set(DestinationKey, "other") }, func(md metadata.MD) { md.Set(prefix+"unexpected", "1") }, func(md metadata.MD) { md.Delete(VersionKey) }} {
		md := headers.Copy()
		change(md)
		require.Error(t, VerifyPeerResponse(md, b, p))
	}
	require.Error(t, VerifyPeerResponse(headers, b, nil))
	require.Error(t, VerifyPeerResponse(headers, b, &peer.Peer{}))
	wrong := b
	wrong.AuthoritySPKIFingerprint = strings.Repeat("0", 64)
	require.Error(t, VerifyPeerResponse(headers, wrong, p))
	info := p.AuthInfo.(credentials.TLSInfo)
	info.State.VerifiedChains = nil
	require.Error(t, VerifyPeerResponse(headers, b, &peer.Peer{AuthInfo: info}))
	ctx, err := WithBinding(context.Background(), b)
	require.NoError(t, err)
	md, _ := metadata.FromOutgoingContext(ctx)
	incoming := peer.NewContext(metadata.NewIncomingContext(context.Background(), md), p)
	require.NoError(t, ValidateRequest(incoming, "receiver"))
	require.Error(t, ValidateRequest(incoming, "other"))
	require.Error(t, ValidateRequest(incoming, ""))
	require.Error(t, ValidateRequest(metadata.NewIncomingContext(context.Background(), md), "receiver"))
	require.NoError(t, ValidateRequest(context.Background(), ""))
	_, err = WithBinding(ctx, b)
	require.Error(t, err, "never overwrite an already-bound outgoing stream")
}

func TestDestinationIdentifiersFitOrdinaryGRPCMetadata(t *testing.T) {
	for _, id := range []string{"", "récepteur", "two receivers", "receiver\n", "receiver\x7f", "receiver\x00", strings.Repeat("a", 257)} {
		require.Error(t, ValidateDestination(id))
		_, err := ResponseHeaders(id)
		require.Error(t, err)
	}
	for _, id := range []string{"receiver", "receiver:edge-1/example", strings.Repeat("a", 256)} {
		require.NoError(t, ValidateDestination(id))
	}
}

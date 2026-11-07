package signedwire_test

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

type policyEnvelopePeer struct {
	management.UnimplementedFilterPolicyServiceServer
	state              *filterpolicy.State
	signed             *management.SignedPolicySnapshot
	applied, published atomic.Uint64
}

func (p *policyEnvelopePeer) ApplySnapshot(_ context.Context, s *management.SignedPolicySnapshot) (*management.PolicyReceipt, error) {
	p.applied.Add(1)
	if err := p.state.Accept(s, nil); err != nil {
		return nil, err
	}
	return &management.PolicyReceipt{}, nil
}
func (p *policyEnvelopePeer) PublishSnapshot(context.Context, *management.PolicyPublication) (*management.SignedPolicySnapshot, error) {
	p.published.Add(1)
	return p.signed, nil
}
func (p *policyEnvelopePeer) GetSnapshot(context.Context, *management.PolicySnapshotRequest) (*management.SignedPolicySnapshot, error) {
	return p.signed, nil
}
func (p *policyEnvelopePeer) SubscribeSnapshots(_ *management.PolicySnapshotRequest, stream management.FilterPolicyService_SubscribeSnapshotsServer) error {
	return stream.Send(p.signed)
}

type injectedCodec struct {
	base    encoding.CodecV2
	replace func(any) []byte
}

func (*injectedCodec) Name() string { return "proto" }
func (c *injectedCodec) Marshal(v any) (mem.BufferSlice, error) {
	if raw := c.replace(v); raw != nil {
		return mem.BufferSlice{mem.SliceBuffer(raw)}, nil
	}
	return c.base.Marshal(v)
}
func (c *injectedCodec) Unmarshal(b mem.BufferSlice, v any) error { return c.base.Unmarshal(b, v) }

func policyPeer(t *testing.T) *policyEnvelopePeer {
	t.Helper()
	cfg, key := policyfixture.Config(t)
	state, err := filterpolicy.Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, state.Close()) })
	signed, err := state.Verifier().Sign(key, 1, nil)
	require.NoError(t, err)
	return &policyEnvelopePeer{state: state, signed: signed}
}
func envelopeConnection(t *testing.T, peer *policyEnvelopePeer, serverOptions ...grpc.ServerOption) *grpc.ClientConn {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(serverOptions...)
	management.RegisterFilterPolicyServiceServer(server, peer)
	exited := make(chan error, 1)
	go func() { exited <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-exited) })
	conn, err := grpc.NewClient("passthrough:///signed-envelope", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	return conn
}
func duplicateSnapshot(t *testing.T, s *management.SignedPolicySnapshot) []byte {
	t.Helper()
	raw, err := proto.Marshal(s)
	require.NoError(t, err)
	// Empty duplicate singular submessages merge without changing the typed
	// signed value; typed crypto verification alone cannot observe this alias.
	return append(raw, protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), nil)...)
}
func TestGRPCRejectsRawUnaryBeforePolicyHandlerAndPreservesStockPeer(t *testing.T) {
	peer := policyPeer(t)
	conn := envelopeConnection(t, peer, signedwire.ServerOption())
	client := management.NewFilterPolicyServiceClient(conn)
	malformed := duplicateSnapshot(t, peer.signed)
	typed := new(management.SignedPolicySnapshot)
	require.NoError(t, proto.Unmarshal(malformed, typed))
	require.NoError(t, peer.state.Verifier().Verify(typed))
	raw := &injectedCodec{base: encoding.GetCodecV2("proto"), replace: func(v any) []byte {
		if _, ok := v.(*management.SignedPolicySnapshot); ok {
			return malformed
		}
		return nil
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err := client.ApplySnapshot(ctx, peer.signed, grpc.ForceCodecV2(raw))
	require.Error(t, err)
	require.Zero(t, peer.applied.Load())
	require.Nil(t, peer.state.Latest())
	// A stock protobuf client remains compatible with the explicit server codec.
	_, err = client.ApplySnapshot(ctx, peer.signed)
	require.NoError(t, err)
	require.EqualValues(t, 1, peer.applied.Load())
	require.True(t, proto.Equal(peer.signed, peer.state.Latest()))
	// The unsigned publication RPC is a protected policy envelope too.
	publication := &management.PolicyPublication{Domain: "capture", AuthorityId: "central", ExpectedRevision: 1}
	encoded, err := proto.Marshal(publication)
	require.NoError(t, err)
	encoded = append(encoded, protowire.AppendVarint(protowire.AppendTag(nil, 3, protowire.VarintType), 1)...)
	raw.replace = func(v any) []byte {
		if _, ok := v.(*management.PolicyPublication); ok {
			return encoded
		}
		return nil
	}
	_, err = client.PublishSnapshot(ctx, publication, grpc.ForceCodecV2(raw))
	require.Error(t, err)
	require.Zero(t, peer.published.Load())
}
func TestGRPCRejectsRawPolicyResponsesBeforeUnaryAndStreamTypedDecode(t *testing.T) {
	peer := policyPeer(t)
	malformed := duplicateSnapshot(t, peer.signed)
	raw := &injectedCodec{base: encoding.GetCodecV2("proto"), replace: func(v any) []byte {
		if _, ok := v.(*management.SignedPolicySnapshot); ok {
			return malformed
		}
		return nil
	}}
	conn := envelopeConnection(t, peer, grpc.ForceServerCodecV2(raw))
	client := management.NewFilterPolicyServiceClient(conn)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	// Stock baseline proves this is a wire alias rather than a corrupt protobuf.
	accepted, err := client.GetSnapshot(ctx, &management.PolicySnapshotRequest{})
	require.NoError(t, err)
	require.True(t, proto.Equal(peer.signed, accepted))
	_, err = client.GetSnapshot(ctx, &management.PolicySnapshotRequest{}, grpc.ForceCodecV2(signedwire.Codec()))
	require.Error(t, err)
	stream, err := client.SubscribeSnapshots(ctx, &management.PolicySnapshotRequest{}, grpc.ForceCodecV2(signedwire.Codec()))
	require.NoError(t, err)
	decoded, err := stream.Recv()
	require.Error(t, err)
	require.Nil(t, decoded)
}

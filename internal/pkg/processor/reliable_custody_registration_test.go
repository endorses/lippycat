//go:build processor || tap || all

package processor

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type rawCustodyPolicyBarrier struct {
	filtering.FilterTarget
	armed            atomic.Bool
	entered, proceed chan struct{}
}

func (b *rawCustodyPolicyBarrier) PolicyPublicationPending() bool {
	if b.armed.CompareAndSwap(true, false) {
		close(b.entered)
		<-b.proceed
	}
	return false
}

// Pause a validated stream between its generation check and its store call.
// Replacement or cancellation here must leave no packet, loss declaration,
// sealed session or current-capture authority for the old operation.
func TestReliableCustodyChecksOwnerAtStorageAdmission(t *testing.T) {
	for _, relay := range []string{"", "relay"} {
		peerID := "edge"
		if relay != "" {
			peerID = relay
		}
		for _, change := range []string{"replace-packet", "replace-loss", "cancel-retirement"} {
			t.Run(peerID+"/"+change, func(t *testing.T) {
				pki := newRelayTestPKI(t)
				serverPair, cert, key := pki.identity(t, "central")
				config := reliableMediaConfiguration(t, pki, cert, key)
				config.MediaRules = MediaRulesConfig{}
				config.RelayOrigins = map[string][]string{"relay": {"edge"}}
				p, err := newTestProcessor(t, config)
				require.NoError(t, err)
				barrier := &rawCustodyPolicyBarrier{FilterTarget: p.filterTarget, entered: make(chan struct{}), proceed: make(chan struct{})}
				release := sync.OnceFunc(func() { close(barrier.proceed) })
				defer release()
				p.filterTarget = barrier
				serverCtx := make(chan context.Context, 1)
				finished := make(chan error, 1)
				address := serveRelayTestProcessor(t, p, serverPair, pki.pool, grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
					serverCtx <- stream.Context()
					err := handler(srv, stream)
					finished <- err
					return err
				}))
				register := func() {
					if relay == "" {
						_, _, err := p.hunterManager.Register(peerID, "test", nil, nil)
						require.NoError(t, err)
					} else {
						require.NoError(t, p.downstreamManager.Register(peerID, "127.0.0.1:1", "test"))
					}
				}
				register()
				conn := rawDestinationConnection(t, pki, address, peerID)
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx)
				require.NoError(t, err)
				id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "session", CaptureEpoch: "epoch", DestinationId: "central", AckScope: "receiver"}
				require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, RelayId: relay}))
				ready, err := stream.Recv()
				require.NoError(t, err)
				verifier, err := packetreceipt.LoadVerifier("central", cert)
				require.NoError(t, err)
				require.NoError(t, verifier.Verify(ready.Receipt, id, nil))
				server := <-serverCtx
				operation := &data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, RelayId: relay}
				want := codes.FailedPrecondition
				switch change {
				case "replace-packet":
					operation.Batch = reliableMediaBatch(t, id, 1)
					operation.CurrentCapture = true
				case "replace-loss":
					operation.LossGeneration = 1
					operation.Losses = []*data.RawPacketLossRange{{First: 1, Last: 1}}
				case "cancel-retirement":
					operation.RetireSession = true
					want = codes.Canceled
				}
				barrier.armed.Store(true)
				require.NoError(t, stream.Send(operation))
				select {
				case <-barrier.entered:
				case <-ctx.Done():
					t.Fatal("receiver did not reach storage admission")
				}
				if change == "cancel-retirement" {
					cancel()
					<-server.Done()
				} else {
					register()
				}
				release()
				response, err := stream.Recv()
				require.Nil(t, response)
				require.Equal(t, want, status.Code(err))
				select {
				case err := <-finished:
					require.Equal(t, want, status.Code(err))
				case <-time.After(5 * time.Second):
					t.Fatal("receiver did not release the request")
				}
				require.Zero(t, p.packetCustody.store.Stats().Sessions)
				require.Empty(t, p.packetCustody.current)
			})
		}
	}
}

func TestReliableOfflineOpenCannotPrepareClosingStore(t *testing.T) {
	pki := newRelayTestPKI(t)
	p, address, _ := rawDestinationAuthority(t, pki)
	conn := rawDestinationConnection(t, pki, address, "edge")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	registered, err := management.NewManagementServiceClient(conn).RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", PacketViewProfile: 1, OfflineProvenanceVersion: 1})
	require.NoError(t, err)
	require.EqualValues(t, 1, registered.OfflineProvenanceVersion)
	// Stop new custody admissions but leave the store handle open, as shutdown
	// does while an existing consumer joins.
	p.packetCustody.currentMu.Lock()
	p.packetCustody.closing = true
	p.packetCustody.currentMu.Unlock()
	storeDir := p.config.PacketCustody.Store.Directory
	before := rawDestinationFiles(t, storeDir)
	stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx)
	require.NoError(t, err)
	id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "finite", CaptureEpoch: "epoch", DestinationId: "authority", AckScope: "receiver"}
	require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, PacketViewProfile: 1, OfflineProvenanceVersion: 1, SessionRetirementVersion: 1}))
	ready, err := stream.Recv()
	require.Nil(t, ready)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Zero(t, p.packetCustody.store.OfflineProvenanceVersion())
	require.Equal(t, before, rawDestinationFiles(t, storeDir))
}

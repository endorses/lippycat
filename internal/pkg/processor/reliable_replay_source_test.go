//go:build all

package processor

import (
	"context"
	"crypto/tls"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func TestReliableFileSourceCannotArmLiveMediaFromNewBatch(t *testing.T) {
	for _, kind := range []pipeline.SourceKind{pipeline.SourcePCAPReplay, pipeline.SourceLiveCapture} {
		t.Run(map[pipeline.SourceKind]string{pipeline.SourcePCAPReplay: "file", pipeline.SourceLiveCapture: "live"}[kind], func(t *testing.T) {
			pki := newRelayTestPKI(t)
			pair, certificate, key := pki.identity(t, "central")
			central, err := newTestProcessor(t, reliableMediaConfiguration(t, pki, certificate, key))
			require.NoError(t, err)
			reliableMediaSelector(t, central)
			address := serveRelayTestProcessor(t, central, pair, pki.pool)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			observer := central.subscriberManager.Add("file-source-evidence")
			config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "origin"), SourceID: "hunter-a", DestinationID: "central", AckScope: "central", Protection: "private", MaxRecords: 8, Policy: packetspool.DropNew}
			require.NoError(t, packetspool.Initialize(config))
			spool, err := packetspool.Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			origin := spool.Identity()
			id := &data.RawPacketIdentity{SourceId: origin.SourceID, ProducerSessionId: origin.SessionID, CaptureEpoch: origin.CaptureEpoch, DestinationId: origin.DestinationID, AckScope: origin.AckScope}
			clientPair, _, _ := pki.identity(t, id.SourceId)
			conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{clientPair}, RootCAs: pki.pool})))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, conn.Close()) })
			registration, err := management.NewManagementServiceClient(conn).RegisterHunter(ctx, &management.HunterRegistration{HunterId: id.SourceId, PacketViewProfile: 1, OfflineProvenanceVersion: 1})
			require.NoError(t, err)
			require.True(t, registration.Accepted)
			verifier, err := packetreceipt.LoadVerifier("central", certificate)
			require.NoError(t, err)
			stream, err := packetforwarding.OpenWithSource(ctx, conn, spool, verifier, kind)
			require.NoError(t, err)
			require.NoError(t, stream.Send(&data.PacketBatch{}))
			_, err = stream.Recv()
			require.NoError(t, err)

			// Produce after opening the connection, with a fresh capture time:
			// neither sequence freshness nor timestamp may upgrade a file source.
			retained, err := spool.Enqueue(reliableMediaBatch(t, id, 1))
			require.NoError(t, err)
			require.NotNil(t, retained.Batch)
			require.NoError(t, stream.Send(retained.Batch))
			for spool.Status().AckedSequence < retained.Sequence {
				_, err = stream.Recv()
				require.NoError(t, err)
			}
			require.Zero(t, spool.Status().PendingRecords, "verified custody can retire either source without granting live authority")
			central.startPacketCustody(ctx)
			waitReliableMediaDrain(t, central, observer, retained.Batch, 1)
			rules := central.mediaControl.store.Snapshot().Rules
			if kind == pipeline.SourcePCAPReplay {
				require.Empty(t, rules, "file traffic must never arm current capture rules")
			} else {
				require.NotEmpty(t, rules, "the control case proves the packet is otherwise sufficient to arm a live rule")
			}
			require.NoError(t, stream.CloseSend())
		})
	}
}

//go:build processor || tap || all

package processor

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Create the RPC now, but withhold its first message until the caller has
// re-registered the same peer. This also exercises the same-connection case.
func delayedPacketOpen[Open, Control any](t *testing.T, ctx context.Context, stream grpc.BidiStreamingClient[Open, Control], open *Open, ready func(*Control)) func(codes.Code) {
	t.Helper()
	return func(want codes.Code) {
		t.Helper()
		require.NoError(t, stream.Send(open))
		control, err := stream.Recv()
		require.Equal(t, want, status.Code(err), "packet open: %v", err)
		headers, headerErr := stream.Header()
		if err != nil {
			require.Nil(t, control)
			if headerErr != nil {
				require.Equal(t, want, status.Code(headerErr))
			}
			require.Empty(t, headers.Get("lippycat-packet-stream-registration"))
			return
		}
		require.NoError(t, headerErr)
		if streamregistration.Packet.Required(ctx) {
			require.NoError(t, streamregistration.Packet.VerifyConfirmation(ctx, headers))
		} else {
			require.Empty(t, headers.Get("lippycat-packet-stream-registration"))
		}
		ready(control)
		require.NoError(t, stream.CloseSend())
	}
}

func TestPacketStreamOpenRequiresItsOwnRegistration(t *testing.T) {
	for _, route := range []string{"live", "replay", "reliable", "relay", "reliable-relay"} {
		t.Run(route, func(t *testing.T) {
			pki := newRelayTestPKI(t)
			server, cert, key := pki.identity(t, "central")
			config := reliableMediaConfiguration(t, pki, cert, key)
			config.MediaRules = MediaRulesConfig{}
			config.RelayOrigins = map[string][]string{"relay": {"edge"}}
			p, err := newTestProcessor(t, config)
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			t.Cleanup(cancel)
			f := eventRegistrationFixture{p: p, pki: pki, address: serveRelayTestProcessor(t, p, server, pki.pool), ctx: ctx}
			relay := route == "relay" || route == "reliable-relay"
			node := "edge"
			if relay {
				node = "relay"
			}
			pair, _, _ := pki.identity(t, node)
			conn := f.dial(t, pair)
			mgmt := management.NewManagementServiceClient(conn)
			register := func(version uint32) []byte {
				t.Helper()
				var selected uint32
				var generation []byte
				if relay {
					r, err := mgmt.RegisterProcessor(ctx, &management.ProcessorRegistration{
						ProcessorId:                     node,
						ListenAddress:                   "127.0.0.1:1",
						PacketStreamRegistrationVersion: version,
						PacketViewProfile:               packetwire.OriginalPacketViewProfile,
						OfflineProvenanceVersion:        packetwire.OfflineProvenanceVersion,
					})
					require.NoError(t, err)
					require.True(t, r.Accepted)
					selected, generation = r.PacketStreamRegistrationVersion, r.PacketStreamGeneration
				} else {
					r, err := mgmt.RegisterHunter(ctx, &management.HunterRegistration{
						HunterId:                        node,
						PacketStreamRegistrationVersion: version,
						PacketViewProfile:               packetwire.OriginalPacketViewProfile,
						OfflineProvenanceVersion:        packetwire.OfflineProvenanceVersion,
					})
					require.NoError(t, err)
					require.True(t, r.Accepted)
					selected, generation = r.PacketStreamRegistrationVersion, r.PacketStreamGeneration
				}
				require.Equal(t, version, selected)
				require.NoError(t, streamregistration.Packet.ValidateSelection(selected, generation, true))
				return generation
			}
			open := func(conn *grpc.ClientConn, generation []byte, firstBatch *data.PacketBatch) func(codes.Code) {
				t.Helper()
				rpc := streamregistration.Packet.WithGeneration(ctx, generation)
				switch route {
				case "live", "replay":
					stream, err := data.NewDataServiceClient(conn).StreamPackets(rpc)
					require.NoError(t, err)
					request := &data.PacketBatch{HunterId: node}
					if route == "replay" {
						identity := packetwire.BestEffortReplayIdentity{ProducerSessionID: "session", CaptureEpoch: "pass"}
						request, err = identity.OpenBatch(node)
						require.NoError(t, err)
					}
					if firstBatch != nil {
						request.Packets = firstBatch.Packets
						if route == "live" {
							request.Sequence = firstBatch.Sequence
						}
					}
					return delayedPacketOpen(t, rpc, stream, request, func(c *data.StreamControl) {
						require.Equal(t, request.Sequence, c.AckSequence)
						if route == "replay" {
							require.EqualValues(t, packetwire.OfflineProvenanceVersion, c.OfflineProvenanceVersion)
						}
					})
				case "relay":
					stream, err := data.NewRelayDataServiceClient(conn).StreamRelayPackets(rpc)
					require.NoError(t, err)
					request := &data.RelayPacketMessage{ProtocolVersion: 1, RelayId: node, Batch: firstBatch}
					return delayedPacketOpen(t, rpc, stream, request, func(c *data.StreamControl) {
						require.Zero(t, c.AckSequence)
					})
				default:
					stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(rpc)
					require.NoError(t, err)
					id := &data.RawPacketIdentity{
						SourceId:          "edge",
						ProducerSessionId: "retained",
						CaptureEpoch:      "pass",
						DestinationId:     "central",
						AckScope:          "central",
					}
					request := &data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, Batch: firstBatch}
					if relay {
						request.RelayId = node
					}
					return delayedPacketOpen(t, rpc, stream, request, func(c *data.ReliablePacketControl) {
						v, err := packetreceipt.LoadVerifier("central", cert)
						require.NoError(t, err)
						require.NoError(t, v.Verify(c.Receipt, id, nil))
					})
				}
			}
			lastContact := func() int64 {
				t.Helper()
				if !relay {
					hunters := p.hunterManager.GetAll(node)
					require.Len(t, hunters, 1)
					require.Zero(t, hunters[0].PacketsReceived)
					require.Zero(t, hunters[0].PacketReceiptCounters.GetAcceptedPacketProducts())
					return hunters[0].LastHeartbeat
				}
				proc := p.downstreamManager.Get(node)
				contract, ok := p.downstreamManager.AdmitPacketStream(node)
				require.True(t, ok)
				var contact int64
				require.NoError(t, p.downstreamManager.WithPacketStreamRegistration(ctx, node, contract, func() error {
					contact = proc.LastSeen.UnixNano()
					return nil
				}))
				return contact
			}
			checkNoPacketReceipt := func(contact int64) {
				t.Helper()
				require.Equal(t, contact, lastContact())
				require.Empty(t, p.hunterManager.PacketBatchReports())
				require.Empty(t, p.downstreamManager.PacketBatchReports())
				require.Zero(t, p.packetsReceived.Load())
				require.Zero(t, p.packetCustody.store.Stats())
			}
			batch := &data.PacketBatch{
				HunterId: "edge", Sequence: 1,
				Packets: []*data.CapturedPacket{{Data: []byte{0x45}, CaptureLength: 1, OriginalLength: 1}},
			}
			prior := register(streamregistration.Version)
			late := open(conn, prior, nil)
			current := register(streamregistration.Version)
			contact := lastContact()
			require.NotEqual(t, prior, current)
			late(codes.Aborted)
			open(conn, nil, nil)(codes.Aborted)
			other, _, _ := pki.identity(t, node)
			open(f.dial(t, other), current, nil)(codes.PermissionDenied)
			open(conn, current, batch)(codes.InvalidArgument)
			checkNoPacketReceipt(contact)
			open(conn, current, nil)(codes.OK)
			checkNoPacketReceipt(contact)
			register(0)
			contact = lastContact()
			open(conn, current, nil)(codes.Aborted)
			checkNoPacketReceipt(contact)
			if route == "live" {
				// Legacy live ingress accepts the packet batch as its first message.
				open(conn, nil, batch)(codes.OK)
				require.EqualValues(t, 1, p.hunterManager.GetAll(node)[0].PacketsReceived)
				require.Len(t, p.hunterManager.PacketBatchReports(), 1)
			} else {
				open(conn, nil, nil)(codes.OK)
				checkNoPacketReceipt(contact)
			}
		})
	}
}

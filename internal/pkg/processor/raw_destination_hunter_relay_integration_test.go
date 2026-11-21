//go:build all

package processor

import (
	"bytes"
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/failover"
	edge "github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type relayedAuthenticationObservation struct {
	request   *data.RawDestinationAuthRequest
	statement *data.RawDestinationAuthStatement
}

type relayedAuthenticationNative struct{ filter voip.ApplicationFilter }

func (*relayedAuthenticationNative) ProcessPacket(capture.PacketInfo) bool { return true }
func (*relayedAuthenticationNative) FinishCapture(context.Context) error   { return nil }
func (p *relayedAuthenticationNative) SetApplicationFilter(filter voip.ApplicationFilter) {
	p.filter = filter
}

// Only authentication replies are faulted. Registration, reliable readiness,
// delegation checks, forwarding and authority signing use the real processors.
func TestHunterRelayedDestinationAuthenticationPreservesEndAuthority(t *testing.T) {
	for _, mode := range []string{"grant", "omitted intent", "relay forgery", "prior nonce replay", "unsigned permission denied", "unsigned unauthenticated", "old peer", "malformed statement", "origin registration replaced"} {
		t.Run(mode, func(t *testing.T) {
			pki := newRelayTestPKI(t)
			forwarded := make(chan relayedAuthenticationObservation, 8)
			incoming := make(chan *data.RawDestinationAuthRequest, 8)
			returned := make(chan codes.Code, 8)
			release := make(chan struct{})
			releaseOnce := sync.OnceFunc(func() { close(release) })
			t.Cleanup(releaseOnce)
			var authorityCalls atomic.Int32
			authority, authorityAddress, verifier := rawDestinationAuthority(t, pki, grpc.UnaryInterceptor(func(ctx context.Context, request any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
				response, err := handler(ctx, request)
				if info.FullMethod != data.ReliablePacketService_AuthenticateDestination_FullMethodName || err != nil {
					return response, err
				}
				observation := relayedAuthenticationObservation{proto.Clone(request.(*data.RawDestinationAuthRequest)).(*data.RawDestinationAuthRequest), proto.Clone(response.(*data.RawDestinationAuthStatement)).(*data.RawDestinationAuthStatement)}
				select {
				case forwarded <- observation:
				default:
				}
				if authorityCalls.Add(1) == 1 {
					select {
					case <-release:
					case <-ctx.Done():
						return nil, status.FromContextError(ctx.Err()).Err()
					}
				}
				return response, err
			}))
			relayPair, relayCertificate, relayKey := pki.identity(t, "relay")
			relaySigner, err := packetreceipt.LoadSigner("authority", relayCertificate, relayKey)
			require.NoError(t, err)
			var calls atomic.Int32
			var replayMu sync.Mutex
			var oldStatement *data.RawDestinationAuthStatement
			relay, err := newTestProcessor(t, Config{ProcessorID: "relay", ListenAddr: "127.0.0.1:0", UpstreamAddr: authorityAddress, TLSEnabled: true, TLSClientAuth: true, TLSCAFile: pki.caFile, TLSCertFile: relayCertificate, TLSKeyFile: relayKey})
			require.NoError(t, err)
			relayAddress := serveRelayTestProcessor(t, relay, relayPair, pki.pool, grpc.UnaryInterceptor(func(ctx context.Context, request any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (response any, rpcErr error) {
				if info.FullMethod != data.ReliablePacketService_AuthenticateDestination_FullMethodName {
					return handler(ctx, request)
				}
				attempt := calls.Add(1)
				select {
				case incoming <- proto.Clone(request.(*data.RawDestinationAuthRequest)).(*data.RawDestinationAuthRequest):
				default:
				}
				defer func() {
					select {
					case returned <- status.Code(rpcErr):
					default:
					}
				}()
				switch mode {
				case "unsigned permission denied":
					return nil, status.Error(codes.PermissionDenied, "unsigned relay status")
				case "unsigned unauthenticated":
					return nil, status.Error(codes.Unauthenticated, "unsigned relay status")
				case "old peer":
					return nil, status.Error(codes.Unimplemented, "legacy relay method")
				case "origin registration replaced":
					if attempt > 1 {
						return nil, status.Error(codes.Unavailable, "hold subsequent authentication")
					}
				}
				response, rpcErr = handler(ctx, request)
				if rpcErr != nil {
					return response, rpcErr
				}
				statement := proto.Clone(response.(*data.RawDestinationAuthStatement)).(*data.RawDestinationAuthStatement)
				switch mode {
				case "relay forgery":
					statement.Signature = nil
					if err := relaySigner.SignDestinationAuthentication(statement); err != nil {
						return nil, err
					}
				case "malformed statement":
					statement.ProtoReflect().SetUnknown([]byte{0x48, 0x01})
				case "prior nonce replay":
					replayMu.Lock()
					defer replayMu.Unlock()
					if oldStatement == nil {
						oldStatement = statement
						return nil, status.Error(codes.Unavailable, "save one old valid response")
					}
					statement = proto.Clone(oldStatement).(*data.RawDestinationAuthStatement)
				}
				return statement, nil
			}))
			require.NoError(t, relay.upstreamManager.Start())
			require.Eventually(t, relay.upstreamManager.IsConnected, 5*time.Second, time.Millisecond)
			edgePair, edgeCertificate, edgeKey := pki.identity(t, "edge")
			delivery := packetforwarding.Config{DeliveryProfile: "reliable", AckScope: "central", DestinationID: "authority", TrustedCert: authority.config.PacketCustody.SigningCertificate, Spool: packetforwarding.SpoolConfig{Directory: filepath.Join(t.TempDir(), "origin"), Protection: "private", MaxBytes: 1 << 20, MaxRecords: 16, MaxAge: time.Hour}}
			spoolConfig, err := delivery.SpoolConfig("edge")
			require.NoError(t, err)
			require.NoError(t, packetspool.Initialize(spoolConfig))
			spool, err := packetspool.Open(spoolConfig)
			require.NoError(t, err)
			seed, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: bytes.Repeat([]byte{0}, 64), CaptureLength: 64, OriginalLength: 64, LinkType: 1, TimestampNs: time.Now().UnixNano()}}})
			require.NoError(t, err)
			original := proto.Clone(seed.Batch).(*data.PacketBatch)
			require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
			identity, saved := spool.Identity(), spool.Status().DestinationAccess
			require.NoError(t, spool.Close())
			file, err := os.Create(filepath.Join(t.TempDir(), "empty.pcap"))
			require.NoError(t, err)
			require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
			require.NoError(t, file.Close())
			var captures, nativeStarts, nativeCloses atomic.Int32
			var matcherInstalled atomic.Bool
			intent := destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}
			if mode == "omitted intent" {
				intent = destinationaccess.Intent{}
			}
			// Retained-block cases intentionally cannot settle selected output.
			// Exercise their typed drain result without waiting the product default
			// in every authentication vector. A successful grant keeps defaults.
			var drainTimeout, totalTimeout time.Duration
			if mode != "grant" {
				drainTimeout, totalTimeout = 100*time.Millisecond, time.Second
			}
			h, err := edge.New(edge.Config{ShutdownDrainTimeout: drainTimeout, ShutdownTimeout: totalTimeout, HunterID: "edge", ProcessorAddr: relayAddress, Failover: failover.Config{AttemptTimeout: 5 * time.Second, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond}, CaptureInterfaces: func() []pcaptypes.PcapInterface {
				captures.Add(1)
				return []pcaptypes.PcapInterface{pcaptypes.CreateOfflineInterface(file)}
			}, BufferSize: 16, BatchSize: 1, BatchTimeout: 10 * time.Millisecond, NoFilterPolicy: "allow", SupportedFilterTypes: []string{"bpf", "ip_address"}, TLSEnabled: true, TLSCAFile: pki.caFile, TLSCertFile: edgeCertificate, TLSKeyFile: edgeKey, Packets: delivery, PacketDestinationAccess: intent})
			require.NoError(t, err)
			require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(context.Context, *edge.Hunter) (edge.CaptureProtocolPass, error) {
				processor := &relayedAuthenticationNative{}
				return edge.CaptureProtocolPass{Processor: processor, Start: func() { matcherInstalled.Store(processor.filter != nil); nativeStarts.Add(1) }, Close: func() error { nativeCloses.Add(1); return nil }}, nil
			}))
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- h.Start(ctx) }()
			joined := false
			assertJoinedResult := func(err error) {
				t.Helper()
				if mode == "grant" {
					require.NoError(t, err)
					return
				}
				var shutdownErr *huntershutdown.Error
				require.ErrorIs(t, err, huntershutdown.ErrIncompleteDelivery)
				require.ErrorAs(t, err, &shutdownErr)
				require.Equal(t, huntershutdown.IncompleteDelivery, shutdownErr.Outcome)
				require.True(t, shutdownErr.OwnerJoined)
				require.ErrorIs(t, err, context.DeadlineExceeded, "blocked retained output exhausts the drain budget")
			}
			t.Cleanup(func() {
				cancel()
				if !joined {
					select {
					case err := <-done:
						assertJoinedResult(err)
					case <-time.After(15 * time.Second):
						t.Error("hunter did not join authentication")
					}
				}
				require.NoError(t, h.Close())
			})
			var first *data.RawDestinationAuthRequest
			select {
			case first = <-incoming:
			case <-time.After(5 * time.Second):
				t.Fatal("hunter did not request relayed destination authentication")
			}
			require.Empty(t, first.RelayId)
			require.True(t, proto.Equal(packetAccessIdentityForRelay(identity), first.Identity))
			require.Zero(t, captures.Load())
			require.Zero(t, nativeStarts.Load())
			var observation relayedAuthenticationObservation
			if mode != "unsigned permission denied" && mode != "unsigned unauthenticated" && mode != "old peer" {
				select {
				case observation = <-forwarded:
				case <-time.After(5 * time.Second):
					t.Fatal("challenge did not reach actual end authority")
				}
				expected := proto.Clone(first).(*data.RawDestinationAuthRequest)
				expected.RelayId = "relay"
				require.True(t, proto.Equal(expected, observation.request), "only relay routing identity may change")
				require.NoError(t, verifier.VerifyDestinationAuthentication(observation.statement, first))
				if mode == "origin registration replaced" {
					conn, err := grpc.NewClient(relayAddress, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{edgePair}, RootCAs: pki.pool})))
					require.NoError(t, err)
					registrationCtx, done := context.WithTimeout(context.Background(), 5*time.Second)
					_, err = management.NewManagementServiceClient(conn).RegisterHunter(registrationCtx, &management.HunterRegistration{HunterId: "edge", RawLinkTypeBits: 32, PacketViewProfile: 1})
					done()
					require.NoError(t, err)
					require.NoError(t, conn.Close())
				}
			}
			releaseOnce()
			select {
			case code := <-returned:
				if mode == "origin registration replaced" {
					require.Equal(t, codes.FailedPrecondition, code)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("authentication did not return")
			}
			processed := first
			if mode == "grant" {
				require.Eventually(t, func() bool { return captures.Load() > 0 && h.GetStatsCollector().ToProto(0).GetPacketsForwarded() == 1 }, 5*time.Second, 5*time.Millisecond)
				require.EqualValues(t, 1, nativeStarts.Load())
				require.True(t, matcherInstalled.Load())
			} else if mode == "omitted intent" {
				require.Eventually(t, func() bool { return h.GetStatsCollector().ToProto(0).GetProcessorSelection().GetState() == "connected" }, 5*time.Second, 5*time.Millisecond)
			} else if mode == "prior nonce replay" {
				var second *data.RawDestinationAuthRequest
				select {
				case second = <-incoming:
				case <-time.After(5 * time.Second):
					t.Fatal("failed attempt did not request a fresh challenge")
				}
				require.True(t, proto.Equal(first.Identity, second.Identity))
				require.NotEqual(t, first.Challenge, second.Challenge)
				require.Error(t, verifier.VerifyDestinationAuthentication(observation.statement, second), "valid prior grant must fail for the replacement attempt")
				processed = second
				select {
				case <-returned:
				case <-time.After(5 * time.Second):
					t.Fatal("replayed statement did not return")
				}
			}
			if mode != "grant" && mode != "omitted intent" {
				// A server return is not a client-consumption barrier. The next
				// fresh request proves the hunter processed and refused the prior
				// reply before cancellation can conceal a mistakenly accepted grant.
				select {
				case next := <-incoming:
					require.True(t, proto.Equal(processed.Identity, next.Identity))
					require.NotEqual(t, processed.Challenge, next.Challenge)
				case <-time.After(5 * time.Second):
					t.Fatal("hunter did not complete rejection before the next fresh attempt")
				}
				require.Zero(t, captures.Load())
				require.Zero(t, nativeStarts.Load())
				require.Zero(t, h.GetStatsCollector().ToProto(0).GetPacketsForwarded())
			}
			cancel()
			select {
			case err := <-done:
				joined = true
				assertJoinedResult(err)
			case <-time.After(15 * time.Second):
				t.Fatal("hunter did not join")
			}
			select {
			case <-h.RunDone():
			default:
				t.Fatal("Start result preceded actual owner completion")
			}
			require.NoError(t, h.Close())
			spool, err = packetspool.Open(spoolConfig)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			require.Equal(t, identity, spool.Identity())
			require.EqualValues(t, 1, spool.Status().LastSequence)
			if mode == "grant" {
				require.Equal(t, destinationaccess.Enabled, spool.Status().DestinationAccess.Mode)
				require.Equal(t, saved.Generation, spool.Status().DestinationAccess.Generation)
				require.EqualValues(t, 1, spool.Status().AckedSequence)
				require.Zero(t, spool.Status().PendingRecords)
				require.EqualValues(t, 1, nativeCloses.Load())
			} else {
				custody := authority.packetCustody.store.Stats()
				require.Zero(t, custody.HistoryRecords, "failed authentication cannot hand custody to the end authority")
				require.Zero(t, custody.PendingRecords)
				require.Zero(t, custody.PendingBytes)
				require.Zero(t, authority.packetsReceived.Load())
				require.Zero(t, captures.Load())
				require.Zero(t, nativeStarts.Load())
				require.Zero(t, nativeCloses.Load())
				require.Equal(t, saved, spool.Status().DestinationAccess)
				require.Zero(t, spool.Status().AckedSequence)
				require.EqualValues(t, 1, spool.Status().PendingRecords)
				batches, err := spool.BatchesAfter(0, 1)
				require.NoError(t, err)
				require.Len(t, batches, 1)
				require.True(t, proto.Equal(original, batches[0]))
			}
		})
	}
}

func packetAccessIdentityForRelay(id packetspool.Identity) *data.RawPacketIdentity {
	return &data.RawPacketIdentity{SourceId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, DestinationId: id.DestinationID, AckScope: id.AckScope}
}

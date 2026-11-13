//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func openRetirementContractStream(t *testing.T, ctx context.Context, address string, pki relayTestPKI, id *data.RawPacketIdentity, offer uint32) (data.ReliablePacketService_StreamReliablePacketsClient, *data.ReliablePacketControl, error) {
	t.Helper()
	pair, _, _ := pki.identity(t, id.SourceId)
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: pki.pool})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	_, err = management.NewManagementServiceClient(conn).RegisterHunter(ctx, &management.HunterRegistration{HunterId: id.SourceId})
	require.NoError(t, err)
	stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, SessionRetirementVersion: offer}))
	ready, err := stream.Recv()
	return stream, ready, err
}

func TestDirectReliableSessionRetirementContractIsNegotiatedAndSigned(t *testing.T) {
	pki := newRelayTestPKI(t)
	pair, cert, key := pki.identity(t, "central")
	config := reliableMediaConfiguration(t, pki, cert, key)
	config.MediaRules = MediaRulesConfig{}
	p, err := newTestProcessor(t, config)
	require.NoError(t, err)
	address := serveRelayTestProcessor(t, p, pair, pki.pool)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p.startPacketCustody(ctx)
	verifier, err := packetreceipt.LoadVerifier("central", cert)
	require.NoError(t, err)
	for _, offer := range []uint32{0, 1, 2} {
		t.Run(fmt.Sprint(offer), func(t *testing.T) {
			id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: fmt.Sprintf("session-%d", offer), CaptureEpoch: "epoch", DestinationId: "central", AckScope: "receiver"}
			stream, ready, err := openRetirementContractStream(t, ctx, address, pki, id, offer)
			if offer == 2 {
				require.Equal(t, codes.InvalidArgument, status.Code(err))
				return
			}
			require.NoError(t, err)
			require.Equal(t, offer, ready.SessionRetirementVersion)
			require.Zero(t, ready.Receipt.SessionRetirementVersion)
			require.False(t, ready.Receipt.Retired)
			require.NoError(t, verifier.Verify(ready.Receipt, id, nil))
			require.NoError(t, stream.Send(rawRetirementRequest(id)))
			control, err := stream.Recv()
			require.NoError(t, err)
			require.Zero(t, control.SessionRetirementVersion, "selection must not recur after readiness")
			require.True(t, control.Receipt.Retired)
			require.Equal(t, offer, control.Receipt.SessionRetirementVersion)
			require.NoError(t, verifier.Verify(control.Receipt, id, nil))
			if offer == 1 {
				downgrade := proto.Clone(control.Receipt).(*data.RawPacketReceipt)
				downgrade.SessionRetirementVersion = 0
				require.Error(t, verifier.Verify(downgrade, id, nil))
			}
			require.NoError(t, stream.CloseSend())
		})
	}
	id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "late-offer", CaptureEpoch: "epoch", DestinationId: "central", AckScope: "receiver"}
	stream, _, err := openRetirementContractStream(t, ctx, address, pki, id, 1)
	require.NoError(t, err)
	request := rawRetirementRequest(id)
	request.SessionRetirementVersion = 1
	require.NoError(t, stream.Send(request))
	_, err = stream.Recv()
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestRetiredLegacyTombstoneRequiresFlushBeforeSignedContractUpgrade(t *testing.T) {
	pki := newRelayTestPKI(t)
	pair, cert, key := pki.identity(t, "central")
	config := reliableMediaConfiguration(t, pki, cert, key)
	config.MediaRules = MediaRulesConfig{}
	output := DefaultPcapWriterConfig()
	output.Enabled, output.OutputDir = true, t.TempDir()
	config.PcapWriterConfig = output
	p, err := newTestProcessor(t, config)
	require.NoError(t, err)
	address := serveRelayTestProcessor(t, p, pair, pki.pool)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "retained", CaptureEpoch: "epoch", DestinationId: "central", AckScope: "receiver"}
	_, _, err = p.packetCustody.store.Accept(rawRetirementRequest(id))
	require.ErrorIs(t, err, packetreceipt.ErrRetirementPending)
	_, err = p.packetCustody.store.CompleteRetirement(id)
	require.NoError(t, err)
	require.NoError(t, p.sessionOutputManager.WritePacket("flush-boundary", "a", "b", time.Unix(100, 0), []byte{1}, layers.LinkTypeEthernet, false))
	manager := p.sessionOutputManager.writer
	manager.mu.RLock()
	writer := manager.writers["flush-boundary"]
	manager.mu.RUnlock()
	require.NotNil(t, writer)
	writer.mu.Lock()
	require.NoError(t, writer.sipFile.Close())
	writer.mu.Unlock()
	// Legacy retry remains compatible, but the new stronger signature cannot be
	// minted over a historical tombstone while current configured flush fails.
	for _, offer := range []uint32{0, 1} {
		stream, _, err := openRetirementContractStream(t, ctx, address, pki, id, offer)
		require.NoError(t, err)
		require.NoError(t, stream.Send(rawRetirementRequest(id)))
		control, err := stream.Recv()
		if offer == 0 {
			require.NoError(t, err)
			require.Zero(t, control.Receipt.SessionRetirementVersion)
			require.NoError(t, stream.CloseSend())
		} else {
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			require.Nil(t, control)
		}
	}
	writer.mu.Lock()
	writer.sipFile, err = os.OpenFile(writer.sipFilePath, os.O_WRONLY|os.O_APPEND, 0o600)
	writer.mu.Unlock()
	require.NoError(t, err)
	stream, _, err := openRetirementContractStream(t, ctx, address, pki, id, 1)
	require.NoError(t, err)
	require.NoError(t, stream.Send(rawRetirementRequest(id)))
	control, err := stream.Recv()
	require.NoError(t, err)
	require.EqualValues(t, 1, control.Receipt.SessionRetirementVersion)
	verifier, err := packetreceipt.LoadVerifier("central", cert)
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(control.Receipt, id, nil))
	require.NoError(t, stream.CloseSend())
}

type limitedSessionRetirementStream struct {
	grpc.ServerStream
	selected            uint32
	rewriteReady        bool
	dropRetiredContract bool
}

func (s *limitedSessionRetirementStream) RecvMsg(value any) error {
	if err := s.ServerStream.RecvMsg(value); err != nil {
		return err
	}
	if message, ok := value.(*data.ReliablePacketMessage); ok && message.Batch == nil && !message.RetireSession && len(message.Losses) == 0 && !s.rewriteReady {
		message.SessionRetirementVersion = s.selected
	}
	return nil
}
func (s *limitedSessionRetirementStream) SendMsg(value any) error {
	if control, ok := value.(*data.ReliablePacketControl); ok && s.dropRetiredContract && control.Receipt != nil && control.Receipt.Retired {
		control.Receipt.SessionRetirementVersion = 0
	}
	if control, ok := value.(*data.ReliablePacketControl); ok && s.rewriteReady && control.Receipt != nil && !control.Receipt.Retired && control.Receipt.Sequence == 0 && control.Receipt.LossGeneration == 0 {
		control.SessionRetirementVersion = s.selected
	}
	return s.ServerStream.SendMsg(value)
}

func TestCentralReliableSessionRetirementPreservesActualSelectionAndSignature(t *testing.T) {
	for _, tc := range []struct {
		name            string
		offer, upstream uint32
		rewrite         bool
		refuse          bool
		dropRetired     bool
	}{{"supported", 1, 1, false, false, false}, {"legacy-route", 1, 0, false, false, false}, {"legacy-client", 0, 0, false, false, false}, {"unsolicited-selection", 0, 1, true, true, false}, {"retired-version-downgrade", 1, 1, false, false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			pki := newRelayTestPKI(t)
			pair, cert, key := pki.identity(t, "central")
			config := reliableMediaConfiguration(t, pki, cert, key)
			config.MediaRules = MediaRulesConfig{}
			config.RelayOrigins = map[string][]string{"relay": {"edge"}}
			central, err := newTestProcessor(t, config)
			require.NoError(t, err)
			centralAddress := serveRelayTestProcessor(t, central, pair, pki.pool, grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
				return handler(srv, &limitedSessionRetirementStream{ServerStream: stream, selected: tc.upstream, rewriteReady: tc.rewrite, dropRetiredContract: tc.dropRetired})
			}))
			pair, relayCert, relayKey := pki.identity(t, "relay")
			relay, err := newTestProcessor(t, Config{ProcessorID: "relay", ListenAddr: "127.0.0.1:0", UpstreamAddr: centralAddress, TLSEnabled: true, TLSClientAuth: true, TLSCAFile: pki.caFile, TLSCertFile: relayCert, TLSKeyFile: relayKey})
			require.NoError(t, err)
			relayAddress := serveRelayTestProcessor(t, relay, pair, pki.pool)
			require.NoError(t, relay.upstreamManager.Start())
			require.Eventually(t, relay.upstreamManager.IsConnected, 5*time.Second, time.Millisecond)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			central.startPacketCustody(ctx)
			id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "session", CaptureEpoch: "epoch", DestinationId: "central", AckScope: "central"}
			stream, ready, err := openRetirementContractStream(t, ctx, relayAddress, pki, id, tc.offer)
			if tc.refuse {
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.upstream, ready.SessionRetirementVersion)
			verifier, err := packetreceipt.LoadVerifier("central", cert)
			require.NoError(t, err)
			require.NoError(t, verifier.Verify(ready.Receipt, id, nil))
			require.NoError(t, stream.Send(rawRetirementRequest(id)))
			control, err := stream.Recv()
			if tc.dropRetired {
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
				require.Nil(t, control)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.upstream, control.Receipt.SessionRetirementVersion)
			require.NoError(t, verifier.Verify(control.Receipt, id, nil))
			if tc.name == "supported" {
				late := rawRetirementRequest(id)
				late.SessionRetirementVersion = 1
				require.NoError(t, stream.Send(late))
				_, err = stream.Recv()
				require.Equal(t, codes.InvalidArgument, status.Code(err))
				return
			}
			require.NoError(t, stream.CloseSend())
		})
	}
}

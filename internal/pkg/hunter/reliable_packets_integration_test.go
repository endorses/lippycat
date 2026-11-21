//go:build all

package hunter

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func TestReliableRawRejectsUnwiredHTTPKeylog(t *testing.T) {
	for _, key := range []string{"hunter.http.tls_keylog", "hunter.http.tls_keylog_pipe", "http.tls_keylog", "http.tls_decryption_enabled"} {
		t.Run(key, func(t *testing.T) {
			previous := viper.Get(key)
			t.Cleanup(func() { viper.Set(key, previous) })
			if key == "http.tls_decryption_enabled" {
				viper.Set(key, true)
			} else {
				viper.Set(key, "keylog")
			}
			h := &Hunter{config: Config{Packets: packetforwarding.Config{DeliveryProfile: "reliable", DestinationID: "receiver", TrustedCert: "receipt.pem", Spool: packetforwarding.SpoolConfig{Directory: "spool", Protection: "private"}}}}
			require.ErrorContains(t, h.configureReliablePackets(), "matched-session key attachment")
		})
	}
}

type legacyRawReceiver struct {
	management.UnimplementedManagementServiceServer
}

func (*legacyRawReceiver) RegisterHunter(_ context.Context, request *management.HunterRegistration) (*management.RegistrationResponse, error) {
	return &management.RegistrationResponse{Accepted: true, AssignedId: request.HunterId, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS}, nil
}

func rawIntegrationCertificate(t *testing.T) (tls.Certificate, string, string, *x509.CertPool) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"edge", "receiver"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	certFile, keyFile := filepath.Join(t.TempDir(), "certificate.pem"), filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600))
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, certFile, keyFile, pool
}

func offlineRawPacket(t *testing.T, sequence byte) capture.PacketInfo {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2), Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 12345, DstPort: 23456}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload{sequence}))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LinkTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, int64(sequence)*1000000), CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}
	return capture.PacketInfo{Packet: packet, Interface: "eth0", LinkType: layers.LinkTypeEthernet}
}

func TestReliableRawOfflineProductionRestartAndReceiverReceipt(t *testing.T) {
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	legacyListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	legacy := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})))
	management.RegisterManagementServiceServer(legacy, &legacyRawReceiver{})
	legacyDone := make(chan error, 1)
	go func() { legacyDone <- legacy.Serve(legacyListener) }()
	t.Cleanup(func() {
		legacy.Stop()
		if err := <-legacyDone; !errors.Is(err, grpc.ErrServerStopped) {
			require.NoError(t, err)
		}
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())
	delivery := packetforwarding.Config{DeliveryProfile: "reliable", AckScope: "receiver", DestinationID: "receiver", TrustedCert: certificate, Spool: packetforwarding.SpoolConfig{Directory: filepath.Join(t.TempDir(), "origin"), Protection: "private", MaxBytes: 1 << 20, MaxRecords: 16}}
	spoolConfig, err := delivery.SpoolConfig("edge")
	require.NoError(t, err)
	require.NoError(t, packetspool.Initialize(spoolConfig))
	config := Config{CaptureInterfaces: emptyPathCaptureInterfaces(t), HunterID: "edge", Processors: []failover.Endpoint{{Address: address}}, Failover: failover.Config{AttemptTimeout: 100 * time.Millisecond, ReconnectAttempts: 0, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond}, BufferSize: 16, BatchSize: 1, BatchTimeout: 10 * time.Millisecond, TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, NoFilterPolicy: "allow", Packets: delivery}
	config.Processors = append([]failover.Endpoint{{Address: legacyListener.Addr().String()}}, config.Processors...)
	h, err := New(config)
	require.NoError(t, err)
	originalCounterEpoch := h.statsCollector.ToProto(0).CounterEpoch
	// Model an already confirmed authoritative empty policy. Configured allow
	// alone cannot authorize disconnected capture before the first policy snapshot.
	require.NoError(t, h.filterManager.SetInitialFilters(nil))
	// The synthetic empty source satisfies real startup; feed the production
	// capture queue with generated packets for disconnected durable production.
	require.NoError(t, h.captureManager.PrepareBuffer())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Start(ctx) }()
	var expected [][]byte
	for i := byte(1); i <= 3; i++ {
		packet := offlineRawPacket(t, i)
		expected = append(expected, append([]byte(nil), packet.Packet.Data()...))
		require.True(t, h.captureManager.GetPacketBuffer().Send(packet))
	}
	require.Eventually(t, func() bool { return h.packetSpool.Status().PendingRecords == 3 }, 5*time.Second, 5*time.Millisecond, "disconnected capture must keep producing durable raw records")
	require.Zero(t, h.statsCollector.GetForwarded(), "retention without signed custody does not forward packets")
	require.Zero(t, h.packetReplay.Load())
	identity := h.packetSpool.Identity()
	cancel()
	result := <-done
	require.ErrorIs(t, result, huntershutdown.ErrIncompleteDelivery, "the disconnected sender intentionally retains three products for restart")
	require.ErrorIs(t, result, context.DeadlineExceeded)
	var outcome *huntershutdown.Error
	require.ErrorAs(t, result, &outcome)
	require.True(t, outcome.OwnerJoined)
	require.Equal(t, identity, h.packetSpool.Identity())
	require.EqualValues(t, 3, h.packetSpool.Status().PendingRecords)
	require.Zero(t, h.packetSpool.Status().AckedSequence)
	require.NoError(t, h.terminalError())
	require.NoError(t, h.Close())
	// Reopening preserves the original producer session and unacknowledged work.
	h, err = New(config)
	require.NoError(t, err)
	require.NotEqual(t, originalCounterEpoch, h.statsCollector.ToProto(0).CounterEpoch, "restart creates a fresh collector lifetime, independent of recovered custody")
	require.NotNil(t, h.statsCollector.ToProto(0).CountersSaturated)
	require.False(t, h.statsCollector.ToProto(0).GetCountersSaturated())
	require.Equal(t, identity, h.packetSpool.Identity())
	store := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "receiver"), DestinationID: "receiver", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 4096, MaxSessions: 4, MaxRecords: 16, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(store))
	output := filepath.Join(t.TempDir(), "received.pcap")
	p, err := processor.New(processor.Config{ProcessorID: "receiver", ListenAddr: address, FilterFile: filepath.Join(t.TempDir(), "filters", "filters.yaml"), WriteFile: output, TLSEnabled: true, TLSClientAuth: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, PacketCustody: processor.PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: "receiver", SigningCertificate: certificate, SigningKey: key}})
	require.NoError(t, err)
	processorCtx, stopProcessor := context.WithCancel(context.Background())
	processorDone := make(chan error, 1)
	go func() { processorDone <- p.Start(processorCtx) }()
	t.Cleanup(func() { stopProcessor(); require.NoError(t, <-processorDone) })
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan error, 1)
	go func() { done <- h.Start(ctx) }()
	hunterStopped := false
	t.Cleanup(func() {
		if !hunterStopped {
			cancel()
			require.NoError(t, <-done)
		}
		require.NoError(t, h.Close())
	})
	require.Eventually(t, func() bool {
		status := h.packetSpool.Status()
		return status.PendingRecords == 0 && status.AckedSequence == 3
	}, 10*time.Second, 5*time.Millisecond)
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, RootCAs: roots})))
	require.NoError(t, err)
	defer func() { require.NoError(t, conn.Close()) }()
	client := management.NewManagementServiceClient(conn)
	require.Eventually(t, func() bool {
		query, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		status, err := client.GetHunterStatus(query, &management.StatusRequest{})
		return err == nil && status.ProcessorStats.TotalPacketsReceived == 3
	}, 5*time.Second, 5*time.Millisecond)
	// Graceful output shutdown precedes file inspection. The registered cleanup
	// consumes Start's completion, so only initiate shutdown here.
	cancel()
	require.NoError(t, <-done)
	hunterStopped = true
	require.EqualValues(t, 3, h.statsCollector.GetForwarded(), "recovered records count once at verified durable custody")
	require.EqualValues(t, 3, h.packetReplay.Load())
	_, deliveryCounters := h.packetDelivery.SnapshotWithSpool()
	require.Equal(t, deliveryCounters.AcknowledgedPacketProducts, h.statsCollector.GetForwarded())
	require.NoError(t, p.Shutdown())
	file, err := os.Open(output)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	for i, want := range expected {
		got, info, err := reader.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, want, got)
		require.Equal(t, time.Unix(1700000000, int64(i+1)*1000000).UnixNano(), info.Timestamp.UnixNano())
	}
}

// The observer delegates selection to the installed production matcher and
// reports the completed decision so the negative assertion needs no sleep.
type initializationObservedFilter struct {
	*ApplicationFilter
	selected chan bool
}

func (f *initializationObservedFilter) MatchPacketWithIDs(packet gopacket.Packet) (bool, []string) {
	matched, ids := f.ApplicationFilter.MatchPacketWithIDs(packet)
	f.selected <- matched
	return matched, ids
}

func (f *initializationObservedFilter) MatchPacketWithSelectionProof(packet gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	matched, ids, proof := f.ApplicationFilter.MatchPacketWithSelectionProof(packet)
	f.selected <- matched
	return matched, ids, proof
}

func TestReliableRawAbsentPolicyCannotRetainConfiguredAllow(t *testing.T) {
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	peer := &initializationBarrierPeer{registration: make(chan struct{}, 1), accept: make(chan struct{}), packets: make(chan *data.PacketBatch, 1)}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})))
	management.RegisterManagementServiceServer(server, peer)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-served) })
	delivery := packetforwarding.Config{DeliveryProfile: "reliable", AckScope: "receiver", DestinationID: "receiver", TrustedCert: certificate, Spool: packetforwarding.SpoolConfig{Directory: filepath.Join(t.TempDir(), "origin"), Protection: "private", MaxBytes: 1 << 20, MaxRecords: 16}}
	spoolConfig, err := delivery.SpoolConfig("uninitialized-edge")
	require.NoError(t, err)
	require.NoError(t, packetspool.Initialize(spoolConfig))
	h, err := New(Config{CaptureInterfaces: emptyPathCaptureInterfaces(t), HunterID: "uninitialized-edge", ProcessorAddr: listener.Addr().String(), BufferSize: 16, BatchSize: 1, BatchTimeout: time.Millisecond, TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, NoFilterPolicy: "allow", Packets: delivery, Failover: failover.Config{AttemptTimeout: 5 * time.Second, RetryInitial: time.Millisecond, RetryMax: time.Millisecond}})
	require.NoError(t, err)
	require.NoError(t, h.captureManager.PrepareBuffer())
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan error, 1)
	go func() { finished <- h.Start(ctx) }()
	t.Cleanup(func() {
		before := h.packetSpool.Status()
		cancel()
		result := <-finished
		require.ErrorIs(t, result, huntershutdown.ErrIncompleteDelivery, "the explicit policy later selects one product while registration remains held")
		require.ErrorIs(t, result, context.DeadlineExceeded)
		var outcome *huntershutdown.Error
		require.ErrorAs(t, result, &outcome)
		require.True(t, outcome.OwnerJoined)
		require.EqualValues(t, 1, before.PendingRecords)
		after := h.packetSpool.Status()
		require.Equal(t, before.Identity, after.Identity)
		require.Equal(t, before.LastSequence, after.LastSequence)
		require.Equal(t, before.AckedSequence, after.AckedSequence)
		require.Equal(t, before.PendingRecords, after.PendingRecords)
		require.NoError(t, h.terminalError())
		require.NoError(t, h.Close())
	})
	select {
	case <-peer.registration:
	case <-time.After(5 * time.Second):
		t.Fatal("registration barrier not reached")
	}
	require.False(t, h.applicationFilter.IsPolicyInitialized())
	observed := &initializationObservedFilter{ApplicationFilter: h.applicationFilter, selected: make(chan bool, 2)}
	// No packet has entered this producer yet; channel admission below publishes
	// the installed observer before the producer can access the matcher.
	h.packetProducer.SetApplicationFilter(observed)
	require.True(t, h.captureManager.GetPacketBuffer().Send(offlineRawPacket(t, 1)))
	select {
	case selected := <-observed.selected:
		require.False(t, selected)
	case <-time.After(5 * time.Second):
		t.Fatal("packet did not reach application selection")
	}
	require.Zero(t, h.packetSpool.Status().PendingRecords)
	require.Zero(t, h.packetSpool.Status().LastSequence)
	// Publish an explicit complete snapshot through the same manager used by the
	// registration/cache path, while transport remains unavailable for delivery.
	require.NoError(t, h.filterManager.SetInitialFilters(nil))
	require.True(t, h.captureManager.GetPacketBuffer().Send(offlineRawPacket(t, 2)))
	select {
	case selected := <-observed.selected:
		require.True(t, selected)
	case <-time.After(5 * time.Second):
		t.Fatal("initialized packet did not reach application selection")
	}
	require.Eventually(t, func() bool { return h.packetSpool.Status().PendingRecords == 1 }, 5*time.Second, time.Millisecond)
	require.EqualValues(t, 1, h.packetSpool.Status().LastSequence)
}

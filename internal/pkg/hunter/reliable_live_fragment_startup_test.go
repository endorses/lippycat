//go:build all

package hunter

import (
	"context"
	"crypto/tls"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type legacyLiveFragmentReceiver struct {
	legacyRawReceiver
	register chan *management.HunterRegistration
}

func (s *legacyLiveFragmentReceiver) RegisterHunter(ctx context.Context, req *management.HunterRegistration) (*management.RegistrationResponse, error) {
	select {
	case s.register <- req:
	default:
	}
	return s.legacyRawReceiver.RegisterHunter(ctx, req)
}

func TestReliableLiveFragmentsRefuseLegacyRouteBeforeCaptureActivation(t *testing.T) {
	pair, cert, key, roots := rawIntegrationCertificate(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})))
	legacy := &legacyLiveFragmentReceiver{register: make(chan *management.HunterRegistration, 1)}
	management.RegisterManagementServiceServer(server, legacy)
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-serveDone) })
	delivery := packetforwarding.Config{DeliveryProfile: "reliable", AckScope: "receiver", DestinationID: "receiver", TrustedCert: cert,
		Spool: packetforwarding.SpoolConfig{Directory: filepath.Join(t.TempDir(), "origin"), Protection: "private"}}
	spoolConfig, err := delivery.SpoolConfig("edge")
	require.NoError(t, err)
	require.NoError(t, packetspool.Initialize(spoolConfig))
	provider := emptyPathCaptureInterfaces(t)
	var starts atomic.Int32
	h, err := New(Config{HunterID: "edge", VoIPMode: true, PreserveFragmentOriginals: true, Packets: delivery, BufferSize: 8, BatchSize: 1,
		TLSEnabled: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key, NoFilterPolicy: "allow",
		Processors: []failover.Endpoint{{Address: listener.Addr().String()}}, Failover: failover.Config{AttemptTimeout: time.Second, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond},
		CaptureInterfaces: func() []pcaptypes.PcapInterface { starts.Add(1); return provider() }})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.Start(ctx) }()
	joined := false
	t.Cleanup(func() {
		cancel()
		if !joined {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("hunter startup did not join")
			}
		}
	})
	select {
	case req := <-legacy.register:
		require.EqualValues(t, 1, req.LiveFragmentOriginalsVersion)
		require.True(t, req.ReliableLiveFragmentCapture)
		// Live custody alone requires neither of the independent file profiles.
		require.Zero(t, req.FragmentOriginalsVersion)
	case <-time.After(5 * time.Second):
		t.Fatal("hunter did not attempt authenticated registration")
	}
	require.Eventually(t, func() bool {
		publication := h.finalControl.Load()
		if publication == nil {
			return false
		}
		status := publication.control.(*connection.Manager).Status()
		return strings.Contains(status.Reason, "live fragment")
	}, 5*time.Second, time.Millisecond)
	require.Zero(t, starts.Load())
	require.Empty(t, h.captureManager.ActiveCaptureEpoch())
	require.EqualValues(t, 1, h.packetSpool.LiveFragmentOriginalsVersion())
	require.Zero(t, h.packetSpool.Status().LastSequence)
	cancel()
	select {
	case err := <-done:
		joined = true
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("hunter startup did not join")
	}
}

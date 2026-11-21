//go:build all

package hunter

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
)

func TestHunterStartMaintainsBlockedPacketCustodyWithoutReadyEndpoint(t *testing.T) {
	_, certificate, key, _ := rawIntegrationCertificate(t)
	delivery := packetforwarding.Config{DeliveryProfile: "reliable", AckScope: "receiver", DestinationID: "receiver", TrustedCert: certificate, Spool: packetforwarding.SpoolConfig{Directory: filepath.Join(t.TempDir(), "origin"), Protection: "private", MaxAge: time.Nanosecond, MaxRecords: 8}}
	cfg, err := delivery.SpoolConfig("edge")
	require.NoError(t, err)
	require.NoError(t, packetspool.Initialize(cfg))
	h, err := New(Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:1", CaptureInterfaces: emptyPathCaptureInterfaces(t), BufferSize: 8, BatchSize: 1, BatchTimeout: time.Millisecond, Packets: delivery, TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, Failover: failover.Config{AttemptTimeout: 100 * time.Millisecond, RetryInitial: time.Millisecond, RetryMax: 10 * time.Millisecond}})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	_, err = h.packetSpool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("retained before disconnect")}}})
	require.NoError(t, err)
	require.NoError(t, h.packetSpool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	blocked := h.packetSpool.Status().DestinationAccess
	require.Equal(t, 1, h.packetSpool.Status().PendingRecords)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, huntershutdown.ErrIncompleteDelivery, "the endpoint never accepts the retained exact loss")
			require.ErrorIs(t, err, context.Canceled)
			var outcome *huntershutdown.Error
			require.ErrorAs(t, err, &outcome)
			require.True(t, outcome.OwnerJoined)
			status := h.packetSpool.Status()
			require.Equal(t, blocked, status.DestinationAccess)
			require.EqualValues(t, 1, status.LastSequence)
			require.Zero(t, status.AckedSequence)
			require.Zero(t, status.PendingRecords)
			require.Equal(t, 1, status.PendingLosses)
			require.NoError(t, h.terminalError())
		case <-time.After(10 * time.Second):
			t.Error("hunter did not join blocked retention and shutdown")
		}
	})
	require.Eventually(t, func() bool { return h.packetSpool.Status().PendingRecords == 0 }, 5*time.Second, time.Millisecond)
	status := h.packetSpool.Status()
	require.Equal(t, blocked, status.DestinationAccess)
	require.EqualValues(t, 1, status.LastSequence)
	require.Zero(t, status.AckedSequence)
	require.Equal(t, 1, status.PendingLosses)
	require.Zero(t, h.statsCollector.GetForwarded())
	require.NoError(t, h.terminalError())
}

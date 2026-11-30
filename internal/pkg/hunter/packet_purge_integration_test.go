//go:build all

package hunter

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRawPurgeRestartSettlesSignedLossWithoutEnablingCapture(t *testing.T) {
	config, listener, identity := rawDestinationStartupConfig(t, destinationaccess.Intent{}, time.Hour)
	spoolConfig, err := config.Packets.SpoolConfig(config.HunterID)
	require.NoError(t, err)
	admin, err := packetspool.OpenForAdministration(spoolConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, admin.Close()) })
	before := admin.Status()
	require.Equal(t, identity, before.Identity)
	require.Equal(t, 1, before.PendingRecords)
	require.EqualValues(t, 1, before.LastSequence)
	require.Zero(t, before.AckedSequence)
	require.NoError(t, admin.PurgeForIdentity(identity, before.DestinationAccess, before.LastSequence))
	purged := admin.Status()
	require.Equal(t, identity, purged.Identity)
	require.Equal(t, before.LastSequence, purged.LastSequence)
	require.Zero(t, purged.AckedSequence)
	require.Zero(t, purged.PendingRecords)
	require.Equal(t, 1, purged.PendingLosses)
	require.EqualValues(t, 1, purged.DroppedRecords)
	require.Equal(t, destinationaccess.ReasonOperatorBlock, purged.DestinationAccess.Reason)
	require.NotEqual(t, before.DestinationAccess.Generation, purged.DestinationAccess.Generation)
	losses, err := admin.PendingLosses()
	require.NoError(t, err)
	require.Equal(t, packetspool.LossCoverage{Version: 1, Ranges: []packetspool.LossRange{{First: 1, Last: 1, Reason: "purged"}}}, losses)
	require.NoError(t, admin.Close())

	// The real processor signs custody receipts and fresh control grants. A
	// fresh ordinary grant does not authorize clearing the saved operator block.
	require.NoError(t, listener.Close())
	receiverConfig := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "receiver"), DestinationID: "receiver", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 4096, MaxSessions: 4, MaxRecords: 16, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(receiverConfig))
	p, err := processor.New(processor.Config{
		ProcessorID: "receiver", ListenAddr: config.Processors[0].Address,
		FilterFile: filepath.Join(t.TempDir(), "filters", "filters.yaml"),
		TLSEnabled: true, TLSClientAuth: true, TLSCAFile: config.TLSCAFile, TLSCertFile: config.TLSCertFile, TLSKeyFile: config.TLSKeyFile,
		PacketCustody: processor.PacketCustodyConfig{Enabled: true, Store: receiverConfig, AuthorityID: "receiver", SigningCertificate: config.TLSCertFile, SigningKey: config.TLSKeyFile},
	})
	require.NoError(t, err)
	processorCtx, stopProcessor := context.WithCancel(context.Background())
	processorDone := make(chan error, 1)
	go func() { processorDone <- p.Start(processorCtx) }()
	processorJoined := false
	t.Cleanup(func() {
		stopProcessor()
		if !processorJoined {
			select {
			case err := <-processorDone:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Error("processor did not join after purge integration")
			}
		}
	})

	var factories, nativeStarts, nativeCloses, captures atomic.Int32
	provider := emptyPathCaptureInterfaces(t)
	config.CaptureInterfaces = func() []pcaptypes.PcapInterface { captures.Add(1); return provider() }
	h, err := New(config)
	require.NoError(t, err)
	require.Equal(t, identity, h.packetSpool.Identity())
	require.Equal(t, purged.DestinationAccess, h.packetSpool.Status().DestinationAccess)
	require.NoError(t, h.filterManager.SetInitialFilters(nil))
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(context.Context, *Hunter) (CaptureProtocolPass, error) {
		factories.Add(1)
		return CaptureProtocolPass{Processor: &protocolPassTestProcessor{}, Start: func() { nativeStarts.Add(1) }, Close: func() error { nativeCloses.Add(1); return nil }}, nil
	}))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Start(ctx) }()
	hunterJoined := false
	t.Cleanup(func() {
		cancel()
		if !hunterJoined {
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Error("hunter did not join after purge integration")
			}
		}
		require.NoError(t, h.Close())
	})
	require.Eventually(t, func() bool {
		state := h.packetSpool.Status()
		control := h.finalControl.Load()
		if control == nil {
			return false
		}
		manager, ok := control.control.(*connection.Manager)
		return ok && manager.Status().State == "connected" && state.PendingRecords == 0 && state.PendingLosses == 0 && state.AckedSequence == purged.LastSequence
	}, 10*time.Second, 5*time.Millisecond, "actual verified mTLS loss receipt must settle the purged tail while the independent control connection becomes ready")
	assertDormant := func() {
		t.Helper()
		require.Zero(t, factories.Load())
		require.Zero(t, nativeStarts.Load())
		require.Zero(t, nativeCloses.Load())
		require.Zero(t, captures.Load())
		require.Nil(t, h.reliablePacketProducer())
		require.False(t, h.packetProductionPrepared.Load())
		require.False(t, h.captureManager.CaptureActive())
		require.Zero(t, h.statsCollector.GetForwarded())
		require.Zero(t, h.packetReplay.Load())
		require.NoError(t, h.terminalError())
	}
	assertDormant()
	require.False(t, h.packetDestinationProductionAllowed())
	settled := h.packetSpool.Status()
	require.Equal(t, identity, settled.Identity)
	require.Equal(t, purged.LastSequence, settled.LastSequence)
	require.Equal(t, purged.DestinationAccess, settled.DestinationAccess)
	require.Equal(t, purged.DroppedRecords, settled.DroppedRecords)
	reportedLosses := h.rawPacketStatus().SpoolLosses
	require.NotNil(t, reportedLosses)
	require.NotEmpty(t, reportedLosses.CounterEpoch)
	require.EqualValues(t, 1, reportedLosses.PurgedPacketProducts)
	require.Zero(t, reportedLosses.UnmeasuredRecords)
	require.False(t, settled.DestinationAccessPending)
	require.Zero(t, p.GetStats().TotalPacketsReceived)
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
		hunterJoined = true
	case <-time.After(5 * time.Second):
		t.Fatal("hunter did not join after signed loss settlement")
	}
	assertDormant()
	require.NoError(t, h.Close())
	stopProcessor()
	select {
	case err := <-processorDone:
		require.NoError(t, err)
		processorJoined = true
	case <-time.After(5 * time.Second):
		t.Fatal("processor did not join after signed loss settlement")
	}

	// Reopening both real owners validates durable custody, independently of
	// volatile control readiness. No test directly calls Accept or applies an ACK.
	reopened, err := New(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	after := reopened.packetSpool.Status()
	require.Equal(t, identity, after.Identity)
	require.Equal(t, settled.LastSequence, after.LastSequence)
	require.Equal(t, settled.AckedSequence, after.AckedSequence)
	require.Zero(t, after.PendingRecords)
	require.Zero(t, after.PendingLosses)
	require.Equal(t, purged.DestinationAccess, after.DestinationAccess)
	require.Equal(t, purged.DroppedRecords, after.DroppedRecords)
	require.True(t, proto.Equal(reportedLosses, reopened.rawPacketStatus().SpoolLosses))
	require.False(t, reopened.packetDestinationProductionAllowed())
	require.Zero(t, captures.Load())
	receiver, err := packetreceipt.Open(receiverConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, receiver.Close()) })
	require.Equal(t, packetreceipt.Stats{Sessions: 1}, receiver.Stats(), "loss-only acceptance must not create payload or payload history")
	pending, err := receiver.Pending(16)
	require.NoError(t, err)
	require.Empty(t, pending)

	// Public Open above authenticates the checkpoint. Inspect its private-profile
	// loss-only contents to verify the actual receiver retained this exact origin
	// and interval; the wire has no sender-local loss reason field.
	checkpoint, err := os.ReadFile(filepath.Join(receiverConfig.Directory, "custody.json"))
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(checkpoint), 48)
	require.Equal(t, "LCRCPT01", string(checkpoint[:8]))
	require.Equal(t, uint64(len(checkpoint)-48), binary.BigEndian.Uint64(checkpoint[8:16]))
	digest := sha256.Sum256(checkpoint[48:])
	require.Equal(t, digest[:], checkpoint[16:48])
	var committed struct {
		Sessions map[string]struct {
			Identity       *data.RawPacketIdentity    `json:"identity"`
			Records        []json.RawMessage          `json:"records"`
			Losses         []*data.RawPacketLossRange `json:"losses"`
			LossGeneration uint64                     `json:"loss_generation"`
		} `json:"sessions"`
	}
	require.NoError(t, json.Unmarshal(checkpoint[48:], &committed))
	require.Len(t, committed.Sessions, 1)
	for _, session := range committed.Sessions {
		wantIdentity := &data.RawPacketIdentity{SourceId: identity.SourceID, ProducerSessionId: identity.SessionID, CaptureEpoch: identity.CaptureEpoch, DestinationId: identity.DestinationID, AckScope: identity.AckScope}
		require.True(t, proto.Equal(wantIdentity, session.Identity))
		require.Empty(t, session.Records)
		require.Equal(t, losses.Version, session.LossGeneration)
		require.Equal(t, []*data.RawPacketLossRange{{First: 1, Last: 1}}, session.Losses)
	}
}

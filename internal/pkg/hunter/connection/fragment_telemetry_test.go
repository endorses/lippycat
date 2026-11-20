//go:build hunter || all

package connection

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/fragmenttelemetry"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHeartbeatReportsActualEmptyOfflinePassWithoutPacketProducts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriterNanos(f).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, f.Close())
	source := huntercapture.New(huntercapture.Config{HunterID: "empty-edge", OfflineFiles: []string{path}, BufferSize: 8, ReassembleIPFragments: true}, t.Context())
	t.Cleanup(source.Stop)
	collector := stats.New()
	// This is the same provider binding installed by Hunter.New.
	collector.SetFragmentProvider(source.FragmentTelemetry)
	manager := &Manager{ctx: t.Context(), statsCollector: collector, captureManager: source, filterManager: &mockFilterManager{}}
	require.Nil(t, manager.heartbeatReport(heartbeatOwner{hunterID: "empty-edge"}, 1).Stats.Fragments)
	counterEpoch := collector.ToProto(0).CounterEpoch
	previous := ""
	for pass := range 2 {
		require.NoError(t, source.Start(nil))
		completion := source.Completion()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		require.NoError(t, completion.Wait(ctx))
		cancel()
		_, open := <-source.GetPacketBuffer().Receive()
		require.False(t, open, "a real empty scan does not need a batch to publish its summary")
		report := manager.heartbeatReport(heartbeatOwner{hunterID: "empty-edge"}, int64(pass+2)).Stats
		require.Equal(t, counterEpoch, report.CounterEpoch)
		require.Zero(t, report.PacketsCaptured)
		require.Zero(t, report.PacketsDropped)
		require.True(t, fragmenttelemetry.Valid(report.Fragments))
		require.Equal(t, fragmenttelemetry.ModeOfflineFinal, report.Fragments.Mode)
		require.Equal(t, source.ActiveCaptureEpoch(), report.Fragments.CaptureEpoch)
		require.NotEqual(t, previous, report.Fragments.CaptureEpoch)
		diagnostics, known := fragmenttelemetry.FromProto(report.Fragments)
		require.True(t, known)
		require.Zero(t, diagnostics.IPv4)
		require.Zero(t, diagnostics.IPv6)
		previous = report.Fragments.CaptureEpoch
		report.Fragments.Ipv4.RejectionReasons.Malformed = 99
		require.Zero(t, manager.heartbeatReport(heartbeatOwner{}, 1).Stats.Fragments.Ipv4.RejectionReasons.Malformed)
		if pass == 0 {
			joined := make(chan struct{})
			close(joined)
			require.NoError(t, source.PrepareNextOfflinePass(t.Context(), completion, joined))
		}
	}
}

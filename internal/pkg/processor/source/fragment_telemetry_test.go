package source

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/fragmenttelemetry"
	"github.com/stretchr/testify/require"
)

func TestLocalFragmentTelemetryReportsActualLiveOwnerWithoutKernelStats(t *testing.T) {
	path := consumerFragmentFile(t, false)
	physicalEpochs := make(chan string, 8)
	restore := capture.SetPacketObserver(func(info *capture.PacketInfo) {
		physicalEpochs <- info.ObservationScope.CaptureEpoch()
	})
	t.Cleanup(restore)
	s := NewLocalSource(LocalSourceConfig{ProcessorID: "live-fragments", ProtocolMode: "voip", BufferSize: 16, BatchSize: 16, BatchBuffer: 4,
		CaptureInterfaces: func() []pcaptypes.PcapInterface {
			return []pcaptypes.PcapInterface{&localCaptureFixture{path: path}}
		}})
	t.Cleanup(s.Stop)
	require.Nil(t, s.Stats().Fragments)
	_, done := finiteLocalStart(t, s)
	finiteLocalCollect(t, s)
	// EOF is intentionally unexpected for a live source; its real final
	// pre-retirement sample must nevertheless remain available for diagnosis.
	require.ErrorContains(t, finiteLocalResult(t, done), "live reader termination")
	s.Stop() // Join the capture owner, including its final diagnostic callback.
	st := s.Stats()
	require.True(t, fragmenttelemetry.Valid(st.Fragments))
	require.Equal(t, fragmenttelemetry.ModeLive, st.Fragments.Mode)
	select {
	case epoch := <-physicalEpochs:
		require.NotEmpty(t, epoch)
		require.Equal(t, epoch, st.Fragments.CaptureEpoch, "telemetry must use the actual physical source epoch")
	default:
		t.Fatal("the actual source did not publish a scoped packet")
	}
	require.Empty(t, s.CurrentCaptureEpoch(), "the legacy live batch epoch contract stays unchanged")
	require.EqualValues(t, 7, st.PacketsCaptured)
	require.EqualValues(t, 3, st.Fragments.Ipv4.ObservedFragments)
	require.EqualValues(t, 3, st.Fragments.Ipv6.ObservedFragments)
	require.EqualValues(t, 1, st.Fragments.Ipv4.InFlightDatagrams)
	require.EqualValues(t, 1, st.Fragments.Ipv6.RetainedDatagrams)
	require.Zero(t, st.Fragments.Ipv4.ExpiredDatagrams)
	require.Zero(t, st.Fragments.Ipv6.ExpiredDatagrams)
	st.Fragments.Ipv6.RejectionReasons.Malformed = 99
	require.Zero(t, s.Stats().Fragments.Ipv6.RejectionReasons.Malformed)
	_, _, known := s.OfflineFragmentDiagnostics()
	require.False(t, known, "a live sample must not masquerade as a retired offline summary")
}

func TestLocalFragmentTelemetryMeasuredEmptyOfflineAndStaleOwner(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{ProcessorID: "empty-fragments", OfflineFiles: []string{finiteLocalFile(t, false)}, ProtocolMode: "voip", BufferSize: 8, BatchSize: 8, BatchBuffer: 1})
	t.Cleanup(s.Stop)
	require.Nil(t, s.Stats().Fragments)
	_, done := finiteLocalStart(t, s)
	require.Empty(t, finiteLocalCollect(t, s))
	require.NoError(t, finiteLocalResult(t, done))
	st := s.Stats()
	require.True(t, fragmenttelemetry.Valid(st.Fragments))
	require.Equal(t, fragmenttelemetry.ModeOfflineFinal, st.Fragments.Mode)
	require.Equal(t, s.CurrentCaptureEpoch(), st.Fragments.CaptureEpoch)
	require.Zero(t, st.PacketsCaptured)
	diagnostics, known := fragmenttelemetry.FromProto(st.Fragments)
	require.True(t, known)
	require.Zero(t, diagnostics)

	// Exercise the exact activation-token fence separately from the real
	// scan above. Before its first sample, a replacement is unavailable.
	old := s.fragmentOwner.Load()
	successor := s.beginFragmentDiagnostics("replacement-fixture", fragmenttelemetry.ModeLive)
	s.recordFragmentDiagnostics(old, capture.FragmentDiagnostics{IPv4: capture.IPv4DefragSnapshot{ObservedFragments: 999}})
	require.Nil(t, s.FragmentTelemetry())
	s.recordFragmentDiagnostics(successor, capture.FragmentDiagnostics{})
	require.Equal(t, "replacement-fixture", s.FragmentTelemetry().CaptureEpoch)
	require.Zero(t, s.FragmentTelemetry().Ipv4.ObservedFragments)
}

//go:build tui || all

package tui

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/tui/store"
	"github.com/endorses/lippycat/internal/pkg/tui/themes"
	"github.com/stretchr/testify/require"
)

func TestFragmentTelemetryPreservesBothFamilySnapshotsWithoutPacketLoss(t *testing.T) {
	m := Model{uiState: store.NewUIState(themes.Solarized())}
	message := CaptureTelemetryMsg(capture.Telemetry{
		PacketsReceived: 100, KernelDrops: 2, InterfaceDrops: 3,
		PacketBufferRegularDrops: 4, PacketBufferSIPDrops: 5,
		IPv4Defrag: capture.IPv4DefragSnapshot{
			ObservedFragments: 20, RejectedFragments: 7, ExpiredDatagrams: 2,
			InFlightDatagrams: 1, InFlightFragments: 2, InFlightPayloadBytes: 16,
			Rejections: capture.FragmentRejectionCounts{Malformed: 3, PayloadLimit: 4},
		},
		IPv6Defrag: capture.IPv6DefragSnapshot{
			ObservedFragments: 30, AtomicDatagrams: 2, RejectedFragments: 9,
			ExpiredDatagrams: 3, RetainedDatagrams: 4, PoisonedDatagrams: 1,
			InFlightFragments: 5, InFlightPayloadBytes: 40,
			Rejections: capture.FragmentRejectionCounts{OverlapConflict: 5, Invalidated: 4, Saturated: true},
		},
	})
	first4, first6 := message.IPv4Defrag, message.IPv6Defrag
	updated, _ := m.Update(message)
	m = updated.(Model)
	// Repeated cumulative reports replace values; they never add observations.
	updated, _ = m.Update(message)
	m = updated.(Model)
	summary := m.uiState.StatisticsView.GetDropSummary()
	require.Equal(t, first4, summary.IPv4Defrag)
	require.Equal(t, first6, summary.IPv6Defrag)
	require.EqualValues(t, 14, summary.TotalDrops)
	require.EqualValues(t, 9, summary.BufferDrops)
	require.False(t, summary.TotalDropRateAvailable)

	message.IPv6Defrag.Rejections.Invalidated = 999
	summary.IPv4Defrag.Rejections.Malformed = 999
	summary.IPv6Defrag.Rejections.Saturated = false
	own := m.uiState.StatisticsView.GetDropSummary()
	require.Equal(t, first4, own.IPv4Defrag)
	require.Equal(t, first6, own.IPv6Defrag)

	// A later session snapshot is authoritative, including explicit zero.
	updated, _ = m.Update(CaptureTelemetryMsg(capture.Telemetry{}))
	m = updated.(Model)
	require.Equal(t, capture.IPv4DefragSnapshot{}, m.uiState.StatisticsView.GetDropSummary().IPv4Defrag)
	require.Equal(t, capture.IPv6DefragSnapshot{}, m.uiState.StatisticsView.GetDropSummary().IPv6Defrag)
}

//go:build cli || hunter || all

package dns

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

func TestLegacyQueryCaptureScopePreservesFileArgumentAndSuppliedSource(t *testing.T) {
	a, err := legacyQueryCaptureScope(capture.PacketInfo{SourcePath: "same.pcap", SourceIndex: 0})
	require.NoError(t, err)
	b, err := legacyQueryCaptureScope(capture.PacketInfo{SourcePath: "same.pcap", SourceIndex: 1})
	require.NoError(t, err)
	require.NotEqual(t, a, b)
	supplied, err := observationscope.New(observationscope.Facts{NodeID: "hunter", CaptureEpoch: "physical", InterfaceName: "eth7", InputFile: "supplied.pcap"})
	require.NoError(t, err)
	got, err := legacyQueryCaptureScope(capture.PacketInfo{ObservationScope: supplied, Interface: "alias"})
	require.NoError(t, err)
	require.Equal(t, supplied, got)
	empty, err := legacyQueryCaptureScope(capture.PacketInfo{})
	require.NoError(t, err)
	require.False(t, knownQueryScope(empty), "local node alone is not capture provenance")
}

func TestLegacyQueryCaptureScopeRejectsContradictorySuppliedAndStampedScope(t *testing.T) {
	packet, _ := trackerPacket(t, false, false, 42000, []string{"scoped.test"}, time.Unix(70, 0))
	supplied := trackerScope(t, "edge", "eth0")
	other := trackerScope(t, "other", "eth0")
	capture.StampObservationScope(packet, other)
	_, err := legacyQueryCaptureScope(capture.PacketInfo{Packet: packet, ObservationScope: supplied})
	require.ErrorIs(t, err, observationscope.ErrInvalidScope)
	got, err := legacyQueryCaptureScope(capture.PacketInfo{Packet: packet, ObservationScope: other})
	require.NoError(t, err)
	require.Equal(t, other, got)
}

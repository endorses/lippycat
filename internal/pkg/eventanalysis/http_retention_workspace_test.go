package eventanalysis

import (
	"math"
	"testing"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	httpparser "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/stretchr/testify/require"
)

func TestHTTPFramingReservationCoversRetainedAndActiveWorkspace(t *testing.T) {
	cfg := HTTPConfig{MaxHeaderBytes: maxReassembledApplicationBytes, MaxBodySize: 64, CaptureBody: true}
	total, err := HTTPFramingReservation(cfg)
	require.NoError(t, err)
	header, ok := httpparser.HeaderWorkspaceReservation(cfg.MaxHeaderBytes)
	require.True(t, ok)
	minimum := maxReassembledApplicationBytes + httpparser.ControlDescriptorBytes() + 3*header + 3*maxReassembledApplicationBytes + int(unsafe.Sizeof(data.HTTPMetadata{})) + int(unsafe.Sizeof(data.PacketMetadata{})) + int(unsafe.Sizeof(events.HTTPEvent{}))
	require.Greater(t, total, minimum, "projection maps/text and trailer scratch must also be reserved")
	// A selector's small opt-in preview cannot shrink the existing file-content
	// path, so all valid body preview settings require the same fixed workspace.
	cfg.MaxBodySize = 0
	cfg.CaptureBody = false
	other, err := HTTPFramingReservation(cfg)
	require.NoError(t, err)
	require.Equal(t, total, other)
	cfg.MaxBodySize = maxReassembledApplicationBytes
	cfg.CaptureBody = true
	other, err = HTTPFramingReservation(cfg)
	require.NoError(t, err)
	require.Equal(t, total, other)
	cfg.MaxHeaderBytes = 64
	small, err := HTTPFramingReservation(cfg)
	require.NoError(t, err)
	require.Less(t, small, total)
}
func TestHTTPFramingReservationInvalidBoundsNeverReturnPartialCharge(t *testing.T) {
	for _, cfg := range []HTTPConfig{
		{}, {MaxHeaderBytes: -1}, {MaxHeaderBytes: math.MaxInt},
		{MaxHeaderBytes: maxReassembledApplicationBytes + 1},
		{MaxHeaderBytes: 64, MaxBodySize: -1},
		{MaxHeaderBytes: 64, MaxBodySize: math.MaxInt},
		{MaxHeaderBytes: 64, CaptureBody: true},
	} {
		n, err := HTTPFramingReservation(cfg)
		require.Error(t, err)
		require.Zero(t, n)
	}
}
func TestHTTPFramingReservationAllocationFreePreflight(t *testing.T) {
	cfg := HTTPConfig{MaxHeaderBytes: 4096}
	require.Zero(t, testing.AllocsPerRun(10, func() {
		_, err := HTTPFramingReservation(cfg)
		if err != nil {
			panic(err)
		}
	}))
}

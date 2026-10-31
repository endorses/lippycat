//go:build cli || hunter || processor || tap || tui || all

package http

import (
	"bytes"
	"math"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestHeaderWorkspaceReservationBoundsActualParserPreflight(t *testing.T) {
	for _, fields := range []int{0, 1, 100} {
		raw := []byte("GET /path?query=value HTTP/1.1\r\n")
		raw = append(raw, bytes.Repeat([]byte("X-Duplicate: abcdefghijklmnopqrstuvwxyz\r\n"), fields)...)
		raw = append(raw, []byte("\r\n")...)
		_, complete, err := ParseHead(raw, len(raw))
		require.NoError(t, err)
		require.True(t, complete)
		actual, ok := controlParseBytes(raw)
		require.True(t, ok)
		upper, ok := HeaderWorkspaceReservation(len(raw))
		require.True(t, ok)
		require.GreaterOrEqual(t, upper, actual)
	}
	require.Equal(t, int(unsafe.Sizeof(Control{})), ControlDescriptorBytes())
}
func TestHeaderWorkspaceReservationRejectsOverflowWithoutAllocation(t *testing.T) {
	for _, n := range []int{-1, 0, math.MaxInt, math.MaxInt / 6} {
		size, ok := HeaderWorkspaceReservation(n)
		require.False(t, ok)
		require.Zero(t, size)
	}
	require.Zero(t, testing.AllocsPerRun(10, func() {
		_, ok := HeaderWorkspaceReservation(4096)
		if !ok {
			panic("invalid reservation")
		}
	}))
}

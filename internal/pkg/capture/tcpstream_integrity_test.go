package capture

import (
	"io"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type integritySG struct {
	data []byte
	skip int
}

func (s integritySG) Lengths() (int, int)                  { return len(s.data), 0 }
func (s integritySG) Fetch(n int) []byte                   { return s.data[:n] }
func (s integritySG) KeepFrom(int)                         {}
func (s integritySG) CaptureInfo(int) gopacket.CaptureInfo { return gopacket.CaptureInfo{} }
func (s integritySG) Info() (reassembly.TCPFlowDirection, bool, bool, int) {
	return reassembly.TCPDirClientToServer, false, false, s.skip
}
func (s integritySG) Stats() reassembly.TCPAssemblyStats { return reassembly.TCPAssemblyStats{} }

func awaitIntegrityPump(t *testing.T, s *TCPHalfStream) {
	t.Helper()
	select {
	case <-s.done:
	case <-time.After(time.Second):
		t.Fatal("pipe pump did not terminate")
	}
}

func TestTCPHalfStreamIntegrityBoundaries(t *testing.T) {
	for _, reason := range []string{"gap", "conflict", "overflow"} {
		t.Run(reason, func(t *testing.T) {
			s, r := NewTCPHalfStream()
			defer r.Close()
			// Leave the pump blocked with no reader; failure must release it and every
			// queued allocation without needing native completion.
			s.ReassembledSG(integritySG{data: []byte("incomplete"), skip: -1}, nil)
			switch reason {
			case "gap":
				s.ReassembledSG(integritySG{skip: 3}, nil)
			case "conflict":
				s.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.ConflictingOverlap})
			case "overflow":
				for i := 0; i < tcpHalfStreamBufferChunks+2; i++ {
					s.ReassembledSG(integritySG{data: []byte("queued")}, nil)
				}
			}
			data, err := io.ReadAll(r)
			require.ErrorIs(t, err, ErrTCPStreamIntegrity)
			require.Empty(t, data)
			s.ReassembledSG(integritySG{data: []byte("must not resume")}, nil)
			start := false
			require.False(t, s.Accept(nil, gopacket.CaptureInfo{}, reassembly.TCPDirClientToServer, 0, &start, nil))
			require.True(t, s.ReassemblyComplete(nil))
			require.True(t, s.ReassemblyComplete(nil))
			awaitIntegrityPump(t, s)
			require.Empty(t, s.dataChan)
		})
	}
}

func TestTCPHalfStreamNormalEOFAndUnknownStart(t *testing.T) {
	s, r := NewTCPHalfStream()
	defer r.Close()
	s.ReassembledSG(integritySG{data: []byte("valid"), skip: -1}, nil)
	s.ReassemblyComplete(nil)
	data, err := io.ReadAll(r)
	require.NoError(t, err)
	require.Equal(t, "valid", string(data))
	awaitIntegrityPump(t, s)
}

func TestTCPHalfStreamConcurrentCompletionAndFailure(t *testing.T) {
	for i := 0; i < 32; i++ {
		s, r := NewTCPHalfStream()
		var wg sync.WaitGroup
		for _, f := range []func(){func() { s.ReassembledSG(integritySG{data: []byte("data")}, nil) }, func() { s.ReassemblyComplete(nil) }, func() { s.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.ConflictingOverlap}) }} {
			wg.Add(1)
			go func(f func()) { defer wg.Done(); f() }(f)
		}
		wg.Wait()
		require.NoError(t, r.Close())
		awaitIntegrityPump(t, s)
	}
}

func TestTCPHalfStreamReaderCloseStopsIdleAndBlockedPump(t *testing.T) {
	for _, queued := range []bool{false, true} {
		t.Run(map[bool]string{false: "idle", true: "blocked"}[queued], func(t *testing.T) {
			s, r := NewTCPHalfStream()
			if queued {
				s.ReassembledSG(integritySG{data: []byte("pending")}, nil)
			}
			require.NoError(t, r.Close())
			awaitIntegrityPump(t, s)
			require.NoError(t, r.CloseWithError(io.ErrClosedPipe))
			s.ReassemblyComplete(nil)
		})
	}
}

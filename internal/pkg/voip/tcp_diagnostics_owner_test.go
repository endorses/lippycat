//go:build tap || all

package voip

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/tcpsipcount"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func diagnosticFactory(t *testing.T, owner *tcpsipcount.Owner) *sipStreamFactory {
	t.Helper()
	cfg := DefaultConfig()
	cfg.TCPDiagnostics = owner
	cfg.TCPPerformanceMode = "memory"
	cfg.TCPCleanupInterval = time.Hour
	cfg.TCPSIPIdleTimeout = time.Hour
	f := NewSipStreamFactoryWithConfig(t.Context(), &directionMessageHandler{}, *cfg, nil).(*sipStreamFactory)
	t.Cleanup(func() { require.NoError(t, f.Shutdown()) })
	require.Same(t, owner, f.config.TCPDiagnostics)
	return f
}

func TestTCPDiagnosticsActualPoolAndControlBoundaries(t *testing.T) {
	owner := tcpsipcount.New()
	f := diagnosticFactory(t, owner)
	a := capture.NewTCPAssembler(f)
	t.Cleanup(func() { a.FlushAll() })
	flow := testNetFlow(t, "10.0.0.1", "10.0.0.2")
	feed := func(seq uint32, syn bool, data []byte) {
		tcp := &layers.TCP{SrcPort: 60421, DstPort: 5060, Seq: seq, SYN: syn, ACK: !syn, BaseLayer: layers.BaseLayer{Payload: data}}
		tcp.SetInternalPortsForTesting()
		a.Assemble(flow, tcp, time.Unix(100, 0))
	}
	before := GetTCPStreamMetrics()
	feed(1, false, nil) // Actual stream-pool orphan-control hook.
	feed(100, true, nil)
	early := sipDirectionMessage("INVITE sip:bob@example.test SIP/2.0", "queued-new-generation")
	feed(9001, false, early)
	feed(9000, true, nil) // Actual replacement drops queued stale bytes.
	ports := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0, 1}, []byte{0, 2})
	s := f.New(flow, ports, &layers.TCP{}, nil).(*bufferedSIPStream)
	start := false
	require.False(t, s.Accept(&layers.TCP{ACK: true}, gopacket.CaptureInfo{}, reassembly.TCPDirServerToClient, -1, &start, nil))
	s.ReassemblyComplete(nil)
	got := owner.Snapshot()
	require.EqualValues(t, 1, got.OrphanControls)
	require.EqualValues(t, 1, got.AcceptRejectedControls)
	require.EqualValues(t, len(early), got.ReplacementDroppedBytes)
	after := GetTCPStreamMetrics()
	require.EqualValues(t, got.OrphanControls, after.OrphanControls-before.OrphanControls)
	require.EqualValues(t, got.AcceptRejectedControls, after.AcceptRejectedControls-before.AcceptRejectedControls)
	require.EqualValues(t, got.ReplacementDroppedBytes, after.ReplacementDroppedBytes-before.ReplacementDroppedBytes)
}

func TestTCPDiagnosticsActualDiscardAndRearmBoundaries(t *testing.T) {
	owner := tcpsipcount.New()
	f := diagnosticFactory(t, owner)
	// These are real stream entrypoints with no parser worker: the branch being
	// measured deliberately discards or probes before starting one.
	s := &bufferedSIPStream{factory: f}
	atomic.StoreInt32(&s.discard, 1)
	s.ReassembledSG(&fakeScatterGather{data: []byte("discarded")}, nil)
	atomic.StoreInt32(&s.finished, 1)
	s.ReassembledSG(&fakeScatterGather{data: []byte("\r\n")}, nil)
	s.ReassembledSG(&fakeScatterGather{data: []byte("not SIP\r\n")}, nil)
	got := owner.Snapshot()
	require.EqualValues(t, 1, got.PreRearmDiscardedChunks)
	require.EqualValues(t, 1, got.RearmKeepaliveChunks)
	require.EqualValues(t, 1, got.RearmRejectedChunks)
	// A fresh valid start is still recognized; diagnostics do not change rearm.
	data := sipDirectionMessage("SIP/2.0 200 OK", "valid-after-rejection")
	parsed, ready := s.collectRearmStart(data)
	require.True(t, ready)
	require.Equal(t, data, parsed)
	require.Equal(t, got, owner.Snapshot())
}

func TestTCPDiagnosticsActualIdleReaderRetention(t *testing.T) {
	owner := tcpsipcount.New()
	cfg := DefaultConfig()
	cfg.TCPDiagnostics = owner
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	secondTimer := make(chan struct{})
	var timerCalls int
	f := &sipStreamFactory{config: cfg, newReadTimer: func(time.Duration) *time.Timer {
		timerCalls++
		if timerCalls == 1 {
			return time.NewTimer(0)
		}
		close(secondTimer)
		return time.NewTimer(time.Hour)
	}}
	s := &bufferedSIPStream{factory: f, ctx: ctx, lockedOnSIP: 1, dataChan: make(chan streamChunk)}
	r := &streamChunkReader{stream: s, gotData: true, state: TCPStateEstablished}
	done := make(chan error, 1)
	go func() { _, err := r.Read(make([]byte, 1)); done <- err }()
	select {
	case <-secondTimer:
	case <-time.After(5 * time.Second):
		t.Fatal("idle retention did not reach next read")
	}
	require.EqualValues(t, 1, owner.Snapshot().EstablishedIdleRetentions)
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("idle reader did not join")
	}
}

func TestTCPDiagnosticsFactoriesPassesAndLegacyReset(t *testing.T) {
	owner := tcpsipcount.New()
	epoch := owner.Snapshot().CounterEpoch
	for i := 0; i < 3; i++ {
		f := diagnosticFactory(t, owner)
		f.RecordOrphanControl()
		f.RecordReplacementDrop(7)
		require.NoError(t, f.Shutdown())
	}
	isolated := tcpsipcount.New()
	other := diagnosticFactory(t, isolated)
	other.RecordOrphanControl()
	require.NoError(t, other.Shutdown())
	before := owner.Snapshot()
	require.EqualValues(t, 3, before.OrphanControls)
	require.EqualValues(t, 21, before.ReplacementDroppedBytes)
	require.Equal(t, epoch, before.CounterEpoch)
	require.EqualValues(t, 1, isolated.Snapshot().OrphanControls)
	ResetTCPStreamMetrics() // All factories above joined; only debug aggregate resets.
	require.Equal(t, before, owner.Snapshot())
	require.Zero(t, GetTCPStreamMetrics().OrphanControls)
	legacy := diagnosticFactory(t, nil)
	legacy.RecordOrphanControl()
	require.Nil(t, legacy.config.TCPDiagnostics)
	require.Equal(t, before, owner.Snapshot())
	var literal sipStreamFactory
	literal.RecordOrphanControl()
	literal.RecordReplacementDrop(0)
	require.Nil(t, literal.config)
}

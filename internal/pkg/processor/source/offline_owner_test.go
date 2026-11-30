package source

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestOfflineInitialPolicyBeforeOpenAndActiveReplacementRefused(t *testing.T) {
	times := make([]time.Time, 32)
	for i := range times {
		times[i] = time.Unix(int64(i), 0)
	}
	prepared := finiteLocalFile(t, false, times...)
	raw, err := os.ReadFile(prepared)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "created-by-initial-policy.pcap")
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, BatchSize: 1, BatchBuffer: 1, BufferSize: 1})
	require.NoError(t, s.SetBPFFilter("udp"))
	require.Error(t, s.SetBPFFilter("udp and ("))
	require.ErrorIs(t, s.SetTransportBPFFilter("tcp"), ErrOfflinePolicyReplacement)
	var initial atomic.Bool
	require.NoError(t, s.ApplyPolicyBoundary(t.Context(), "udp and dst port 55000", func() error {
		_, err := os.Stat(path)
		require.ErrorIs(t, err, os.ErrNotExist)
		require.Nil(t, s.packetBuffer.Load(), "initial policy precedes packet queues and source opens")
		initial.Store(true)
		return os.WriteFile(path, raw, 0600)
	}))
	require.True(t, initial.Load())
	_, done := finiteLocalStart(t, s)
	require.Eventually(t, func() bool { return len(s.Batches()) == 1 }, 5*time.Second, time.Millisecond)
	var changed atomic.Bool
	require.ErrorIs(t, s.ApplyPolicyBoundary(t.Context(), "tcp", func() error { changed.Store(true); return nil }), ErrOfflinePolicyReplacement)
	require.ErrorIs(t, s.SetBPFFilter("tcp"), ErrOfflinePolicyReplacement)
	require.ErrorIs(t, s.SetTransportBPFFilter("tcp"), ErrOfflinePolicyReplacement)
	require.False(t, changed.Load())
	require.NoError(t, s.SetBPFFilter("udp and dst port 55000"))
	batches := finiteLocalCollect(t, s)
	require.NoError(t, finiteLocalResult(t, done))
	require.Len(t, batches, 32, "active policy attempts must not rewind or interrupt the one pass")
	for i, batch := range batches {
		require.Len(t, batch.Envelopes, 1)
		require.Equal(t, uint64(i), batch.Envelopes[0].Source.LogicalSequence)
	}
}

func TestOfflineInitialPolicyCallbackFailureRollsBack(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{"not-opened"}, BPFFilter: "udp"})
	defer s.radiusProcessor.Close()
	cause := errors.New("initial policy installation failed")
	require.ErrorIs(t, s.ApplyPolicyBoundary(t.Context(), "tcp", func() error { return cause }), cause)
	require.Equal(t, "udp", s.config.BPFFilter)
	require.Nil(t, s.packetBuffer.Load())
	var applied bool
	require.Error(t, s.ApplyPolicyBoundary(t.Context(), "tcp and (", func() error { applied = true; return nil }))
	require.False(t, applied)
	require.Equal(t, "udp", s.config.BPFFilter)
}

func TestOfflineBatchCompletionRunsOutsideSourceLocks(t *testing.T) {
	for _, cause := range []string{"canceled publication", "rejected selection"} {
		t.Run(cause, func(t *testing.T) {
			s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{"unused"}, BatchSize: 1, BatchBuffer: 1})
			defer s.radiusProcessor.Close()
			ctx, cancel := context.WithCancel(t.Context())
			s.ctx = ctx
			if cause == "canceled publication" {
				s.batches <- &PacketBatch{}
				cancel()
			} else {
				defer cancel()
			}
			var completed atomic.Bool
			after := func() {
				require.True(t, s.policyBatchMu.TryLock(), "completion must not inherit selection publication lock")
				s.policyBatchMu.Unlock()
				require.True(t, s.publicationMu.TryLock(), "completion must not inherit batch publication lock")
				s.publicationMu.Unlock()
				require.True(t, s.batchMu.TryLock())
				s.batchMu.Unlock()
				s.sendBatch() // Reentry has no pending batch and must complete synchronously.
				completed.Store(true)
			}
			var check func(*pipeline.PacketEnvelope) bool
			if cause == "rejected selection" {
				check = func(*pipeline.PacketEnvelope) bool { return false }
			}
			s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("packet")}, nil, after, check)
			require.True(t, completed.Load())
			stats := s.Stats()
			require.EqualValues(t, 1, stats.PacketsDropped)
			require.True(t, stats.BatchQueueRefusedPacketProductsKnown)
			require.Zero(t, stats.BatchQueueRefusedPacketProducts)
			if cause == "canceled publication" {
				require.NotNil(t, stats.ShutdownDiscardedPacketProducts)
				require.EqualValues(t, 1, *stats.ShutdownDiscardedPacketProducts)
				require.EqualValues(t, 1, stats.RetirementDiscards)
				require.Zero(t, stats.BatchChannelDrops, "retirement is not queue overflow")
			} else {
				require.NotNil(t, stats.ShutdownDiscardedPacketProducts)
				require.Zero(t, *stats.ShutdownDiscardedPacketProducts)
				require.Zero(t, stats.RetirementDiscards)
			}
		})
	}
}

type offlineOwnerFinisher struct{ finish func(context.Context) error }

func (*offlineOwnerFinisher) AssemblePacket(capture.PacketInfo) bool    { return false }
func (f *offlineOwnerFinisher) FinishCapture(ctx context.Context) error { return f.finish(ctx) }

func TestOfflineCaptureAndFinisherFailuresBothSurvive(t *testing.T) {
	path := finiteLocalFile(t, false, time.Unix(1, 0), time.Unix(2, 0))
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw[:len(raw)-1], 0600))
	finalCause := errors.New("native EOF finalization failed")
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, BatchSize: 100})
	s.SetTCPAssembler(&offlineOwnerFinisher{finish: func(context.Context) error { return finalCause }})
	_, done := finiteLocalStart(t, s)
	batches := finiteLocalCollect(t, s)
	result := finiteLocalResult(t, done)
	require.ErrorIs(t, result, io.ErrUnexpectedEOF)
	require.ErrorIs(t, result, finalCause)
	require.Len(t, batches, 1)
	require.Len(t, batches[0].Envelopes, 1)
	require.True(t, batches[0].HistoricalReplay)
}

func TestOfflineIntentionalCancellationCannotHideFinisherFailure(t *testing.T) {
	path := finiteLocalFile(t, false, time.Unix(1, 0))
	finalCause := errors.New("EOF close failed after cancellation")
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.SetTCPAssembler(&offlineOwnerFinisher{finish: func(context.Context) error { cancel(); return errors.Join(context.Canceled, finalCause) }})
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	finiteLocalCollect(t, s)
	result := finiteLocalResult(t, done)
	require.ErrorIs(t, result, finalCause)
	require.ErrorIs(t, result, context.Canceled)
}

func TestOfflineTerminalPartialInjectionFlushesBeforeFinisherJoin(t *testing.T) {
	path := finiteLocalFile(t, false, time.Unix(1, 0))
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, BatchSize: 100, BatchTimeout: time.Hour})
	injected := make(chan InjectedPacket)
	ack := make(chan struct{})
	s.SetTCPInjectionChannel(injected)
	s.SetTCPAssembler(&offlineOwnerFinisher{finish: func(ctx context.Context) error {
		frame := finiteLocalFrame(t, 99)
		packet := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(2, 0), CaptureLength: len(frame), Length: len(frame)}
		injected <- InjectedPacket{PacketInfo: capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, SourcePath: path}, AfterProcess: func() { close(ack) }}
		select {
		case <-ack:
		case <-time.After(5 * time.Second):
			close(injected)
			return errors.New("partial terminal batch did not acknowledge")
		}
		close(injected)
		return nil
	}})
	_, done := finiteLocalStart(t, s)
	batches := finiteLocalCollect(t, s)
	require.NoError(t, finiteLocalResult(t, done))
	packets := 0
	for _, batch := range batches {
		packets += len(batch.Envelopes)
	}
	require.Equal(t, 2, packets)
	require.Zero(t, s.Stats().RetirementDiscards)
}

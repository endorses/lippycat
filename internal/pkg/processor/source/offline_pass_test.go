package source

import (
	"context"
	"errors"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func sourceRepeatCount(n uint32) *uint32 { return &n }

func nextRepeatBatch(t *testing.T, s *LocalSource) *PacketBatch {
	t.Helper()
	select {
	case batch, ok := <-s.Batches():
		require.True(t, ok, "source closed before expected pass boundary")
		return batch
	case <-time.After(5 * time.Second):
		t.Fatal("source did not reach expected pass boundary")
		return nil
	}
}

func TestOfflineRepeatWaitsForNativeAndConsumerBeforeNewEpoch(t *testing.T) {
	at := time.Unix(100, 0).UTC()
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{finiteLocalFile(t, false, at)}, OfflinePasses: sourceRepeatCount(2), BatchSize: 1, BatchBuffer: 1, BufferSize: 1})
	require.NoError(t, s.EnableReplayPassBoundaries())
	var finished, rearmed atomic.Uint32
	s.SetTCPAssembler(&offlineOwnerFinisher{finish: func(context.Context) error { finished.Add(1); return nil }})
	require.NoError(t, s.SetReplayPassRearm(func(ctx context.Context, pass uint32) error {
		require.NoError(t, ctx.Err())
		require.Equal(t, uint32(2), pass)
		require.Equal(t, uint32(1), finished.Load())
		require.True(t, s.ObservationClock().Now().IsZero(), "prior high-water must not seed next pass")
		require.True(t, s.ProtocolObservationClock().Now().IsZero())
		require.Empty(t, s.callFilterCache.entries)
		rearmed.Add(1)
		s.SetTCPAssembler(&offlineOwnerFinisher{finish: func(context.Context) error { finished.Add(1); return nil }})
		return nil
	}))
	channel := s.Batches()
	_, done := finiteLocalStart(t, s)
	first := nextRepeatBatch(t, s)
	require.Len(t, first.Envelopes, 1)
	firstEpoch := first.Envelopes[0].Source.ObservationScope.CaptureEpoch()
	require.Equal(t, firstEpoch, first.CaptureEpoch)
	require.Equal(t, firstEpoch, s.CurrentCaptureEpoch())
	first.RunAfterProcess()
	marker := nextRepeatBatch(t, s)
	require.Equal(t, firstEpoch, marker.CaptureEpoch)
	boundary := marker.ReplayPassBoundary
	require.NotNil(t, boundary)
	require.Equal(t, uint32(1), boundary.Pass)
	require.False(t, boundary.Final)
	require.True(t, boundary.FinalObservationKnown)
	require.Equal(t, at, boundary.FinalObservation)
	require.Equal(t, uint32(1), finished.Load())
	require.Zero(t, rearmed.Load(), "dequeued control is not a processing acknowledgement")
	require.Equal(t, uint64(1), s.Stats().PacketsCaptured)
	require.ErrorIs(t, s.SetBPFFilter("tcp"), ErrOfflinePolicyReplacement)
	boundary.Complete(nil)
	boundary.Complete(errors.New("duplicate acknowledgement must not alter outcome"))
	second := nextRepeatBatch(t, s)
	require.Equal(t, channel, s.Batches())
	require.Len(t, second.Envelopes, 1)
	require.NotEmpty(t, firstEpoch)
	require.NotEqual(t, firstEpoch, second.Envelopes[0].Source.ObservationScope.CaptureEpoch())
	require.Equal(t, second.Envelopes[0].Source.ObservationScope.CaptureEpoch(), second.CaptureEpoch)
	require.Equal(t, second.CaptureEpoch, s.CurrentCaptureEpoch())
	require.Equal(t, first.Sequence+1, second.Sequence)
	require.Equal(t, first.Envelopes[0].CaptureTime, second.Envelopes[0].CaptureTime)
	second.RunAfterProcess()
	last := nextRepeatBatch(t, s).ReplayPassBoundary
	require.True(t, last.Final)
	require.Equal(t, uint32(2), last.Pass)
	last.Complete(nil)
	require.NoError(t, finiteLocalResult(t, done))
	require.Equal(t, uint32(2), finished.Load())
	require.Equal(t, uint32(1), rearmed.Load())
	require.Equal(t, uint64(2), s.Stats().PacketsCaptured)
	require.Equal(t, uint64(2), s.Stats().BatchesReceived)
	require.Empty(t, finiteLocalCollect(t, s))
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func TestOfflineRepeatFaultAndBoundaryErrorNeverReopen(t *testing.T) {
	for _, mode := range []string{"source", "consumer", "rearm", "revalidate"} {
		t.Run(mode, func(t *testing.T) {
			path := finiteLocalFile(t, false, time.Unix(100, 0))
			if mode == "source" {
				f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
				require.NoError(t, err)
				_, err = f.Write([]byte{1})
				require.NoError(t, err)
				require.NoError(t, f.Close())
			}
			s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, OfflinePasses: sourceRepeatCount(2), BatchSize: 1})
			require.NoError(t, s.EnableReplayPassBoundaries())
			cause := errors.New("pass refused")
			var rearmed atomic.Uint32
			require.NoError(t, s.SetReplayPassRearm(func(context.Context, uint32) error {
				rearmed.Add(1)
				if mode == "revalidate" {
					return os.Remove(path)
				}
				return cause
			}))
			_, done := finiteLocalStart(t, s)
			first := nextRepeatBatch(t, s)
			require.Len(t, first.Envelopes, 1)
			first.RunAfterProcess()
			boundary := nextRepeatBatch(t, s).ReplayPassBoundary
			require.NotNil(t, boundary)
			require.Equal(t, mode == "source", boundary.Final)
			if mode == "consumer" {
				boundary.Complete(cause)
			} else {
				boundary.Complete(nil)
			}
			err := finiteLocalResult(t, done)
			require.Error(t, err)
			if mode == "consumer" || mode == "rearm" {
				require.ErrorIs(t, err, cause)
			}
			require.Equal(t, uint64(1), s.Stats().PacketsCaptured)
			if mode == "source" || mode == "consumer" {
				require.Zero(t, rearmed.Load())
			}
			require.Empty(t, finiteLocalCollect(t, s))
		})
	}
}

func TestOfflineRepeatCanceledUnacknowledgedBoundaryDoesNotRearm(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{finiteLocalFile(t, false, time.Unix(100, 0))}, OfflinePasses: sourceRepeatCount(2), BatchSize: 1})
	require.NoError(t, s.EnableReplayPassBoundaries())
	var rearmed atomic.Bool
	require.NoError(t, s.SetReplayPassRearm(func(context.Context, uint32) error { rearmed.Store(true); return nil }))
	cancel, done := finiteLocalStart(t, s)
	nextRepeatBatch(t, s).RunAfterProcess()
	boundary := nextRepeatBatch(t, s).ReplayPassBoundary
	cancel()
	require.ErrorIs(t, finiteLocalResult(t, done), context.Canceled)
	boundary.Complete(nil) // a late consumer cannot resurrect the canceled pass
	require.False(t, rearmed.Load())
	require.Equal(t, uint64(1), s.Stats().PacketsCaptured)
}

func TestOfflineRepeatConfigurationFailsBeforeInput(t *testing.T) {
	for _, cfg := range []LocalSourceConfig{
		{OfflineFiles: []string{"missing"}, OfflinePasses: sourceRepeatCount(0)},
		{OfflinePasses: sourceRepeatCount(1)},
	} {
		_, err := NewLocalSourceChecked(cfg)
		require.Error(t, err)
	}
	count := uint32(2)
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{"missing"}, OfflinePasses: &count})
	count = 1
	require.Equal(t, uint32(2), s.offlinePassCount(), "constructor owns immutable count")
	require.ErrorContains(t, s.Start(t.Context()), "ordered pass boundaries")
	require.Nil(t, s.packetBuffer.Load())
	require.Zero(t, s.Stats().PacketsCaptured)
}

var _ TCPAssemblerFinisher = (*offlineOwnerFinisher)(nil)

type repeatStopDNS struct{ stopped atomic.Bool }

func (*repeatStopDNS) ProcessPacket(gopacket.Packet) *types.DNSMetadata { return nil }
func (d *repeatStopDNS) Stop()                                          { d.stopped.Store(true) }

func TestOfflineRepeatStopJoinsRearmedDNSOwner(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{})
	t.Cleanup(s.radiusProcessor.Close)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.ctx, s.cancel = ctx, cancel
	old, next := &repeatStopDNS{}, &repeatStopDNS{}
	s.SetDNSProcessor(old)
	s.boundaryMu.Lock()
	done := make(chan struct{})
	go func() { s.Stop(); close(done) }()
	<-ctx.Done() // Stop canceled run, but cannot cross in-flight rearm yet.
	old.Stop()   // Composition retires old owner while publishing replacement.
	s.SetDNSProcessor(next)
	s.boundaryMu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop failed to join capture boundary")
	}
	require.True(t, next.stopped.Load(), "Stop must retire the owner published by a concurrent rearm")
}

func TestOfflineRepeatMultipartSMSDoesNotInheritRetiredWallFence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sms.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
	for i, text := range []string{"hel", "lo"} {
		env := smsSourcePacket(t, []string{"first", "second"}[i], text, uint8(i+1))
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(int64(100+i), 0), CaptureLength: len(env.Data), Length: len(env.Data)}, env.Data))
	}
	require.NoError(t, file.Close())
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, OfflinePasses: sourceRepeatCount(2), ProtocolMode: "voip", BatchSize: 1})
	require.NoError(t, s.SetSIPRetention(sipretention.New(8<<20, 8<<20)))
	require.NoError(t, s.SetSMSConfig(smsflow.Config{Keywords: []string{"hello"}}))
	require.NoError(t, s.EnableReplayPassBoundaries())
	require.NoError(t, s.SetReplayPassRearm(func(context.Context, uint32) error { return nil }))
	_, done := finiteLocalStart(t, s)
	for pass := uint32(1); pass <= 2; pass++ {
		for range 2 {
			batch := nextRepeatBatch(t, s)
			require.Nil(t, batch.ReplayPassBoundary)
			require.Len(t, batch.Envelopes, 1)
			wire, err := batch.ToProtoBatchE()
			require.NoError(t, err)
			require.NotNil(t, wire.Packets[0].Metadata)
			require.NotNil(t, wire.Packets[0].Metadata.Sip)
			require.NotNil(t, wire.Packets[0].Metadata.Sip.Sms)
			require.NotNil(t, wire.Packets[0].Metadata.Sip.Sms.Assembly)
			require.Equal(t, "hello", wire.Packets[0].Metadata.Sip.Sms.Assembly.Text)
			batch.RunAfterProcess()
		}
		boundary := nextRepeatBatch(t, s).ReplayPassBoundary
		require.NotNil(t, boundary)
		require.Equal(t, pass, boundary.Pass)
		boundary.Complete(nil)
	}
	require.NoError(t, finiteLocalResult(t, done))
	require.Equal(t, uint64(4), s.Stats().PacketsCaptured)
	require.Equal(t, uint64(4), s.Stats().PacketsForwarded)
	require.Zero(t, s.Stats().PacketsDropped)
}

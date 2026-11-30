package source

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type smsClockDrain struct {
	entered, release chan struct{}
	once             sync.Once
}

func (*smsClockDrain) AssemblePacket(capture.PacketInfo) bool { return false }
func (d *smsClockDrain) DrainCapture(ctx context.Context) error {
	d.once.Do(func() { close(d.entered) })
	select {
	case <-d.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func smsClockSource(t *testing.T, files []string) *LocalSource {
	return smsClockSourceConfigured(t, files, true)
}
func smsClockSourceConfigured(t *testing.T, files []string, configured bool) *LocalSource {
	t.Helper()
	s, err := NewLocalSourceChecked(LocalSourceConfig{OfflineFiles: files, ProtocolMode: "voip", BatchSize: 100, BatchTimeout: time.Hour, BatchBuffer: 8})
	require.NoError(t, err)
	s.ctx = context.Background()
	owner := sipretention.New(8<<20, 8<<20)
	require.NoError(t, s.SetSIPRetention(owner))
	if configured {
		require.NoError(t, s.SetSMSConfig(smsflow.Config{Keywords: []string{"hello"}}))
	}
	t.Cleanup(func() {
		defer func() {
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		}()
		s.Stop()
		s.radiusProcessor.Close()
		s.sendBatch()
		for {
			select {
			case batch, open := <-s.Batches():
				if !open {
					return
				}
				batch.RunAfterProcess()
			default:
				return
			}
		}
	})
	return s
}
func smsClockEnvelope(t *testing.T, id, text string, part uint8, at time.Time) *pipeline.PacketEnvelope {
	t.Helper()
	e := smsSourcePacket(t, id, text, part)
	e.Original = nil
	e.CaptureTime = at
	e.Source.Kind = pipeline.SourcePCAPReplay
	e.Source.InputFile = "clock.pcap"
	e.Source.ObservationTime, e.Source.ObservationTimeKnown = at, true
	return e
}
func assertSMSClockBatch(t *testing.T, batch *PacketBatch, at time.Time) {
	t.Helper()
	require.Len(t, batch.Envelopes, 2)
	for _, e := range batch.Envelopes {
		require.True(t, at.Equal(e.CaptureTime), "clock progress must not restamp packet time")
		var metadata data.PacketMetadata
		require.NotNil(t, e.Metadata)
		require.NoError(t, proto.Unmarshal(e.Metadata.Payload, &metadata))
		require.NotNil(t, metadata.Sip)
		require.NotNil(t, metadata.Sip.Sms)
		require.Equal(t, "hello", metadata.Sip.Sms.Assembly.Text)
	}
}

func TestSMSReplayObservationWaitsForPriorCallbackBeforeFutureProgress(t *testing.T) {
	for _, at := range []time.Time{time.Time{}, time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(at.String(), func(t *testing.T) {
			s := smsClockSource(t, []string{"clock.pcap"})
			ctx, cancel := context.WithCancel(t.Context())
			s.ctx = ctx
			defer cancel()
			private := s.smsObservationClock
			require.NotSame(t, s.ObservationClock(), private)
			private.Advance(at)
			s.appendEnvelope(smsClockEnvelope(t, "first", "hel", 1, at), nil, nil, nil)
			require.Equal(t, 1, s.SMSStats().PendingMessages)
			drain := &smsClockDrain{entered: make(chan struct{}), release: make(chan struct{})}
			s.SetTCPAssembler(drain)
			future := at.Add(time.Hour)
			s.ObservationClock().Advance(future)
			done := make(chan error, 1)
			go func() {
				done <- s.advanceSMSReplayObservation(capture.PacketInfo{ObservationTime: future, ObservationTimeKnown: true})
			}()
			joined := false
			t.Cleanup(func() {
				cancel()
				if !joined {
					<-done
				}
			})
			select {
			case <-drain.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("source did not enter parser drain")
			}
			require.True(t, at.Equal(private.Now()))
			s.expireSMSCurrent() // The batching tick cannot advance paused replay.
			require.Equal(t, 1, s.SMSStats().PendingMessages)
			// This valid earlier callback completes before the parser barrier acks the
			// next record. It must release both selected originals, not expire/restamp.
			s.appendEnvelope(smsClockEnvelope(t, "last", "lo", 2, at), nil, nil, nil)
			firstBatch, lastBatch := smsBatch(t, s), smsBatch(t, s)
			t.Cleanup(firstBatch.RunAfterProcess)
			t.Cleanup(lastBatch.RunAfterProcess)
			envelopes := append(append([]*pipeline.PacketEnvelope(nil), firstBatch.Envelopes...), lastBatch.Envelopes...)
			assertSMSClockBatch(t, &PacketBatch{Envelopes: envelopes}, at)
			require.Zero(t, s.SMSStats().PendingMessages)
			require.True(t, at.Equal(private.Now()))
			require.Zero(t, s.SMSStats().Expired, "valid callbacks finish before their retention state ages")
			close(drain.release)
			require.NoError(t, awaitInjectionBarrierResult(t, done))
			joined = true
			require.True(t, future.Equal(private.Now()))
			require.EqualValues(t, 2, s.SMSStats().Expired, "future progress retires completed dedup decisions after both outputs were published")
		})
	}
}

type smsClockFinisher struct {
	source                         *LocalSource
	output                         chan InjectedPacket
	second                         capture.PacketInfo
	first                          capture.PacketInfo
	entered, complete, allowReturn chan struct{}
}

func (f *smsClockFinisher) DrainCapture(ctx context.Context) error {
	return DrainTCPInjection(ctx, f.output, f.source.sipRetention)
}
func (f *smsClockFinisher) AssemblePacket(info capture.PacketInfo) bool {
	// Emulate a parser-owned detached output, rather than retaining a raw queue
	// reference after AssemblePacket returns.
	packet := gopacket.NewPacket(append([]byte(nil), info.Packet.Data()...), info.LinkType, gopacket.Default)
	packet.Metadata().CaptureInfo = info.Packet.Metadata().CaptureInfo
	capture.StampCapturePolicy(packet, capture.CapturePolicyGeneration(info.Packet))
	f.first = capture.PacketInfo{Packet: packet, LinkType: info.LinkType, Interface: info.Interface, SourcePath: info.SourcePath, SourceIndex: info.SourceIndex, SourceSequence: info.SourceSequence, SourceInterfaceID: info.SourceInterfaceID, ObservationScope: info.ObservationScope, ObservationTime: info.ObservationTime, ObservationTimeKnown: info.ObservationTimeKnown}
	select {
	case f.output <- InjectedPacket{PacketInfo: f.first}:
	case <-f.source.ctx.Done():
	}
	return true
}
func (f *smsClockFinisher) FinishCapture(ctx context.Context) error {
	defer close(f.output)
	if err := f.DrainCapture(ctx); err != nil {
		return err
	}
	close(f.entered)
	second := f.second
	second.SourcePath, second.SourceIndex, second.SourceInterfaceID = f.first.SourcePath, f.first.SourceIndex, f.first.SourceInterfaceID
	second.Interface, second.ObservationScope = f.first.Interface, f.first.ObservationScope
	second.ObservationTime, second.ObservationTimeKnown = f.first.ObservationTime, true
	capture.StampCapturePolicy(second.Packet, capture.CapturePolicyGeneration(f.first.Packet))
	select {
	case f.output <- InjectedPacket{PacketInfo: second}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := f.DrainCapture(ctx); err != nil {
		return err
	}
	close(f.complete)
	select {
	case <-f.allowReturn:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func TestSMSReplayFinalProgressWaitsForFinisherAndInjectionJoin(t *testing.T) {
	at := time.Unix(100, 0)
	first := smsSourcePacket(t, "first", "hel", 1)
	first.CaptureTime = at
	second := smsSourcePacket(t, "last", "lo", 2)
	second.CaptureTime = at
	firstInfo, secondInfo := smsTCPInfo(t, first), smsTCPInfo(t, second)
	path := filepath.Join(t.TempDir(), "sms-clock.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := file.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			t.Errorf("close capture fixture: %v", err)
		}
	})
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
	tail := finiteLocalFrame(t, 1)[14:]
	for _, record := range []struct {
		at  time.Time
		raw []byte
	}{{at, firstInfo.Packet.Data()}, {at.Add(time.Hour), tail}} {
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: record.at, CaptureLength: len(record.raw), Length: len(record.raw)}, record.raw))
	}
	require.NoError(t, file.Close())
	s := smsClockSource(t, []string{path})
	s.config.BPFFilter = "tcp" // The excluded tail advances raw progress only.
	finisher := &smsClockFinisher{source: s, output: make(chan InjectedPacket, 4), second: secondInfo, entered: make(chan struct{}), complete: make(chan struct{}), allowReturn: make(chan struct{})}
	s.SetTCPAssembler(finisher)
	s.SetTCPInjectionChannel(finisher.output)
	private := s.smsObservationClock
	cancel, done := finiteLocalStart(t, s)
	joined := false
	t.Cleanup(func() {
		cancel()
		if !joined {
			if err := finiteLocalResult(t, done); err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("canceled fixture cleanup: %v", err)
			}
		}
	})
	select {
	case <-finisher.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("finite SMS finisher not reached")
	}
	require.True(t, at.Equal(private.Now()), "excluded future tail cannot age a pending EOF callback")
	select {
	case <-finisher.complete:
	case <-time.After(5 * time.Second):
		t.Fatal("final injection did not pass its receiver barrier")
	}
	require.True(t, at.Equal(private.Now()), "final expiry must still wait for finisher return")
	close(finisher.allowReturn)
	var batches []*PacketBatch
	collect := true
	for collect {
		select {
		case batch, open := <-s.Batches():
			if !open {
				collect = false
				break
			}
			batches = append(batches, batch)
			t.Cleanup(batch.RunAfterProcess)
		case <-time.After(5 * time.Second):
			t.Fatal("finite SMS output did not close")
		}
	}
	require.NoError(t, finiteLocalResult(t, done))
	joined = true
	var envelopes []*pipeline.PacketEnvelope
	for _, batch := range batches {
		envelopes = append(envelopes, batch.Envelopes...)
	}
	assertSMSClockBatch(t, &PacketBatch{Envelopes: envelopes}, at)
	require.True(t, at.Add(time.Hour).Equal(private.Now()))
}

func TestSMSReplayDefaultLazyControllerStartsAtOrderedProgress(t *testing.T) {
	s := smsClockSourceConfigured(t, []string{"clock.pcap"}, false)
	require.Nil(t, s.smsFlow)
	drain := &smsClockDrain{entered: make(chan struct{}), release: make(chan struct{})}
	close(drain.release)
	s.SetTCPAssembler(drain)
	at := time.Unix(100, 0)
	require.NoError(t, s.advanceSMSReplayObservation(capture.PacketInfo{ObservationTime: at, ObservationTimeKnown: true}))
	require.True(t, at.Equal(s.smsObservationClock.Now()), "default assembly must receive source progress before lazy construction")
	require.Nil(t, s.smsFlow, "clock admission need not allocate the controller")
	s.appendEnvelope(smsClockEnvelope(t, "default", "hello", 0, at), nil, nil, nil)
	batch := smsBatch(t, s)
	t.Cleanup(batch.RunAfterProcess)
	require.Len(t, batch.Envelopes, 1)
	var metadata data.PacketMetadata
	require.NoError(t, proto.Unmarshal(batch.Envelopes[0].Metadata.Payload, &metadata))
	require.NotNil(t, metadata.Sip)
	require.NotNil(t, metadata.Sip.Sms)
	require.Equal(t, "hello", metadata.Sip.Sms.Text)
	require.Equal(t, data.SMSMetadata_ASSEMBLY_STATUS_COMPLETE, metadata.Sip.Sms.Assembly.Status)
	require.NotNil(t, s.smsFlow)
	require.False(t, s.smsFlow.Enabled(), "default controller must retain optional-filter behavior")
}

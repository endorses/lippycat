//go:build processor || tap || all

package processor

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetdedup"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

// These value/availability tests deliberately use manual expiry. Production's
// shared live/replay clock-domain isolation is a separate lifecycle concern.
func nativeTimeProcessor(t *testing.T, p *Processor) *collectingSink {
	t.Helper()
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindDNS, events.KindConn))
	p.eventAnalysisMu.Lock()
	p.eventRuntime.Close()
	runtime, err := eventanalysis.New(eventanalysis.Config{Dispatcher: p.eventDispatcher, Now: func() time.Time { return time.Unix(1700000000, 0) }})
	require.NoError(t, err)
	p.eventRuntime = runtime
	p.eventAnalysisMu.Unlock()
	require.NoError(t, p.eventDispatcher.Start(context.Background()))
	return sink
}

func nativeTimeDNSBatch(t *testing.T, at time.Time, missing bool, node string) *source.PacketBatch {
	t.Helper()
	old := monitorModeDNSBatch(t).Envelopes[0]
	raw := append([]byte(nil), old.Data...)
	raw[18], raw[19] = 0, 42 // IPv4 transmission identity required by duplicate admission.
	packet := gopacket.NewPacket(raw, old.LinkType, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(old.Data), Length: len(old.Data)}
	envelope := pipeline.NewDecodedPacketEnvelope(packet, old.LinkType)
	envelope.Metadata = old.Metadata
	envelope.Source = pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, NodeID: node, InterfaceName: "mirror", InputFile: "native-times.pcapng", ObservationTime: at, ObservationTimeKnown: true, PacketProvenance: &offline.PacketProvenance{Context: offline.CaptureContext{TimestampMissing: missing}}}
	return &source.PacketBatch{SourceID: node, Envelopes: []*pipeline.PacketEnvelope{envelope}, MediaSourceTrusted: true}
}

func TestNativeEventOnlyPipelinePreservesCaptureTimeBeforeWireProjection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		at      time.Time
		missing bool
	}{
		{"epoch", time.Unix(0, 0), false},
		{"timed Go zero", time.Time{}, false},
		{"initial untimed zero", time.Time{}, true},
		{"year zero", time.Date(0, 1, 1, 0, 0, 0, 123, time.UTC), false},
		{"year2500", time.Date(2500, 1, 1, 0, 0, 0, 456, time.UTC), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := newTestProcessor(t, Config{ProcessorID: "native-time", ListenAddr: "127.0.0.1:0", EventQueueSize: 32})
			require.NoError(t, err)
			sink := nativeTimeProcessor(t, p)
			require.False(t, p.needsPacketOutput())
			batch := nativeTimeDNSBatch(t, tc.at, tc.missing, "native-time-local")
			originalProvenance := batch.Envelopes[0].Source.PacketProvenance
			completed := 0
			batch.AfterProcess = []func(){func() { completed++ }}
			p.processBatch(batch)
			require.EqualValues(t, 1, p.eventRuntime.Stats().Observed)
			require.Equal(t, 1, completed)
			require.True(t, tc.at.Equal(batch.Envelopes[0].CaptureTime))
			require.Same(t, originalProvenance, batch.Envelopes[0].Source.PacketProvenance)
			p.eventRuntime.EOF()
			require.NoError(t, p.eventDispatcher.Close(context.Background()))
			sink.mu.Lock()
			defer sink.mu.Unlock()
			dns := 0
			for _, event := range sink.events {
				if event.Kind() == events.KindDNS {
					dns++
					require.True(t, tc.at.Equal(event.Envelope().Timestamp), "native capture timestamp changed: %v", event.Envelope().Timestamp)
					require.Equal(t, "native-time", event.Envelope().NodeID)
				}
			}
			require.Equal(t, 1, dns)
		})
	}
}

func TestNativePipelineWireOutputRefusalDoesNotSuppressLocalEvents(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "native-wire", ListenAddr: "127.0.0.1:0", EventQueueSize: 32})
	require.NoError(t, err)
	sink := nativeTimeProcessor(t, p)
	packets := p.subscriberManager.Add("packet-output")
	at := time.Date(2500, 1, 1, 0, 0, 0, 123, time.UTC)
	batch := nativeTimeDNSBatch(t, at, false, "native-wire-local")
	_, err = batch.ToProtoBatchE()
	require.ErrorContains(t, err, "signed nanosecond wire range")
	require.True(t, p.needsPacketOutput())
	p.processBatch(batch)
	require.EqualValues(t, 1, p.eventRuntime.Stats().Observed)
	select {
	case <-packets:
		t.Fatal("timestamp-absent annotation carrier reached packet output")
	default:
	}
	p.eventRuntime.EOF()
	require.NoError(t, p.eventDispatcher.Close(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	count := 0
	for _, event := range sink.events {
		if event.Kind() == events.KindDNS {
			count++
			require.True(t, at.Equal(event.Envelope().Timestamp))
		}
	}
	require.Equal(t, 1, count)
}

func TestNativeEventDuplicateAdmissionUsesOriginalEnvelopeIndices(t *testing.T) {
	p := duplicateTestProcessor(t, true)
	_ = nativeTimeProcessor(t, p)
	at := time.Unix(100, 0)
	detector, err := packetdedup.New(packetdedup.Config{Window: time.Minute, MaxEntries: 100, MaxBytes: 1 << 20, Clock: func() time.Time { return at }})
	require.NoError(t, err)
	p.packetDuplicates = detector
	first := nativeTimeDNSBatch(t, at, false, "copy-a")
	p.processBatch(first)
	require.EqualValues(t, 1, p.eventRuntime.Stats().Observed)
	second := nativeTimeDNSBatch(t, at, false, "copy-b")
	extra := nativeTimeDNSBatch(t, at.Add(time.Second), false, "copy-b").Envelopes[0]
	// Same bytes but a distinct wire identity makes the second item independently
	// eligible; the first item must be suppressed without shifting result indices.
	raw := append([]byte(nil), extra.Data...)
	raw[19] = 43
	extra.Data = raw
	extra = pipeline.NewDecodedPacketEnvelope(gopacket.NewPacket(raw, extra.LinkType, gopacket.Default), extra.LinkType)
	extra.CaptureTime = at.Add(time.Second)
	extra.CaptureLength = len(raw)
	extra.OriginalLength = len(raw)
	extra.Source = second.Envelopes[0].Source
	extra.Source.ObservationTime = extra.CaptureTime
	second.Envelopes = append(second.Envelopes, extra)
	p.processBatch(second)
	require.EqualValues(t, 2, p.eventRuntime.Stats().Observed)
	require.Positive(t, p.packetDuplicates.Stats().Duplicates)
	require.NoError(t, p.eventDispatcher.Close(context.Background()))
}

func TestNativePipelineInvalidAnnotationDoesNotPublishOrLoseCompletion(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "native-invalid", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	_ = nativeTimeProcessor(t, p)
	batch := nativeTimeDNSBatch(t, time.Unix(100, 0), false, "native-invalid-local")
	batch.Envelopes[0].Metadata.Payload = []byte{0xff}
	completed := 0
	batch.AfterProcess = []func(){func() { completed++ }}
	p.processBatch(batch)
	require.Zero(t, p.eventRuntime.Stats().Observed)
	require.Equal(t, 1, completed)
	require.NoError(t, p.eventDispatcher.Close(context.Background()))
}

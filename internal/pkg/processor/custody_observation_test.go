//go:build processor || tap || all

package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func custodyClockIdentity() *data.RawPacketIdentity {
	return &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "transport-session", CaptureEpoch: "transport-epoch", DestinationId: "destination", AckScope: "central"}
}
func custodyClockFile(t *testing.T, at time.Time, high *time.Time) (*data.PacketBatch, *source.PacketBatch) {
	t.Helper()
	stamp := &data.OfflineCaptureTime{Seconds: at.Unix(), Nanoseconds: uint32(at.Nanosecond())}
	ci := &data.OfflineCaptureInfo{Timestamp: stamp, CaptureLength: 20, OriginalLength: 20}
	p := &data.CapturedPacket{Data: []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2}, TimestampNs: packetwire.OfflineLegacyTimestamp(at), LinkType: 101, CaptureLength: 20, OriginalLength: 20, OfflineProvenance: &data.OfflinePacketProvenance{Version: 1, InputFile: "input.pcapng", CaptureEpoch: "file-epoch", Representation: 1, OriginalLinkType: 101, EffectiveLinkType: 101, Context: &data.OfflineCaptureContext{Format: 2, ByteOrder: 1, LinkType: 101, Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9}, OriginalCapture: ci, EffectiveCapture: proto.Clone(ci).(*data.OfflineCaptureInfo)}}
	if high != nil {
		p.OfflineProvenance.ObservationTime = &data.OfflineCaptureTime{Seconds: high.Unix(), Nanoseconds: uint32(high.Nanosecond())}
	}
	raw := &data.PacketBatch{HunterId: "edge", ProducerSessionId: "transport-session", CaptureEpoch: "transport-epoch", Sequence: 1, Packets: []*data.CapturedPacket{p}}
	batch, err := source.FromProtoBatchWithOfflineProvenanceE(raw)
	require.NoError(t, err)
	return raw, batch
}
func custodyClockLegacy(t *testing.T, timestamps ...int64) (*data.PacketBatch, *source.PacketBatch) {
	t.Helper()
	raw := &data.PacketBatch{HunterId: "edge", ProducerSessionId: "transport-session", CaptureEpoch: "transport-epoch", Sequence: 1}
	for _, timestamp := range timestamps {
		raw.Packets = append(raw.Packets, &data.CapturedPacket{TimestampNs: timestamp, Data: []byte{1}, LinkType: 1})
	}
	batch, err := source.FromProtoBatchE(raw)
	require.NoError(t, err)
	return raw, batch
}

func custodyClockLiveTCP(t *testing.T, at time.Time, activation string) *data.PacketBatch {
	t.Helper()
	id := custodyClockIdentity()
	raw := liveTCPOriginalsFixture(t, id.SourceId)
	raw.ProducerSessionId, raw.CaptureEpoch = id.ProducerSessionId, id.CaptureEpoch
	packet := raw.Packets[0]
	packet.TimestampNs = packetwire.LiveFragmentTimestamp(at, true)
	group := packet.LiveTcpOriginals
	group.CaptureEpoch = activation
	for i, record := range group.Records {
		// The completing sequence was captured first. Physical order does not
		// identify which frame completed the selected SIP message.
		capturedAt := at.Add(time.Duration(i) * time.Nanosecond)
		record.Capture.Timestamp = &data.OfflineCaptureTime{Seconds: capturedAt.Unix(), Nanoseconds: uint32(capturedAt.Nanosecond())}
	}
	return raw
}

func TestCustodyObservationLiveTCPUsesCompletingPhysicalClock(t *testing.T) {
	runtime := &packetCustody{watermarks: make(map[string]time.Time)}
	newer := time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)
	older := newer.Add(-time.Second)
	raw := custodyClockLiveTCP(t, newer, "activation-one")
	second := custodyClockLiveTCP(t, older, "activation-two")
	raw.Packets = append(raw.Packets, second.Packets[0])
	for _, packet := range raw.Packets {
		require.Zero(t, packet.TimestampNs, "wide times use a legacy placeholder")
	}
	batch, err := source.FromProtoBatchWithLiveTCPOriginalsE(raw)
	require.NoError(t, err)
	before := proto.CloneOf(raw)
	require.ErrorContains(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, batch, true), "must remain historical")
	require.False(t, batch.HistoricalReplay)
	require.Empty(t, runtime.watermarks)
	require.NoError(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, batch, false))
	require.True(t, batch.HistoricalReplay)
	require.EqualValues(t, 1, runtime.late.Load())
	require.Len(t, runtime.watermarks, 1, "activation epochs retain their scope within one durable transport owner")
	for i, activation := range []string{"activation-one", "activation-two"} {
		envelope := batch.Envelopes[i]
		require.True(t, envelope.CaptureTime.Equal([]time.Time{newer, older}[i]))
		require.True(t, envelope.Source.ObservationTimeKnown)
		require.True(t, envelope.Source.ObservationTime.Equal(newer))
		require.Equal(t, raw.CaptureEpoch, envelope.Source.CaptureEpoch)
		require.Equal(t, activation, envelope.Source.ObservationScope.CaptureEpoch())
	}
	require.True(t, proto.Equal(before, raw))
}

func TestCustodyObservationLiveTCPRejectsMalformedSuffixBeforeClockMutation(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*data.PacketBatch, *source.PacketBatch)
	}{
		{"missing physical record", func(_ *data.PacketBatch, batch *source.PacketBatch) {
			batch.Envelopes[1].TCPOriginals = batch.Envelopes[1].TCPOriginals[:1]
		}},
		{"changed completing time", func(_ *data.PacketBatch, batch *source.PacketBatch) {
			batch.Envelopes[1].CaptureTime = batch.Envelopes[1].CaptureTime.Add(time.Nanosecond)
		}},
		{"changed activation", func(_ *data.PacketBatch, batch *source.PacketBatch) {
			batch.Envelopes[1].LiveTCPProvenance.CaptureEpoch = batch.CaptureEpoch
		}},
		{"mixed wire profile", func(raw *data.PacketBatch, _ *source.PacketBatch) {
			raw.Packets[1].LiveFragmentOriginals = &data.LiveFragmentOriginals{}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := custodyClockLiveTCP(t, time.Unix(1, 0), "activation-one")
			suffix := custodyClockLiveTCP(t, time.Unix(2, 0), "activation-two")
			raw.Packets = append(raw.Packets, suffix.Packets[0])
			batch, err := source.FromProtoBatchWithLiveTCPOriginalsE(raw)
			require.NoError(t, err)
			test.mutate(raw, batch)
			runtime := &packetCustody{}
			require.Error(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, batch, false))
			require.False(t, batch.HistoricalReplay)
			require.False(t, batch.Envelopes[0].Source.ObservationTimeKnown)
			require.Empty(t, runtime.watermarks)
			require.Zero(t, runtime.late.Load())
		})
	}
}

func TestCustodyObservationLegacyWatermarkAndHistoricalRestriction(t *testing.T) {
	runtime := &packetCustody{watermarks: make(map[string]time.Time)}
	raw, batch := custodyClockLegacy(t, 10, 0, 5, 20)
	batch.HistoricalReplay = true
	require.NoError(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, batch, true))
	require.True(t, batch.HistoricalReplay, "current transport cannot erase earlier historical restriction")
	require.EqualValues(t, 2, runtime.late.Load())
	require.Len(t, runtime.watermarks, 1)
	for i, ns := range []int64{10, 10, 10, 20} {
		require.True(t, batch.Envelopes[i].Source.ObservationTime.Equal(time.Unix(0, ns)))
		require.True(t, batch.Envelopes[i].Source.ObservationTimeKnown)
	}
	raw, batch = custodyClockLegacy(t, 15)
	require.NoError(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, batch, false))
	require.True(t, batch.HistoricalReplay)
	require.EqualValues(t, 3, runtime.late.Load())
	require.True(t, batch.Envelopes[0].Source.ObservationTime.Equal(time.Unix(0, 20)))
}

func TestCustodyObservationFileExactTimesNeverUsePlaceholder(t *testing.T) {
	runtime := &packetCustody{watermarks: make(map[string]time.Time)}
	// A remote live/session watermark cannot replace a file's supplied clock.
	raw, legacy := custodyClockLegacy(t, 100)
	require.NoError(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, legacy, true))
	for name, at := range map[string]time.Time{"wide": time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC), "go-zero": {}, "epoch": time.Unix(0, 0), "year-zero": time.Date(0, 1, 1, 0, 0, 0, 2, time.UTC)} {
		t.Run(name, func(t *testing.T) {
			high := at.Add(time.Second)
			raw, batch := custodyClockFile(t, at, &high)
			before := proto.Clone(raw)
			require.NoError(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, batch, true))
			require.True(t, batch.HistoricalReplay)
			e := batch.Envelopes[0]
			require.True(t, e.CaptureTime.Equal(at))
			require.True(t, e.Source.ObservationTime.Equal(high))
			require.True(t, e.Source.ObservationTimeKnown)
			require.Equal(t, "transport-epoch", e.Source.CaptureEpoch)
			require.Equal(t, "file-epoch", e.Source.ObservationScope.CaptureEpoch())
			require.True(t, proto.Equal(before, raw))
			require.Len(t, runtime.watermarks, 1)
		})
	}
	require.EqualValues(t, 4, runtime.late.Load())
	raw, legacy = custodyClockLegacy(t, 90)
	require.NoError(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, legacy, true))
	require.True(t, legacy.Envelopes[0].Source.ObservationTime.Equal(time.Unix(0, 100)))
	require.EqualValues(t, 5, runtime.late.Load())
}

func TestCustodyObservationUnknownFileHighwaterAndMissingPhysical(t *testing.T) {
	runtime := &packetCustody{watermarks: make(map[string]time.Time)}
	for i := 0; i < 50; i++ {
		raw, _ := custodyClockFile(t, time.Time{}, nil)
		p := raw.Packets[0].OfflineProvenance
		p.Context.TimestampMissing = true
		p.OriginalCapture.Timestamp = nil
		p.EffectiveCapture.Timestamp = &data.OfflineCaptureTime{Seconds: int64(i)}
		p.ArgumentIndex = uint32(i)
		p.Context.SectionId = uint32(i)
		p.CaptureEpoch = time.Unix(int64(i), 0).String()
		batch, err := source.FromProtoBatchWithOfflineProvenanceE(raw)
		require.NoError(t, err)
		require.NoError(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, batch, true))
		e := batch.Envelopes[0]
		require.False(t, e.Source.ObservationTimeKnown)
		require.True(t, e.Source.ObservationTime.IsZero())
		require.True(t, e.CaptureTime.Equal(time.Unix(int64(i), 0)))
		require.True(t, e.Source.PacketProvenance.OriginalCapture.Timestamp.IsZero())
	}
	require.Empty(t, runtime.watermarks, "file identity never creates a clock registry entry")
	require.Zero(t, runtime.late.Load())
}

func TestCustodyObservationMalformedSuffixDoesNotPartiallyAdvance(t *testing.T) {
	runtime := &packetCustody{watermarks: make(map[string]time.Time)}
	raw, batch := custodyClockLegacy(t, 100)
	fileRaw, fileBatch := custodyClockFile(t, time.Unix(1, 0), nil)
	raw.Packets = append(raw.Packets, fileRaw.Packets[0])
	batch.Envelopes = append(batch.Envelopes, fileBatch.Envelopes[0])
	raw.Packets[1].TimestampNs++
	require.Error(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, batch, false))
	require.False(t, batch.HistoricalReplay)
	require.Empty(t, runtime.watermarks)
	require.Zero(t, runtime.late.Load())
	require.False(t, batch.Envelopes[0].Source.ObservationTimeKnown)
	raw.Packets[1].TimestampNs--
	batch.Envelopes[1].Source.ObservationTime = time.Unix(50, 0)
	require.Error(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, batch, true))
	require.Empty(t, runtime.watermarks)
}

func TestCustodyObservationIdentityMismatchDoesNotMutate(t *testing.T) {
	for name, mutate := range map[string]func(*data.PacketBatch, *source.PacketBatch){
		"raw source":       func(r *data.PacketBatch, b *source.PacketBatch) { r.HunterId = "other" },
		"raw session":      func(r *data.PacketBatch, b *source.PacketBatch) { r.ProducerSessionId = "other" },
		"raw epoch":        func(r *data.PacketBatch, b *source.PacketBatch) { r.CaptureEpoch = "other" },
		"internal source":  func(r *data.PacketBatch, b *source.PacketBatch) { b.SourceID = "other" },
		"internal session": func(r *data.PacketBatch, b *source.PacketBatch) { b.ProducerSessionID = "other" },
		"internal epoch":   func(r *data.PacketBatch, b *source.PacketBatch) { b.CaptureEpoch = "other" },
		"sequence":         func(r *data.PacketBatch, b *source.PacketBatch) { b.Sequence++ },
	} {
		t.Run(name, func(t *testing.T) {
			runtime := &packetCustody{watermarks: make(map[string]time.Time)}
			raw, batch := custodyClockLegacy(t, 100)
			mutate(raw, batch)
			require.Error(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, batch, false))
			require.False(t, batch.HistoricalReplay)
			require.False(t, batch.Envelopes[0].Source.ObservationTimeKnown)
			require.Zero(t, runtime.late.Load())
			require.Empty(t, runtime.watermarks)
		})
	}
}

func TestCustodyObservationFileBatchShadowDoesNotMutate(t *testing.T) {
	runtime := &packetCustody{watermarks: make(map[string]time.Time)}
	raw, batch := custodyClockFile(t, time.Unix(1, 0), nil)
	batch.HistoricalReplay = false
	raw.ProtoReflect().SetUnknown([]byte{0x22, 0})
	require.Error(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, batch, false))
	require.False(t, batch.HistoricalReplay)
	require.Empty(t, runtime.watermarks)
	require.Zero(t, runtime.late.Load())
}

func TestCustodyObservationHiddenFileBatchShadowDoesNotMutate(t *testing.T) {
	runtime := &packetCustody{watermarks: make(map[string]time.Time)}
	raw, batch := custodyClockLegacy(t, 100)
	raw.ProtoReflect().SetUnknown([]byte{0x22, 3, 0x9a, 1, 0})
	require.ErrorIs(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, batch, false), packetwire.ErrOfflineProvenanceUnsupported)
	require.False(t, batch.HistoricalReplay)
	require.Empty(t, runtime.watermarks)
	require.Zero(t, runtime.late.Load())
}

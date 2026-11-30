package packetwire

import (
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestBestEffortReplayOpenRejectsMalformedExplicitIntent(t *testing.T) {
	id := BestEffortReplayIdentity{ProducerSessionID: "transport-pass", CaptureEpoch: "transport-epoch"}
	open, err := id.OpenBatch("hunter")
	require.NoError(t, err)
	got, requested, err := ParseBestEffortReplayOpen(open)
	require.NoError(t, err)
	require.True(t, requested)
	require.Equal(t, id, got)
	limit := BestEffortReplayIdentity{ProducerSessionID: strings.Repeat("s", MaxTransportIdentifierBytes), CaptureEpoch: id.CaptureEpoch}
	_, err = limit.OpenBatch(strings.Repeat("h", MaxTransportIdentifierBytes))
	require.NoError(t, err)

	for name, alter := range map[string]func(*data.PacketBatch){
		"session absent": func(b *data.PacketBatch) { b.ProducerSessionId = "" },
		"epoch absent":   func(b *data.PacketBatch) { b.CaptureEpoch = "" },
		"invalid UTF-8":  func(b *data.PacketBatch) { b.ProducerSessionId = "\xff" },
		"control":        func(b *data.PacketBatch) { b.CaptureEpoch = "epoch\n" },
		"oversized":      func(b *data.PacketBatch) { b.CaptureEpoch = strings.Repeat("e", MaxTransportIdentifierBytes+1) },
		"missing hunter": func(b *data.PacketBatch) { b.HunterId = "" },
		"wall clock":     func(b *data.PacketBatch) { b.TimestampNs = 1 },
		"packet":         func(b *data.PacketBatch) { b.Packets = []*data.CapturedPacket{{}} },
		"stats":          func(b *data.PacketBatch) { b.Stats = &data.BatchStats{} },
		"policy":         func(b *data.PacketBatch) { b.SignedCapturePolicy = []byte{1} },
		"learned offer":  func(b *data.PacketBatch) { b.LearnedEvidenceVersions = []uint32{1} },
		"monitor": func(b *data.PacketBatch) {
			b.MonitorEventAnalysis = data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_SERVER_PROVIDED
		},
		"unknown top-level": func(b *data.PacketBatch) { b.ProtoReflect().SetUnknown([]byte{0x78, 1}) },
	} {
		t.Run(name, func(t *testing.T) {
			malformed := proto.CloneOf(open)
			alter(malformed)
			got, requested, err := ParseBestEffortReplayOpen(malformed)
			require.Error(t, err)
			require.True(t, requested)
			require.Empty(t, got)
		})
	}
	for _, b := range []*data.PacketBatch{nil, {HunterId: "hunter", TimestampNs: 1, LearnedEvidenceVersions: []uint32{1}}, {Sequence: 1, HunterId: "hunter", ProducerSessionId: id.ProducerSessionID, CaptureEpoch: id.CaptureEpoch}} {
		got, requested, err := ParseBestEffortReplayOpen(b)
		require.NoError(t, err)
		require.False(t, requested)
		require.Empty(t, got)
	}
}

func TestBestEffortReplayBatchPinsTransportIdentityAndRequiresFileFacts(t *testing.T) {
	id := BestEffortReplayIdentity{ProducerSessionID: "transport-pass", CaptureEpoch: "transport-epoch"}
	_, packet := offlineCodecFixture(t, time.Unix(0, 0).UTC())
	batch := &data.PacketBatch{HunterId: "hunter", ProducerSessionId: id.ProducerSessionID, CaptureEpoch: id.CaptureEpoch, Sequence: 1, Packets: []*data.CapturedPacket{packet}}
	require.NoError(t, id.ValidateBatch("hunter", batch))
	for _, different := range []BestEffortReplayIdentity{{ProducerSessionID: "other", CaptureEpoch: id.CaptureEpoch}, {ProducerSessionID: id.ProducerSessionID, CaptureEpoch: "other"}, {}} {
		require.Error(t, different.ValidateBatch("hunter", batch))
	}
	require.Error(t, id.ValidateBatch("other", batch))
	legacy := proto.CloneOf(batch)
	legacy.Packets = append(legacy.Packets, &data.CapturedPacket{})
	require.Error(t, id.ValidateBatch("hunter", legacy))
	unknown := proto.CloneOf(batch)
	unknown.ProtoReflect().SetUnknown([]byte{0x78, 1})
	require.Error(t, id.ValidateBatch("hunter", unknown))
}

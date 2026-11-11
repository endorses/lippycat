//go:build all

package hunter

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestFiniteHunterSMTPAppliesExcludedTailBeforeNativeEOF(t *testing.T) {
	selected := &management.Filter{Id: "smtp-selected", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected-a", Enabled: true}
	f := newFiniteHunterFixture(t, false, false, selected)
	require.NoError(t, f.hunter.Close())
	f.config.SupportedFilterTypes = protocolcatalog.MustLookup("email").SupportedFilterTypes
	f.config.NoFilterPolicy = "deny"
	f.config.BPFFilter = "tcp"
	var err error
	f.hunter, err = New(f.config)
	require.NoError(t, err)
	f.heartbeat.settled = f.hunter.finiteCaptureCompleted.Load
	originals := finiteSMTPOriginals(t, false)
	file, err := os.Create(f.config.OfflineFiles[0])
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for _, info := range originals {
		require.NoError(t, writer.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
	}
	tail := offlineRawPacket(t, 1)
	high := originals[len(originals)-1].Packet.Metadata().Timestamp.Add(time.Hour)
	tail.Packet.Metadata().Timestamp = high
	require.NoError(t, writer.WritePacket(tail.Packet.Metadata().CaptureInfo, tail.Packet.Data()))
	require.NoError(t, file.Close())
	native, err := email.NewEmailPacketProcessorChecked(context.Background(), f.hunter, nil, email.SMTPStreamFactoryConfig{})
	require.NoError(t, err)
	t.Cleanup(native.Close)
	f.hunter.SetPacketProcessor(native)
	ctx, _, done := runFiniteHunter(t, f.hunter)
	require.NoError(t, finiteHunterResult(t, done))
	require.NoError(t, ctx.Err())
	observed, known := f.hunter.captureManager.FinalObservationTime()
	require.True(t, known)
	require.True(t, high.Equal(observed))
	stats := native.GetBufferStats()
	require.Positive(t, stats.ExpiredSessions, "excluded tail must expire stale mail before ordinary EOF joins it")
	require.Zero(t, stats.ActiveBuffers)
	count := 0
	for _, pending := range finiteHunterCustody(t, f) {
		count += len(pending.Batch.Packets)
	}
	require.Zero(t, count, "incomplete DATA cannot be manufactured by clock progress")
	native.Close()
	require.Zero(t, native.GetBufferStats().RetainedMetadataBytes)
}

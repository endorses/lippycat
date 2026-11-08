//go:build hunter || all

package email

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestMailOriginalPacketViewRetentionIsChargedAndPreserved(t *testing.T) {
	info := originalIdentityFixture(t)
	base, ok := mailOriginalMetadataSize(info)
	require.True(t, ok)
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), CaptureLength: len(info.Packet.Data()), Length: len(info.Packet.Data()) + 7}
	record, err := capture.NewOriginalRecord(info.Packet.Data(), info.LinkType, ci, packetview.Recipe{Version: 1})
	require.NoError(t, err)
	info.Original = record
	capture.StampOriginalRecord(info.Packet, record)
	charged, ok := mailOriginalMetadataSize(info)
	require.True(t, ok)
	retained, ok := capture.RetainedOriginalRecordSize(record)
	require.True(t, ok)
	require.GreaterOrEqual(t, charged-base, retained)
	require.Zero(t, testing.AllocsPerRun(100, func() { _, _ = mailOriginalMetadataSize(info) }))
	store := mailStore(t, MailBufferConfig{})
	session := store.Open(MailSessionKey{Flow: "original-view"}, time.Unix(100, 0))
	require.True(t, store.Buffer(session, info, time.Unix(100, 0)))
	owned := session.packets[0]
	require.Equal(t, record.Data(), owned.OriginalRecord().Data())
	require.Equal(t, ci, owned.OriginalRecord().CaptureInfo())
	require.Equal(t, charged, mailOriginalMetadataBytes(owned.Packet))
	store.Close()
	require.Zero(t, store.Stats().RetainedMetadataBytes)
}

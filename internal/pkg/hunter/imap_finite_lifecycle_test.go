//go:build all

package hunter

import (
	"context"
	"encoding/binary"
	"io"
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

func TestFiniteHunterNativeIMAPJoinsEOFAndPreservesFailurePrefix(t *testing.T) {
	for _, complete := range []bool{false, true} {
		for _, corrupt := range []bool{false, true} {
			name := map[bool]string{false: "incomplete", true: "complete"}[complete] + map[bool]string{false: "/EOF", true: "/corrupt"}[corrupt]
			t.Run(name, func(t *testing.T) {
				selected := &management.Filter{Id: "imap-selected", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected folded", Enabled: true}
				f := newFiniteHunterFixture(t, false, false, selected)
				require.NoError(t, f.hunter.Close())
				f.config.SupportedFilterTypes = protocolcatalog.MustLookup("email").SupportedFilterTypes
				f.config.NoFilterPolicy = "deny"
				var createErr error
				f.hunter, createErr = New(f.config)
				require.NoError(t, createErr)
				f.heartbeat.settled = f.hunter.finiteCaptureCompleted.Load
				originals := imapNativeFetch(t, "OK")[:8]
				if !complete {
					originals = originals[:7]
				}
				path := f.config.OfflineFiles[0]
				file, err := os.Create(path)
				require.NoError(t, err)
				writer := pcapgo.NewWriterNanos(file)
				require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
				byBytes := make(map[string]time.Time)
				for _, info := range originals {
					require.NoError(t, writer.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
					byBytes[string(info.Packet.Data())] = info.Packet.Metadata().Timestamp
				}
				if corrupt {
					for _, value := range []uint32{1900000000, 0, 64, 64} {
						require.NoError(t, binary.Write(file, binary.LittleEndian, value))
					}
					_, err = file.Write([]byte{1, 2})
					require.NoError(t, err)
				}
				require.NoError(t, file.Close())
				native, err := email.NewIMAPPacketProcessorChecked(context.Background(), f.hunter, nil, email.SMTPStreamFactoryConfig{})
				require.NoError(t, err)
				t.Cleanup(native.Close)
				f.hunter.SetPacketProcessor(native)
				ctx, _, done := runFiniteHunter(t, f.hunter)
				err = finiteHunterResult(t, done)
				if corrupt {
					require.ErrorIs(t, err, io.ErrUnexpectedEOF)
					require.NotErrorIs(t, err, context.Canceled)
				} else {
					require.NoError(t, err)
				}
				require.NoError(t, ctx.Err())
				require.Zero(t, native.GetBufferStats().ActiveBuffers, "Start must join the real native mail EOF owner before sealing its producer")
				high, known := f.hunter.captureManager.FinalObservationTime()
				require.True(t, known)
				require.Equal(t, originals[len(originals)-1].Packet.Metadata().Timestamp.UTC(), high)
				custody := finiteHunterCustody(t, f)
				count := 0
				completedRecords := 0
				for _, pending := range custody {
					for _, packet := range pending.Batch.Packets {
						count++
						at, found := byBytes[string(packet.Data)]
						require.True(t, found, "only captured originals may reach custody")
						require.Equal(t, at.UnixNano(), packet.TimestampNs)
						require.Contains(t, packet.MatchedFilterIds, "imap-selected")
						if packet.Metadata.Email != nil {
							completedRecords++
							require.Equal(t, "selected folded", packet.Metadata.Email.Subject)
						}
					}
				}
				if complete {
					require.Positive(t, count, "completed retrieval accepted before EOF must reach reliable custody")
					require.Positive(t, completedRecords, "a complete single-owner original retains completed mail metadata")
				} else {
					require.Zero(t, count, "incomplete retrieval cannot manufacture completion or inherit subject authority")
				}
				native.Close()
				require.Zero(t, native.GetBufferStats().RetainedMetadataBytes)
			})
		}
	}
}

func TestFiniteHunterNativeIMAPRecreatesOwnerAcrossPasses(t *testing.T) {
	selected := &management.Filter{Id: "imap-selected", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected folded", Enabled: true}
	f := newFiniteHunterFixture(t, false, false, selected)
	require.NoError(t, f.hunter.Close())
	passes := uint32(2)
	f.config.OfflinePasses = &passes
	f.config.SupportedFilterTypes = protocolcatalog.MustLookup("email").SupportedFilterTypes
	f.config.NoFilterPolicy = "deny"
	var err error
	f.hunter, err = New(f.config)
	require.NoError(t, err)
	f.heartbeat.settled = f.hunter.finiteCaptureCompleted.Load
	originals := imapNativeFetch(t, "OK")[:8]
	file, err := os.Create(f.config.OfflineFiles[0])
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for _, info := range originals {
		require.NoError(t, writer.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
	}
	require.NoError(t, file.Close())
	var owners []*email.EmailPacketProcessor
	require.NoError(t, f.hunter.ConfigureCaptureProtocolPass(t.Context(), func(ctx context.Context, h *Hunter) (CaptureProtocolPass, error) {
		owner, err := email.NewIMAPPacketProcessorChecked(ctx, h, nil, email.SMTPStreamFactoryConfig{})
		if err != nil {
			return CaptureProtocolPass{}, err
		}
		owners = append(owners, owner)
		return CaptureProtocolPass{Processor: owner, Close: func() error { owner.Close(); return nil }}, nil
	}))
	_, _, done := runFiniteHunter(t, f.hunter)
	require.NoError(t, finiteHunterResult(t, done))
	require.Len(t, owners, 2)
	require.NotSame(t, owners[0], owners[1])
	for _, owner := range owners {
		require.Zero(t, owner.GetBufferStats().ActiveBuffers)
		require.Zero(t, owner.GetBufferStats().RetainedMetadataBytes)
	}
	seen := make(map[string]int)
	for _, pending := range finiteHunterCustody(t, f) {
		for _, packet := range pending.Batch.Packets {
			require.Equal(t, "IMAP", packet.Metadata.Protocol)
			require.NotNil(t, packet.Metadata.Email)
			require.Equal(t, "selected folded", packet.Metadata.Email.Subject)
			seen[string(packet.Data)]++
		}
	}
	require.Len(t, seen, 3)
	for _, info := range originals[5:8] {
		require.Equal(t, 2, seen[string(info.Packet.Data())], "both passes publish their own original with fresh selection proof")
	}
}

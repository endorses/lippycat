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
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func finiteSMTPOriginals(t *testing.T, complete bool) []capture.PacketInfo {
	t.Helper()
	originals, _ := nativeSharedMailOriginals(t, []string{"selected-a"})
	// Stop on DATA bytes: neither FIN nor a post-DATA server response drives EOF.
	originals = originals[:6]
	if !complete {
		info := &originals[5]
		eth := *info.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
		ip := *info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		tcp := *info.Packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
		payload := tcp.Payload
		require.True(t, len(payload) >= 3)
		payload = payload[:len(payload)-3] // remove . CR LF, retaining a body line
		require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(payload)))
		ci := info.Packet.Metadata().CaptureInfo
		ci.Length = len(buffer.Bytes())
		ci.CaptureLength = ci.Length
		info.Packet = gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
		info.Packet.Metadata().CaptureInfo = ci
	}
	return originals
}
func TestFiniteHunterNativeSMTPJoinsEOFAndPreservesFailurePrefix(t *testing.T) {
	for _, complete := range []bool{false, true} {
		for _, corrupt := range []bool{false, true} {
			name := map[bool]string{false: "incomplete", true: "complete"}[complete] + map[bool]string{false: "/EOF", true: "/corrupt"}[corrupt]
			t.Run(name, func(t *testing.T) {
				selected := &management.Filter{Id: "smtp-selected", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected-a", Enabled: true}
				f := newFiniteHunterFixture(t, false, false, selected)
				require.NoError(t, f.hunter.Close())
				f.config.SupportedFilterTypes = protocolcatalog.MustLookup("email").SupportedFilterTypes
				f.config.NoFilterPolicy = "deny"
				var createErr error
				f.hunter, createErr = New(f.config)
				require.NoError(t, createErr)
				f.heartbeat.settled = f.hunter.finiteCaptureCompleted.Load
				originals := finiteSMTPOriginals(t, complete)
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
				native, err := email.NewEmailPacketProcessorChecked(context.Background(), f.hunter, nil, email.SMTPStreamFactoryConfig{})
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
						require.Contains(t, packet.MatchedFilterIds, "smtp-selected")
						if packet.Metadata.Email != nil {
							completedRecords++
							require.Equal(t, "selected-a", packet.Metadata.Email.Subject)
						}
					}
				}
				if complete {
					require.Positive(t, count, "completed DATA accepted before EOF must reach reliable custody")
					require.Positive(t, completedRecords, "a complete single-owner original retains completed mail metadata")
				} else {
					require.Zero(t, count, "incomplete DATA cannot manufacture completion or inherit subject authority")
				}
				native.Close()
				require.Zero(t, native.GetBufferStats().RetainedMetadataBytes)
			})
		}
	}
}

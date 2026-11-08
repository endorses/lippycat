package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestOfflineOrderingPreservesOriginalViewsAndOpaqueFence(t *testing.T) {
	esp := buildESPNullIPv6Packet(42, buildMinimalTCPHeader(5060, 5060, []byte("INVITE sip:a SIP/2.0\r\nContent-Length: 0\r\n\r\n")), 6, 2, 12)
	for _, scenario := range []struct {
		name    string
		raw     []byte
		enabled bool
		kinds   []packetview.Kind
		status  packetview.Status
	}{
		{"vxlan-esp", espCacheVXLAN(t, esp, 7, "198.51.100.1"), true, []packetview.Kind{packetview.VXLAN, packetview.ESPNULL}, packetview.Terminal},
		{"opaque-esp", esp, false, nil, packetview.Opaque},
	} {
		for _, mode := range []string{"direct", "heap", "external"} {
			t.Run(scenario.name+"/"+mode, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "physical.pcap")
				f, err := os.Create(path)
				require.NoError(t, err)
				writer := pcapgo.NewWriterNanos(f)
				require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
				var captures []gopacket.CaptureInfo
				for i := range 70 { // Cross multiple paired-locator replay leases.
					sec := int64(100 + i)
					if mode == "external" && i == 69 {
						sec = 1
					}
					ci := gopacket.CaptureInfo{Timestamp: time.Unix(sec, 567891).UTC(), CaptureLength: len(scenario.raw), Length: len(scenario.raw) + 9}
					captures = append(captures, ci)
					require.NoError(t, writer.WritePacket(ci, scenario.raw))
				}
				require.NoError(t, f.Close())
				paths := []string{path}
				if mode == "heap" {
					paths = append(paths, path)
				}
				ctx := WithOfflineESPConfig(context.Background(), OfflineESPConfig{Enabled: scenario.enabled, Explicit: true, ICVSize: 12})
				storage := sortTestStorage(t, 8<<20)
				verify := func(info PacketInfo) {
					t.Helper()
					original := info.OriginalRecord()
					require.NotNil(t, original)
					require.Same(t, original, OriginalRecordForPacket(info.Packet))
					require.Equal(t, scenario.raw, original.Data())
					require.Equal(t, captures[info.SourceSequence], original.CaptureInfo())
					require.Equal(t, layers.LinkTypeEthernet, original.LinkType())
					var kinds []packetview.Kind
					for _, step := range original.Recipe().Steps {
						kinds = append(kinds, step.Kind)
					}
					require.Equal(t, scenario.kinds, kinds)
					require.Equal(t, scenario.status, packetview.StatusOf(info.Packet))
					replay, err := packetview.Apply(original.Data(), original.LinkType(), original.Recipe())
					require.NoError(t, err)
					require.Equal(t, replay.Packet.Data(), info.Packet.Data())
					require.Equal(t, replay.LinkType, info.LinkType)
					if scenario.status == packetview.Opaque {
						require.Nil(t, info.Packet.TransportLayer())
					}
				}
				count := 0
				cleanup, err := RunOfflineSortedStream(ctx, offlineTestDevices(t, paths...), "", storage, nil, func(_ context.Context, in <-chan PacketInfo) error {
					for info := range in {
						verify(info)
						count++
					}
					return nil
				})
				require.NoError(t, err)
				require.Nil(t, cleanup)
				require.Equal(t, 70*len(paths), count)
				stream, err := PrepareOfflineLocatorStream(ctx, offlineTestDevices(t, paths...), "", storage, nil)
				require.NoError(t, err)
				defer func() { require.NoError(t, stream.Close()) }()
				require.Equal(t, mode, stream.Ordering())
				for _, visitor := range []bool{false, true} {
					count = 0
					visit := func(_ context.Context, info PacketInfo) error {
						verify(info)
						require.NotNil(t, info.Provenance.ViewRecipe)
						require.NotZero(t, info.Provenance.OriginalLocator.BackingID)
						count++
						return nil
					}
					if visitor {
						err = stream.ReplayPackets(ctx, visit)
					} else {
						err = stream.Replay(ctx, func(ctx context.Context, in <-chan PacketInfo) error {
							for info := range in {
								if err := visit(ctx, info); err != nil {
									return err
								}
							}
							return nil
						})
					}
					require.NoError(t, err)
					require.Equal(t, 70*len(paths), count)
				}
			})
		}
	}
}

func TestOfflineSortRecipeValidation(t *testing.T) {
	recipe := packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN}}}
	var encoded [offlineSortRecipeBytes]byte
	require.NoError(t, putOfflineSortRecipe(encoded[:], &recipe))
	for _, offset := range []int{0, 1, 2, 4, 10, 20} {
		damaged := encoded
		damaged[offset] = 255
		_, err := readOfflineSortRecipe(damaged[:])
		require.Error(t, err, "offset %d", offset)
	}
	var absent [offlineSortRecipeBytes]byte
	decoded, err := readOfflineSortRecipe(absent[:])
	require.NoError(t, err)
	require.Nil(t, decoded)
	zero := packetview.Recipe{Version: packetview.Version}
	require.NoError(t, putOfflineSortRecipe(absent[:], &zero))
	decoded, err = readOfflineSortRecipe(absent[:])
	require.NoError(t, err)
	require.NotNil(t, decoded)
	require.Empty(t, decoded.Steps)
}

func TestOfflineOrderingRejectsInvalidOriginalRecipeWithoutPublishing(t *testing.T) {
	raw := buildESPNullIPv6Packet(42, buildMinimalTCPHeader(5060, 5060, []byte("opaque")), 6, 2, 12)
	packet := packetview.Decode(raw, layers.LinkTypeEthernet).Packet
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(1, 123), CaptureLength: len(raw), Length: len(raw)}
	packet.Metadata().CaptureInfo = ci
	original, err := NewOriginalRecord(raw, layers.LinkTypeEthernet, ci, packetview.Recipe{Version: packetview.Version})
	require.NoError(t, err)
	info := PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Original: original}
	var key offlineSortKey
	require.NoError(t, key.setOriginal(original, 0))
	for _, offset := range []int{72, 84, 99, 104, 105, 108, 114, 120, 240, 252} {
		damaged := key
		damaged[offset] = 255
		candidate := info
		require.Error(t, damaged.restoreOriginal(&candidate, bytes.NewReader(raw), uint64(len(raw))), "offset %d", offset)
	}
	path := filepath.Join(t.TempDir(), "opaque.pcap")
	require.NoError(t, os.WriteFile(path, provenanceCapture(t, layers.LinkTypeEthernet, [][]byte{raw}, false, false), 0600))
	storage := sortTestStorage(t, 1<<20)
	stream, err := PrepareOfflineLocatorStream(WithOfflineESPConfig(context.Background(), OfflineESPConfig{ICVSize: 12}), offlineTestDevices(t, path), "", storage, nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, stream.Close()) }()
	var locator locatorKey
	_, err = stream.index.ReadAt(locator[:], locatorHeaderBytes)
	require.NoError(t, err)
	locator[locatorRecipeOffset+1] = packetview.MaxSteps + 1
	binary.LittleEndian.PutUint32(locator[locatorChecksumOffset:], crc32.ChecksumIEEE(locator[:locatorChecksumOffset]))
	require.NoError(t, stream.index.Reset())
	_, err = stream.index.Write(locatorHeader[:])
	require.NoError(t, err)
	_, err = stream.index.Write(locator[:])
	require.NoError(t, err)
	require.Error(t, stream.ReplayPackets(context.Background(), func(context.Context, PacketInfo) error { t.Fatal("corrupt recipe published"); return nil }))
}

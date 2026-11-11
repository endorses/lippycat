package capture

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func gzipCaptureMembers(t *testing.T, parts ...[]byte) []byte {
	t.Helper()
	var out bytes.Buffer
	for _, part := range parts {
		z := gzip.NewWriter(&out)
		_, err := z.Write(part)
		require.NoError(t, err)
		require.NoError(t, z.Close())
	}
	return out.Bytes()
}
func gzipCaptureFrames() [][]byte {
	large := make([]byte, 16<<10)
	for i := range large {
		large[i] = byte((i*37 + i/251) % 256)
	}
	return [][]byte{make([]byte, 60), large}
}
func gzipCapturePath(t *testing.T, encoded []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "capture.data")
	require.NoError(t, os.WriteFile(path, encoded, 0600))
	return path
}
func TestOfflineGzipFormatsAndConcatenatedStreamMembers(t *testing.T) {
	for _, ng := range []bool{false, true} {
		name := "pcap"
		if ng {
			name = "pcapng"
		}
		frames := gzipCaptureFrames()
		raw := provenanceCapture(t, layers.LinkTypeEthernet, frames, ng, false)
		for _, layout := range []string{"single", "split header and payload", "empty final member"} {
			t.Run(name+"/"+layout, func(t *testing.T) {
				var encoded []byte
				switch layout {
				case "single":
					encoded = gzipCaptureMembers(t, raw)
				case "split header and payload":
					encoded = gzipCaptureMembers(t, raw[:13], raw[13:len(raw)-23], raw[len(raw)-23:])
				case "empty final member":
					encoded = gzipCaptureMembers(t, raw, nil)
				}
				path := gzipCapturePath(t, encoded)
				for _, mode := range []string{"direct", "source", "snapshot"} {
					t.Run(mode, func(t *testing.T) {
						ctx := context.Background()
						var registry *offline.BackingRegistry
						if mode != "direct" {
							registry = sortTestStorage(t, 1<<20).NewBackingRegistry()
							ctx = WithOfflineBackings(ctx, registry, offline.BackingPolicy(mode))
							defer func() { require.NoError(t, registry.Close()) }()
						}
						c, err := newOfflineCursor(ctx, offlineTestDevices(t, path)[0], "", 0)
						require.NoError(t, err)
						for i, want := range frames {
							packet, err := c.Next(ctx)
							require.NoError(t, err)
							require.Equal(t, want, packet.Packet.Data())
							require.NotNil(t, packet.Provenance)
							require.EqualValues(t, i, packet.Provenance.PhysicalOrdinal)
							if registry != nil {
								lease, err := registry.Read(ctx, packet.Provenance.Locator)
								require.NoError(t, err)
								require.Equal(t, want, lease.Bytes)
								require.NoError(t, lease.Close())
							}
						}
						_, err = c.Next(ctx)
						require.ErrorIs(t, err, io.EOF)
						require.NoError(t, c.Close())
					})
				}
			})
		}
	}
}
func damagedGzipCapture(t *testing.T, raw []byte, damage string) []byte {
	t.Helper()
	encoded := gzipCaptureMembers(t, raw)
	switch damage {
	case "checksum":
		encoded[len(encoded)-8] ^= 1
	case "size":
		encoded[len(encoded)-4] ^= 1
	case "truncated trailer":
		encoded = encoded[:len(encoded)-4]
	case "trailing garbage":
		encoded = append(encoded, []byte("unexpected trailing bytes")...)
	}
	return encoded
}
func TestOfflineGzipTrailerFailuresPreserveDirectAcceptedPrefix(t *testing.T) {
	for _, ng := range []bool{false, true} {
		name := "pcap"
		if ng {
			name = "pcapng"
		}
		frames := gzipCaptureFrames()
		raw := provenanceCapture(t, layers.LinkTypeEthernet, frames, ng, false)
		for _, damage := range []string{"checksum", "size", "truncated trailer", "trailing garbage"} {
			t.Run(name+"/"+damage, func(t *testing.T) {
				path := gzipCapturePath(t, damagedGzipCapture(t, raw, damage))
				c, err := newOfflineCursor(context.Background(), offlineTestDevices(t, path)[0], "", 0)
				require.NoError(t, err)
				var accepted int
				for {
					packet, readErr := c.Next(context.Background())
					if readErr != nil {
						err = readErr
						break
					}
					require.Equal(t, frames[accepted], packet.Packet.Data())
					accepted++
				}
				require.Positive(t, accepted, "the valid prefix is available before a later trailer failure")
				require.Error(t, err)
				require.NotErrorIs(t, err, io.EOF, "corrupt compression cannot become successful EOF")
				require.NoError(t, c.Close())
			})
		}
	}
}
func TestOfflineGzipNGSourceOrderReportsLateTrailerFailure(t *testing.T) {
	frames := gzipCaptureFrames()
	raw := provenanceCapture(t, layers.LinkTypeEthernet, frames, true, false)
	path := gzipCapturePath(t, damagedGzipCapture(t, raw, "checksum"))
	var delivered [][]byte
	err := RunOfflineSourceOrderStream(t.Context(), []string{path}, "", CaptureOptions{}, func(_ context.Context, input <-chan PacketInfo) error {
		for packet := range input {
			delivered = append(delivered, append([]byte(nil), packet.Packet.Data()...))
		}
		return nil
	})
	require.ErrorIs(t, err, gzip.ErrChecksum)
	require.NotErrorIs(t, err, io.EOF)
	require.NotEmpty(t, delivered)
	require.Equal(t, frames[0], delivered[0], "earlier accepted records remain delivered")
}
func TestOfflineGzipIndexedPreparationRejectsBadTrailerAndReleasesStorage(t *testing.T) {
	for _, ng := range []bool{false, true} {
		for _, damage := range []string{"checksum", "size", "truncated trailer", "trailing garbage"} {
			name := "pcap"
			if ng {
				name = "pcapng"
			}
			t.Run(name+"/"+damage, func(t *testing.T) {
				raw := provenanceCapture(t, layers.LinkTypeEthernet, gzipCaptureFrames(), ng, false)
				path := gzipCapturePath(t, damagedGzipCapture(t, raw, damage))
				storage := sortTestStorage(t, 1<<20)
				prepared, err := PrepareOfflineLocatorStream(t.Context(), offlineTestDevices(t, path), "", storage, nil)
				require.Error(t, err)
				require.NotErrorIs(t, err, io.EOF)
				require.Nil(t, prepared, "failed preparation must not return a ready replay base")
				require.NoError(t, storage.Close())
				require.Zero(t, storage.Resources().DiskBytes)
				require.Zero(t, storage.Resources().InFlightBytes)
			})
		}
	}
}
func TestOfflineGzipInflationKeepsExistingDiskBudget(t *testing.T) {
	frames := gzipCaptureFrames()
	for i := 0; i < 8; i++ {
		frames = append(frames, frames[1])
	}
	path := gzipCapturePath(t, provenanceCapture(t, layers.LinkTypeEthernet, frames, true, true))
	storage := sortTestStorage(t, 64<<10)
	prepared, err := PrepareOfflineLocatorStream(t.Context(), offlineTestDevices(t, path), "", storage, nil)
	require.Error(t, err)
	require.Nil(t, prepared)
	require.NoError(t, storage.Close())
	require.Zero(t, storage.Resources().DiskBytes)
	require.Zero(t, storage.Resources().InFlightBytes)
}
func TestOfflineGzipMembersPreservePCAPNGSectionsInOneLogicalCapture(t *testing.T) {
	raw := provenanceCapture(t, layers.LinkTypeEthernet, [][]byte{make([]byte, 60)}, true, false)
	path := gzipCapturePath(t, gzipCaptureMembers(t, raw, raw))
	c, err := newOfflineCursor(t.Context(), offlineTestDevices(t, path)[0], "", 0)
	require.NoError(t, err)
	first, err := c.Next(t.Context())
	require.NoError(t, err)
	second, err := c.Next(t.Context())
	require.NoError(t, err)
	require.Equal(t, uint32(0), first.Provenance.Context.SectionID)
	require.Equal(t, uint32(1), second.Provenance.Context.SectionID)
	require.EqualValues(t, 1, second.Provenance.PhysicalOrdinal)
	_, err = c.Next(t.Context())
	require.ErrorIs(t, err, io.EOF)
	require.NoError(t, c.Close())
}

func TestOfflineGzipLaterMemberFailureCannotBecomeCleanEOF(t *testing.T) {
	for _, ng := range []bool{false, true} {
		format := "pcap"
		if ng {
			format = "pcapng"
		}
		for _, empty := range []bool{false, true} {
			layout := "split payload"
			if empty {
				layout = "empty final member"
			}
			for _, damage := range []string{"checksum", "truncated trailer"} {
				t.Run(format+"/"+layout+"/"+damage, func(t *testing.T) {
					raw := provenanceCapture(t, layers.LinkTypeEthernet, gzipCaptureFrames(), ng, false)
					var encoded []byte
					if empty {
						encoded = gzipCaptureMembers(t, raw, nil)
					} else {
						encoded = gzipCaptureMembers(t, raw[:len(raw)/2], raw[len(raw)/2:])
					}
					if damage == "checksum" {
						encoded[len(encoded)-8] ^= 1
					} else {
						encoded = encoded[:len(encoded)-4]
					}
					path := gzipCapturePath(t, encoded)
					c, err := newOfflineCursor(t.Context(), offlineTestDevices(t, path)[0], "", 0)
					require.NoError(t, err)
					accepted := 0
					for {
						_, err = c.Next(t.Context())
						if err != nil {
							break
						}
						accepted++
					}
					require.Positive(t, accepted)
					require.Error(t, err)
					require.NotErrorIs(t, err, io.EOF, "every gzip member must finish and validate")
					require.NoError(t, c.Close())
					storage := sortTestStorage(t, 1<<20)
					prepared, err := PrepareOfflineLocatorStream(t.Context(), offlineTestDevices(t, path), "", storage, nil)
					require.Error(t, err)
					require.NotErrorIs(t, err, io.EOF)
					require.Nil(t, prepared)
					require.NoError(t, storage.Close())
					require.Zero(t, storage.Resources().DiskBytes)
					require.Zero(t, storage.Resources().InFlightBytes)
				})
			}
		}
	}
}

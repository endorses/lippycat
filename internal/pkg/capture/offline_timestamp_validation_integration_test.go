package capture

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Encode the on-disk fraction independently of a writer that normalizes it.
func timestampValidationPCAP(order binary.ByteOrder, nanos bool, fractions ...uint32) []byte {
	data := make([]byte, 24)
	magic := uint32(0xa1b2c3d4)
	if nanos {
		magic = 0xa1b23c4d
	}
	order.PutUint32(data, magic)
	order.PutUint16(data[4:], 2)
	order.PutUint16(data[6:], 4)
	order.PutUint32(data[16:], 65535)
	order.PutUint32(data[20:], 1)
	for _, fraction := range fractions {
		record := make([]byte, 16+60)
		order.PutUint32(record, 100)
		order.PutUint32(record[4:], fraction)
		order.PutUint32(record[8:], 60)
		order.PutUint32(record[12:], 60)
		data = append(data, record...)
	}
	return data
}

func checkOfflineTimestampFailure(t *testing.T, data []byte, message string, prior time.Time) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "timestamps.pcap")
	require.NoError(t, os.WriteFile(path, data, 0600))
	var delivered []PacketInfo
	err := RunOfflineOrderedStream(context.Background(), offlineTestDevices(t, path), "", func(_ context.Context, packets <-chan PacketInfo) error {
		for packet := range packets {
			delivered = append(delivered, packet)
		}
		return nil
	})
	require.ErrorContains(t, err, message)
	require.Len(t, delivered, 1, "the valid prefix remains partial input, not a successful dataset")
	require.Equal(t, prior, delivered[0].Packet.Metadata().Timestamp)

	// The same malformed successor must not mutate the last accepted locator or
	// advance the replay cleanup clock used by the fragment owners.
	cursor, err := cursorFromBytes(t, data)
	require.NoError(t, err)
	_, err = cursor.Next(context.Background())
	require.NoError(t, err)
	location := cursor.reader.(interface{ PacketLocation() offlinePacketLocation }).PacketLocation()
	cleanup, previous, sequence := cursor.cleanup, cursor.previous, cursor.sequence
	ip4Clock, ip6Clock := cursor.ip4.highWater, cursor.ip6.expiry.highWater
	_, err = cursor.Next(context.Background())
	require.ErrorContains(t, err, message)
	require.Equal(t, location, cursor.reader.(interface{ PacketLocation() offlinePacketLocation }).PacketLocation())
	require.Equal(t, cleanup, cursor.cleanup)
	require.Equal(t, previous, cursor.previous)
	require.Equal(t, sequence, cursor.sequence)
	require.Equal(t, ip4Clock, cursor.ip4.highWater)
	require.Equal(t, ip6Clock, cursor.ip6.expiry.highWater)

	// Indexed preparation must not publish a partial index after accepting the
	// first locator, and all temporary storage charges must be released.
	storage := sortTestStorage(t, 8<<20)
	before := storage.Resources()
	prepared, err := PrepareOfflineLocatorStream(context.Background(), offlineTestDevices(t, path), "", storage, nil)
	require.ErrorContains(t, err, message)
	require.Nil(t, prepared)
	require.Equal(t, before, storage.Resources())
}

func TestOfflineTimestampValidationPCAPAcceptance(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, nanos := range []bool{false, true} {
			name := "microseconds"
			limit := uint32(1_000_000)
			if nanos {
				name = "nanoseconds"
				limit = 1_000_000_000
			}
			t.Run(order.String()+"/"+name, func(t *testing.T) {
				fractionNanos := int64(limit - 1)
				if !nanos {
					fractionNanos *= 1000
				}
				checkOfflineTimestampFailure(t, timestampValidationPCAP(order, nanos, limit-1, limit), "PCAP timestamp fraction", time.Unix(100, fractionNanos).UTC())
			})
		}
	}
}

func TestOfflineTimestampValidationNGAcceptance(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, resolution := range []byte{0, 0x80} {
			for _, packetType := range []uint32{2, 6} {
				for _, invalid := range []uint64{math.MaxUint64, math.MaxInt64 - 100} {
					t.Run(fmt.Sprintf("%s/resolution-%d/type-%d/ticks-%d", order, resolution, packetType, invalid), func(t *testing.T) {
						// Zero ticks plus offset is valid. The successor either overflows
						// int64 seconds, or fits seconds but overflows time.Time's epoch.
						data := readerTestNGCapture(order, &resolution, 100, 1, packetType, []uint64{0, invalid}, 60)
						checkOfflineTimestampFailure(t, data, "PCAPNG timestamp", time.Unix(100, 0).UTC())
					})
				}
			}
		}
	}
}

func TestOfflineTimestampValidationNGIndexedDomain(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, tc := range []struct {
			name       string
			resolution byte
			offset     int64
			ticks      uint64
			seconds    int64
			nanos      int
		}{
			{name: "wide decimal", resolution: 0, ticks: 1 << 40, seconds: 1 << 40},
			{name: "wide binary", resolution: 0x80, ticks: 1 << 40, seconds: 1 << 40},
			{name: "negative decimal", resolution: 9, offset: -200, ticks: 100123456789, seconds: -100, nanos: 123456789},
			{name: "negative binary", resolution: 0x8a, offset: -2, ticks: 1023, seconds: -2, nanos: 999023437},
			{name: "unsigned offset cancellation", resolution: 0, offset: math.MinInt64, ticks: 1 << 63, seconds: 0},
		} {
			t.Run(order.String()+"/"+tc.name, func(t *testing.T) {
				data := readerTestNGCapture(order, &tc.resolution, tc.offset, 1, 6, []uint64{tc.ticks}, 60)
				path := filepath.Join(t.TempDir(), "wide.pcapng")
				require.NoError(t, os.WriteFile(path, data, 0600))
				storage := sortTestStorage(t, 8<<20)
				prepared, err := PrepareOfflineLocatorStream(context.Background(), offlineTestDevices(t, path), "", storage, nil)
				require.NoError(t, err)
				require.NotNil(t, prepared)
				defer func() { require.NoError(t, prepared.Close()) }()
				var delivered []PacketInfo
				require.NoError(t, prepared.Replay(context.Background(), func(_ context.Context, packets <-chan PacketInfo) error {
					for packet := range packets {
						delivered = append(delivered, packet)
					}
					return nil
				}))
				require.Len(t, delivered, 1)
				got := delivered[0].Packet.Metadata().Timestamp
				require.Equal(t, tc.seconds, got.Unix())
				require.Equal(t, tc.nanos, got.Nanosecond())
				require.NotNil(t, delivered[0].Provenance)
				cursor, err := cursorFromBytes(t, data)
				require.NoError(t, err)
				_, err = cursor.Next(context.Background())
				require.NoError(t, err)
				_, err = cursor.Next(context.Background())
				require.ErrorIs(t, err, io.EOF)
			})
		}
	}
}

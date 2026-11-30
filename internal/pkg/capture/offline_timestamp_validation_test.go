package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOfflinePCAPFractionValidation(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, nano := range []bool{false, true} {
			for _, invalidFraction := range []uint32{0, 1, math.MaxUint32} {
				invalid := invalidFraction != 0
				header := make([]byte, 24)
				magic := uint32(0xa1b2c3d4)
				limit := uint32(1000000)
				scale := int64(1000)
				if nano {
					magic = 0xa1b23c4d
					limit = 1000000000
					scale = 1
				}
				order.PutUint32(header, magic)
				order.PutUint16(header[4:], 2)
				order.PutUint16(header[6:], 4)
				order.PutUint32(header[16:], 65535)
				record := make([]byte, 17)
				order.PutUint32(record, 42)
				order.PutUint32(record[4:], limit-1)
				order.PutUint32(record[8:], 1)
				order.PutUint32(record[12:], 1)
				raw := append(header, record...)
				if invalid {
					bad := append([]byte(nil), record...)
					fraction := limit
					if invalidFraction == math.MaxUint32 {
						fraction = invalidFraction
					}
					order.PutUint32(bad[4:], fraction)
					raw = append(raw, bad...)
				}
				reader, err := newOfflinePCAPReader(bytes.NewReader(raw))
				require.NoError(t, err)
				_, ci, err := reader.ReadPacketData()
				require.NoError(t, err)
				require.Equal(t, time.Unix(42, int64(limit-1)*scale).UTC(), ci.Timestamp)
				before := reader.PacketLocation()
				offset := reader.offset
				_, _, err = reader.ReadPacketData()
				if invalid {
					require.ErrorContains(t, err, "PCAP timestamp fraction")
				} else {
					require.ErrorIs(t, err, io.EOF)
				}
				require.Equal(t, before, reader.PacketLocation())
				require.Equal(t, offset, reader.offset)
				require.Equal(t, uint64(1), reader.ordinal)
			}
		}
	}
}

func TestOfflinePCAPRefusesZeroSnaplenAtHeader(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		header := make([]byte, 24)
		order.PutUint32(header, 0xa1b2c3d4)
		order.PutUint16(header[4:], 2)
		order.PutUint16(header[6:], 4)
		reader, err := newOfflinePCAPReader(bytes.NewReader(header))
		require.Nil(t, reader)
		require.ErrorContains(t, err, "PCAP snap length must be nonzero")
	}
}

func TestOfflineNGTimestampArithmetic(t *testing.T) {
	const maxSeconds = int64(math.MaxInt64 - 62135596800)
	for _, tc := range []struct {
		name       string
		resolution byte
		ticks      uint64
		offset     int64
		seconds    int64
		nanos      int
		bad        bool
	}{
		{name: "wide year", ticks: 10000000000, seconds: 10000000000},
		{name: "max time", ticks: uint64(maxSeconds), seconds: maxSeconds},
		{name: "internal epoch overflow", ticks: uint64(maxSeconds) + 1, bad: true},
		{name: "unsigned overflow", ticks: math.MaxUint64, bad: true},
		{name: "positive overflow", ticks: math.MaxInt64, offset: 1, bad: true},
		{name: "cancel above signed range", ticks: uint64(math.MaxInt64) + 100, offset: math.MinInt64, seconds: 99},
		{name: "cancel maximum", ticks: math.MaxUint64, offset: -math.MaxInt64, bad: true},
		{name: "minimum seconds", offset: math.MinInt64, seconds: math.MinInt64},
		{name: "negative fractional", resolution: 9, ticks: 123456789, offset: -1, seconds: -1, nanos: 123456789},
		{name: "decimal19", resolution: 19, ticks: math.MaxUint64, seconds: 1, nanos: 844674407},
		{name: "binary63", resolution: 0xbf, ticks: math.MaxUint64, seconds: 1, nanos: 999999999},
		{name: "invalid decimal", resolution: 20, bad: true},
		{name: "invalid binary", resolution: 0xc0, bad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := checkedNGReader{resolution: tc.resolution, timestampOffset: tc.offset}
			got, err := r.timestamp(tc.ticks)
			if tc.bad {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.seconds, got.Unix())
			require.Equal(t, tc.nanos, got.Nanosecond())
		})
	}
}

func TestOfflineNGRejectedTimestampPreservesLocation(t *testing.T) {
	resolution := byte(0)
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, typ := range []uint32{2, 6} {
			raw := readerTestNGCapture(order, &resolution, 0, 1, typ, []uint64{1, math.MaxUint64}, 3)
			r := &checkedNGReader{reader: bytes.NewReader(raw), ctx: context.Background()}
			scratch := make([]byte, len(raw))
			// Read section, interface, then valid first packet independently.
			for i := 0; i < 3; i++ {
				_, err := r.Read(scratch)
				require.NoError(t, err)
			}
			before, offset, stamp := r.location, r.offset, r.packetTimestamp
			n, err := r.Read(scratch)
			require.Zero(t, n)
			require.ErrorContains(t, err, "timestamp")
			require.Equal(t, before, r.location)
			require.Equal(t, offset, r.offset)
			require.Equal(t, stamp, r.packetTimestamp)
			require.Equal(t, uint64(1), r.ordinal)
			require.Empty(t, r.pending)
		}
	}
}

func TestOfflineNGPacketInterfaceSnaplen(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, typ := range []uint32{2, 6} {
			for _, snaplen := range []uint32{2, 0, math.MaxUint32} {
				raw := readerTestNGCapture(order, nil, 0, 1, typ, []uint64{1}, 3)
				// Section is 28 bytes; interface snaplen is 12 bytes into its block.
				order.PutUint32(raw[40:], snaplen)
				r := &checkedNGReader{reader: bytes.NewReader(raw), ctx: context.Background()}
				scratch := make([]byte, len(raw))
				for i := 0; i < 2; i++ {
					_, err := r.Read(scratch)
					require.NoError(t, err)
				}
				n, err := r.Read(scratch)
				if snaplen == 2 {
					require.ErrorContains(t, err, "snap length")
					require.Zero(t, n)
					require.Zero(t, r.ordinal)
					require.Empty(t, r.pending)
				} else {
					require.NoError(t, err)
					require.Positive(t, n)
					require.Equal(t, uint64(1), r.ordinal)
				}
			}
		}
	}
}

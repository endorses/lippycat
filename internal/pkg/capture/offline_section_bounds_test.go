package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func sectionBoundsFixture(order binary.ByteOrder) multidomainFixture {
	f := multidomainFixture{}
	f.section(order)
	f.intf(layers.LinkTypeEthernet, 0, 0)
	f.packet(6, 0, 1, make([]byte, 60))
	return f
}
func sectionBoundsSetLength(f *multidomainFixture, length int64) {
	f.order.PutUint64(f.raw[16:24], uint64(length))
}

func TestOfflineFiniteSectionLengths(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, mode := range []string{"unknown", "exact", "next section", "early section", "after end", "cross end", "premature eof", "negative", "unaligned", "overflow"} {
			t.Run(order.String()+"/"+mode, func(t *testing.T) {
				f := sectionBoundsFixture(order)
				length := int64(len(f.raw) - 28)
				accepted := 1
				switch mode {
				case "unknown":
					length = -1
				case "next section":
					sectionBoundsSetLength(&f, length)
					other := sectionBoundsFixture(binary.BigEndian)
					if order == binary.BigEndian {
						other = sectionBoundsFixture(binary.LittleEndian)
					}
					sectionBoundsSetLength(&other, int64(len(other.raw)-28))
					f.raw = append(f.raw, other.raw...)
					accepted = 2
				case "early section":
					length += 28
					f.section(order)
				case "after end":
					f.packet(6, 0, 2, make([]byte, 60))
				case "cross end":
					length -= 4
					accepted = 0
				case "premature eof":
					length += 4
				case "negative":
					length = -2
					accepted = 0
				case "unaligned":
					length = 1
					accepted = 0
				case "overflow":
					length = math.MaxInt64 - 3
					accepted = 0
				}
				// next section has opposite byte order; patch the first header with the
				// original order instead of its fixture's current section order.
				order.PutUint64(f.raw[16:24], uint64(length))
				path := multidomainPath(t, f.raw)
				var packets []PacketInfo
				err := RunOfflineSourceOrderStream(t.Context(), []string{path}, "", CaptureOptions{}, func(_ context.Context, input <-chan PacketInfo) error {
					for packet := range input {
						packets = append(packets, packet)
					}
					return nil
				})
				if mode == "unknown" || mode == "exact" || mode == "next section" {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, "section")
					require.NotErrorIs(t, err, io.EOF)
					if mode == "premature eof" {
						require.ErrorIs(t, err, io.ErrUnexpectedEOF)
					}
				}
				require.Len(t, packets, accepted, "only blocks inside the declared section may reach analysis")
			})
		}
	}
}

func statisticsBoundsBlock(f *multidomainFixture, iface uint32, ticks uint64, option uint16, optionTicks uint64) {
	body := make([]byte, 12)
	f.order.PutUint32(body, iface)
	f.order.PutUint32(body[4:], uint32(ticks>>32))
	f.order.PutUint32(body[8:], uint32(ticks))
	if option != 0 {
		value := make([]byte, 12)
		f.order.PutUint16(value, option)
		f.order.PutUint16(value[2:], 8)
		f.order.PutUint32(value[4:], uint32(optionTicks>>32))
		f.order.PutUint32(value[8:], uint32(optionTicks))
		body = append(body, value...)
	}
	f.block(5, body)
}

func TestOfflineStatisticsValidateSelectedInterfaceAndTimestamps(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, mode := range []string{"unknown interface", "main overflow", "start overflow", "end overflow", "selected offset overflow"} {
			t.Run(order.String()+"/"+mode, func(t *testing.T) {
				f := sectionBoundsFixture(order)
				iface, ticks, option, optionTicks := uint32(0), uint64(0), uint16(0), uint64(0)
				switch mode {
				case "unknown interface":
					iface = 1
				case "main overflow":
					ticks = math.MaxUint64
				case "selected offset overflow":
					f.intf(layers.LinkTypeEthernet, 0, math.MaxInt64)
					iface = 1
				case "start overflow":
					option = 2
					optionTicks = math.MaxUint64
				case "end overflow":
					option = 3
					optionTicks = math.MaxUint64
				}
				statisticsBoundsBlock(&f, iface, ticks, option, optionTicks)
				message := "PCAPNG statistics"
				checkOfflineTimestampFailure(t, f.raw, message, time.Unix(1, 0).UTC())
			})
		}
	}
}

func TestOfflineStatisticsDoNotReplacePacketFacts(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		t.Run(order.String(), func(t *testing.T) {
			f := multidomainFixture{}
			f.section(order)
			f.intf(layers.LinkTypeEthernet, 0, 0)
			f.intf(layers.LinkTypeEthernet, 9, -10)
			f.packet(6, 0, 1, make([]byte, 60))
			statisticsBoundsBlock(&f, 1, math.MaxUint64, 2, math.MaxUint64)
			statisticsBoundsBlock(&f, 1, 0, 3, 1<<32)
			r := &checkedNGReader{reader: bytes.NewReader(f.raw), ctx: t.Context()}
			buffer := make([]byte, 1024)
			for range 4 {
				_, err := r.Read(buffer)
				require.NoError(t, err)
			}
			at, location, resolution, offset, link := r.packetTimestamp, r.location, r.resolution, r.timestampOffset, r.linkType
			for range 2 {
				_, err := r.Read(buffer)
				require.NoError(t, err)
				require.Equal(t, at, r.packetTimestamp)
				require.Equal(t, location, r.location)
				require.Equal(t, resolution, r.resolution)
				require.Equal(t, offset, r.timestampOffset)
				require.Equal(t, link, r.linkType)
			}
			_, err := r.Read(buffer)
			require.ErrorIs(t, err, io.EOF)
		})
	}
}

func TestOfflineFiniteEmptySectionAndOffsetOverflow(t *testing.T) {
	f := multidomainFixture{}
	f.section(binary.LittleEndian)
	sectionBoundsSetLength(&f, 0)
	r := &checkedNGReader{reader: bytes.NewReader(f.raw), ctx: t.Context()}
	_, err := io.ReadAll(r)
	require.NoError(t, err, "zero-length section excludes its own SHB")
	f = multidomainFixture{}
	f.section(binary.LittleEndian)
	sectionBoundsSetLength(&f, 4)
	r = &checkedNGReader{reader: bytes.NewReader(f.raw), ctx: t.Context(), offset: math.MaxInt64 - 30}
	_, err = io.ReadAll(r)
	require.ErrorContains(t, err, "section end overflow")
}

func TestOfflinePacketBlockAlignmentAndMissingPaddingPreservePrefix(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, mode := range []string{"misaligned total length", "missing packet padding"} {
			t.Run(order.String()+"/"+mode, func(t *testing.T) {
				f := sectionBoundsFixture(order)
				start := len(f.raw)
				f.packet(6, 0, 2, make([]byte, 61))
				message := "invalid or oversized PCAPNG block length"
				if mode == "misaligned total length" {
					// A complete successor header advertises a non-four-byte-aligned block.
					order.PutUint32(f.raw[start+4:], 95)
				} else {
					// Keep the valid aligned declared length, capture/original lengths and
					// trailer, but physically omit the three bytes padding the packet data.
					padding := start + 28 + 61
					f.raw = append(f.raw[:padding], f.raw[padding+3:]...)
					message = "truncated PCAPNG block"
				}
				checkOfflineTimestampFailure(t, f.raw, message, time.Unix(1, 0).UTC())
			})
		}
	}
}

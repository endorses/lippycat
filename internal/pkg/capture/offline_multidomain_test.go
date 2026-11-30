package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type multidomainFixture struct {
	raw   []byte
	order binary.ByteOrder
}

func (f *multidomainFixture) block(typ uint32, body []byte) {
	size := 12 + len(body)
	block := make([]byte, size)
	f.order.PutUint32(block, typ)
	f.order.PutUint32(block[4:], uint32(size))
	copy(block[8:], body)
	f.order.PutUint32(block[size-4:], uint32(size))
	f.raw = append(f.raw, block...)
}
func (f *multidomainFixture) section(order binary.ByteOrder) {
	f.order = order
	body := make([]byte, 16)
	order.PutUint32(body, 0x1a2b3c4d)
	order.PutUint16(body[4:], 1)
	order.PutUint64(body[8:], ^uint64(0))
	f.block(0x0a0d0d0a, body)
}
func (f *multidomainFixture) intf(link layers.LinkType, res byte, offset int64) {
	body := make([]byte, 32)
	f.order.PutUint16(body, uint16(link))
	f.order.PutUint32(body[4:], 65535)
	f.order.PutUint16(body[8:], 9)
	f.order.PutUint16(body[10:], 1)
	body[12] = res
	f.order.PutUint16(body[16:], 14)
	f.order.PutUint16(body[18:], 8)
	f.order.PutUint64(body[20:], uint64(offset))
	f.block(1, body)
}
func (f *multidomainFixture) packet(typ, iface uint32, ticks uint64, frame []byte) int64 {
	header := 20
	if typ == 3 {
		header = 4
	}
	body := make([]byte, header+(len(frame)+3)&^3)
	if typ == 3 {
		f.order.PutUint32(body, uint32(len(frame)))
	} else {
		if typ == 2 {
			f.order.PutUint16(body, uint16(iface))
		} else {
			f.order.PutUint32(body, iface)
		}
		f.order.PutUint32(body[4:], uint32(ticks>>32))
		f.order.PutUint32(body[8:], uint32(ticks))
		f.order.PutUint32(body[12:], uint32(len(frame)))
		f.order.PutUint32(body[16:], uint32(len(frame)))
	}
	copy(body[header:], frame)
	offset := int64(len(f.raw) + 8 + header)
	f.block(typ, body)
	return offset
}
func multidomainUDP(t *testing.T, link layers.LinkType, port layers.UDPPort, payload string) []byte {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	udp := &layers.UDP{SrcPort: 1000, DstPort: port}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	var ls []gopacket.SerializableLayer
	if link == layers.LinkTypeEthernet {
		ls = append(ls, &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4})
	}
	ls = append(ls, ip, udp, gopacket.Payload(payload))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...))
	return append([]byte(nil), buf.Bytes()...)
}
func multidomainPath(t *testing.T, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "domains.pcapng")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	return path
}

func TestOfflineMultiDomainNativeProvenanceAndMixedEndian(t *testing.T) {
	f := multidomainFixture{}
	f.section(binary.LittleEndian)
	f.intf(layers.LinkTypeEthernet, 6, 0)
	f.intf(layers.LinkTypeRaw, 9, -2)
	frames := [][]byte{multidomainUDP(t, layers.LinkTypeEthernet, 2000, "first"), multidomainUDP(t, layers.LinkTypeRaw, 2000, "second"), multidomainUDP(t, layers.LinkTypeEthernet, 2000, "third"), multidomainUDP(t, layers.LinkTypeRaw, 2000, "fourth"), multidomainUDP(t, layers.LinkTypeEthernet, 2000, "fifth")}
	offsets := []int64{f.packet(6, 0, 100000001, frames[0]), f.packet(2, 1, 103000000002, frames[1]), f.packet(6, 0, 102000003, frames[2])}
	f.section(binary.BigEndian)
	f.intf(layers.LinkTypeRaw, 0x8a, -1)
	f.intf(layers.LinkTypeEthernet, 0, 100)
	offsets = append(offsets, f.packet(6, 0, 106496, frames[3]), f.packet(2, 1, 4, frames[4]))
	links := []layers.LinkType{layers.LinkTypeEthernet, layers.LinkTypeRaw, layers.LinkTypeEthernet, layers.LinkTypeRaw, layers.LinkTypeEthernet}
	stamps := []time.Time{time.Unix(100, 1000), time.Unix(101, 2), time.Unix(102, 3000), time.Unix(103, 0), time.Unix(104, 0)}
	contexts := []offline.CaptureContext{
		{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureLittleEndian, SectionID: 0, InterfaceID: 0, LinkType: uint32(links[0]), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 6},
		{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureLittleEndian, SectionID: 0, InterfaceID: 1, LinkType: uint32(links[1]), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9, TimestampOffset: -2},
		{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureLittleEndian, SectionID: 0, InterfaceID: 0, LinkType: uint32(links[2]), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 6},
		{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureBigEndian, SectionID: 1, InterfaceID: 0, LinkType: uint32(links[3]), Snaplen: 65535, TimestampResolutionBase: 2, TimestampResolutionExponent: 10, TimestampOffset: -1},
		{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureBigEndian, SectionID: 1, InterfaceID: 1, LinkType: uint32(links[4]), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 0, TimestampOffset: 100},
	}
	t.Run("direct cursor", func(t *testing.T) {
		c, err := cursorFromBytes(t, f.raw)
		require.NoError(t, err)
		for i := range frames {
			got, err := c.Next(t.Context())
			require.NoError(t, err)
			require.Equal(t, frames[i], got.Packet.Data())
			require.Equal(t, links[i], got.LinkType)
			require.True(t, stamps[i].Equal(got.Packet.Metadata().Timestamp))
			require.NotNil(t, got.Packet.Layer(layers.LayerTypeUDP))
			require.Equal(t, contexts[i], got.Provenance.Context)
			require.Empty(t, got.Provenance.OriginalCapture.AncillaryData, "pcapgo's internal mixed-link carrier is normalized into Context, not retained ancillary data")
			_, _, retainedMetadataValid := RetainedAncillaryCosts(got.Packet.Metadata().AncillaryData)
			require.True(t, retainedMetadataValid, "mixed-link packets must retain supported metadata for native parsers")
			require.EqualValues(t, i, got.Provenance.PhysicalOrdinal)
			loc := c.reader.(interface{ PacketLocation() offlinePacketLocation }).PacketLocation()
			require.Equal(t, offsets[i], loc.PayloadOffset)
		}
		_, err = c.Next(t.Context())
		require.ErrorIs(t, err, io.EOF)
	})
	t.Run("actual finite source", func(t *testing.T) {
		path := multidomainPath(t, f.raw)
		var got []PacketInfo
		require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{path}, "", CaptureOptions{SourceNodeID: "multi-domain"}, func(_ context.Context, in <-chan PacketInfo) error {
			for p := range in {
				got = append(got, p)
			}
			return nil
		}))
		require.Len(t, got, len(frames))
		for i, p := range got {
			require.Equal(t, frames[i], p.Packet.Data())
			require.Equal(t, contexts[i], p.Provenance.Context)
			require.Equal(t, links[i], p.Provenance.OriginalLinkType)
			require.True(t, stamps[i].Equal(p.Provenance.OriginalCapture.Timestamp))
			require.EqualValues(t, i, p.SourceSequence)
			require.EqualValues(t, contexts[i].InterfaceID, p.SourceInterfaceID)
			facts := p.ObservationScope.Facts()
			require.True(t, facts.FileSectionIDKnown)
			require.True(t, facts.FileInterfaceIDKnown)
			require.Equal(t, contexts[i].SectionID, facts.FileSectionID)
			require.Equal(t, contexts[i].InterfaceID, facts.FileInterfaceID)
		}
	})
}

func TestOfflineMultiDomainBPFUsesEachOriginalLink(t *testing.T) {
	f := multidomainFixture{}
	var expected [][]byte
	for s, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		f.section(order)
		f.intf(layers.LinkTypeEthernet, 0, 0)
		f.intf(layers.LinkTypeRaw, 0, 0)
		for i, link := range []layers.LinkType{layers.LinkTypeEthernet, layers.LinkTypeRaw} {
			for _, port := range []layers.UDPPort{3000, 2000} {
				frame := multidomainUDP(t, link, port, "bpf")
				f.packet(6, uint32(i), uint64(100+s*10+i*2+int(port/1000)), frame)
				if port == 2000 {
					expected = append(expected, frame)
				}
			}
		}
	}
	var got []PacketInfo
	require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{multidomainPath(t, f.raw)}, "udp dst port 2000", CaptureOptions{}, func(_ context.Context, in <-chan PacketInfo) error {
		for p := range in {
			got = append(got, p)
		}
		return nil
	}))
	require.Len(t, got, len(expected))
	for i, p := range got {
		require.Equal(t, expected[i], p.Packet.Data())
	}
}

func TestOfflineMultiDomainSimplePacketUsesSectionInterfaceZero(t *testing.T) {
	f := multidomainFixture{}
	for s, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		f.section(order)
		f.intf(layers.LinkTypeRaw, 0, int64(s*100))
		f.intf(layers.LinkTypeEthernet, 0, 0)
		f.packet(6, 1, uint64(100+s), multidomainUDP(t, layers.LinkTypeEthernet, 2000, "timed"))
		f.packet(3, 0, 0, multidomainUDP(t, layers.LinkTypeRaw, 2000, "untimed"))
	}
	var got []PacketInfo
	require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{multidomainPath(t, f.raw)}, "", CaptureOptions{}, func(_ context.Context, in <-chan PacketInfo) error {
		for p := range in {
			got = append(got, p)
		}
		return nil
	}))
	require.Len(t, got, 4)
	for _, i := range []int{1, 3} {
		require.True(t, got[i].Provenance.Context.TimestampMissing)
		require.Zero(t, got[i].Provenance.Context.InterfaceID)
		require.Equal(t, layers.LinkTypeRaw, got[i].LinkType)
		require.True(t, got[i].Provenance.OriginalCapture.Timestamp.IsZero())
		require.True(t, got[i-1].Packet.Metadata().Timestamp.Equal(got[i].Packet.Metadata().Timestamp))
	}
}

// Keep the first domain's pending fragments alive while a different domain
// supplies an identical key. Only the final fragment in the original domain
// may complete that original datagram.
func TestOfflineMultiDomainFragmentsCannotCrossInterfacesOrSections(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, boundary := range []string{"interface", "section"} {
			t.Run(boundary+map[bool]string{false: "/ipv4", true: "/ipv6"}[ipv6], func(t *testing.T) {
				frames := udpFragmentFrames(t, ipv6, 2000, bytes.Repeat([]byte("x"), 64))
				require.Len(t, frames, 2)
				f := multidomainFixture{}
				f.section(binary.LittleEndian)
				f.intf(layers.LinkTypeRaw, 0, 0)
				if boundary == "interface" {
					f.intf(layers.LinkTypeRaw, 0, 0)
				}
				f.packet(6, 0, 100, frames[0])
				if boundary == "section" {
					f.section(binary.BigEndian)
					f.intf(layers.LinkTypeRaw, 0, 0)
				}
				other := uint32(1)
				if boundary == "section" {
					other = 0
				}
				f.packet(6, other, 101, frames[1])
				// Complete only the current section/interface. The first incomplete
				// original must never consume its sibling's ending fragment.
				f.packet(6, other, 102, frames[0])
				var got []PacketInfo
				require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{multidomainPath(t, f.raw)}, "", CaptureOptions{ReassembleIPFragments: true}, func(_ context.Context, in <-chan PacketInfo) error {
					for p := range in {
						got = append(got, p)
					}
					return nil
				}))
				require.Len(t, got, 1)
				require.EqualValues(t, 2, got[0].Provenance.PhysicalOrdinal, "cross-domain ending fragment cannot complete earlier owner")
				require.EqualValues(t, other, got[0].Provenance.Context.InterfaceID)
				if boundary == "section" {
					require.EqualValues(t, 1, got[0].Provenance.Context.SectionID)
				}
				require.NotNil(t, got[0].Packet.Layer(layers.LayerTypeUDP))
			})
		}
	}
}

func TestOfflineMultiDomainRejectsInvalidLaterInterfaceWithoutLosingPrefix(t *testing.T) {
	for _, typ := range []uint32{2, 6} {
		t.Run(map[uint32]string{2: "packet", 6: "enhanced"}[typ], func(t *testing.T) {
			f := multidomainFixture{}
			f.section(binary.BigEndian)
			f.intf(layers.LinkTypeRaw, 0, 0)
			frame := multidomainUDP(t, layers.LinkTypeRaw, 2000, "valid-prefix")
			f.packet(6, 0, 100, frame)
			f.packet(typ, 1, 101, frame)
			var got []PacketInfo
			err := RunOfflineSourceOrderStream(t.Context(), []string{multidomainPath(t, f.raw)}, "", CaptureOptions{}, func(_ context.Context, in <-chan PacketInfo) error {
				for p := range in {
					got = append(got, p)
				}
				return nil
			})
			require.ErrorContains(t, err, "interface")
			require.NotErrorIs(t, err, io.EOF)
			require.Len(t, got, 1)
			require.Equal(t, frame, got[0].Packet.Data())
			require.Zero(t, got[0].Provenance.Context.InterfaceID)
		})
	}
}

func TestOfflineMultiDomainInterfaceLimitResetsAtSectionBoundary(t *testing.T) {
	f := multidomainFixture{}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		f.section(order)
		for range maxOfflineNGInterfaces {
			f.intf(layers.LinkTypeRaw, 0, 0)
		}
		f.packet(6, maxOfflineNGInterfaces-1, 100, multidomainUDP(t, layers.LinkTypeRaw, 2000, "last-interface"))
	}
	c, err := cursorFromBytes(t, f.raw)
	require.NoError(t, err)
	for i := range 2 {
		p, err := c.Next(t.Context())
		require.NoError(t, err)
		require.EqualValues(t, i, p.Provenance.Context.SectionID)
		require.EqualValues(t, maxOfflineNGInterfaces-1, p.Provenance.Context.InterfaceID)
	}
	_, err = c.Next(t.Context())
	require.ErrorIs(t, err, io.EOF)
	// One more active descriptor in the same section must fail before a packet
	// can be admitted; opening a new section, above, releases that descriptor set.
	f = multidomainFixture{}
	f.section(binary.LittleEndian)
	for range maxOfflineNGInterfaces + 1 {
		f.intf(layers.LinkTypeRaw, 0, 0)
	}
	f.packet(6, 0, 100, multidomainUDP(t, layers.LinkTypeRaw, 2000, "refused"))
	c, err = cursorFromBytes(t, f.raw)
	if err == nil {
		_, err = c.Next(t.Context())
	}
	require.Error(t, err)
	require.NotErrorIs(t, err, io.EOF)
}

func TestOfflineMultiDomainIndexedBackingResolution(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "gzip"}[compressed], func(t *testing.T) {
			f := multidomainFixture{}
			f.section(binary.LittleEndian)
			f.intf(layers.LinkTypeEthernet, 6, 0)
			f.intf(layers.LinkTypeRaw, 9, -1)
			frames := [][]byte{multidomainUDP(t, layers.LinkTypeEthernet, 2000, "physical-first"), multidomainUDP(t, layers.LinkTypeRaw, 2000, "physical-second"), multidomainUDP(t, layers.LinkTypeRaw, 2000, "physical-third")}
			offsets := []int64{f.packet(6, 0, 300000007, frames[0]), f.packet(2, 1, 101000000009, frames[1])}
			f.section(binary.BigEndian)
			f.intf(layers.LinkTypeRaw, 0x8a, -2)
			offsets = append(offsets, f.packet(6, 0, 206848, frames[2])) // 202 binary seconds minus2.
			links := []layers.LinkType{layers.LinkTypeEthernet, layers.LinkTypeRaw, layers.LinkTypeRaw}
			stamps := []time.Time{time.Unix(300, 7000), time.Unix(100, 9), time.Unix(200, 0)}
			raw := f.raw
			if compressed {
				raw = gzipCaptureMembers(t, raw[:17], raw[17:])
			}
			path := multidomainPath(t, raw)
			storage := sortTestStorage(t, 2<<20)
			prepared, err := PrepareOfflineLocatorStream(t.Context(), offlineTestDevices(t, path), "", storage, nil)
			require.NoError(t, err)
			defer func() { require.NoError(t, prepared.Close()) }()
			require.Equal(t, "external", prepared.Ordering(), "backward physical time requires indexed ordering")
			seen := 0
			var retainedLocators []offline.Locator
			require.NoError(t, prepared.ReplayPackets(t.Context(), func(_ context.Context, p PacketInfo) error {
				ordinal := []int{1, 2, 0}[seen]
				require.EqualValues(t, ordinal, p.Provenance.PhysicalOrdinal)
				require.EqualValues(t, ordinal, p.SourceSequence)
				require.Equal(t, frames[ordinal], p.Packet.Data())
				require.Equal(t, links[ordinal], p.LinkType)
				require.Equal(t, links[ordinal], p.Provenance.OriginalLinkType)
				require.EqualValues(t, links[ordinal], p.Provenance.Context.LinkType)
				require.True(t, stamps[ordinal].Equal(p.Packet.Metadata().Timestamp))
				require.True(t, stamps[ordinal].Equal(p.Provenance.OriginalCapture.Timestamp))
				require.Equal(t, offsets[ordinal], p.Provenance.Locator.Offset)
				if ordinal == 2 {
					require.EqualValues(t, 1, p.Provenance.Context.SectionID)
					require.Zero(t, p.Provenance.Context.InterfaceID)
					require.Equal(t, offline.CaptureBigEndian, p.Provenance.Context.ByteOrder)
					require.EqualValues(t, 2, p.Provenance.Context.TimestampResolutionBase)
					require.EqualValues(t, 10, p.Provenance.Context.TimestampResolutionExponent)
					require.EqualValues(t, -2, p.Provenance.Context.TimestampOffset)
				} else {
					require.Zero(t, p.Provenance.Context.SectionID)
					require.EqualValues(t, ordinal, p.Provenance.Context.InterfaceID)
					require.Equal(t, offline.CaptureLittleEndian, p.Provenance.Context.ByteOrder)
				}
				retainedLocators = append(retainedLocators, p.Provenance.Locator)
				seen++
				return nil
			}))
			require.Equal(t, 3, seen, "priming the first native record must not omit it from the index")
			// Resolve independently after ReplayPackets releases its borrowed
			// batch lease; nested cache reservation inside its visitor can wait
			// on that same lease and is not the reader's ownership contract.
			for i, locator := range retainedLocators {
				lease, err := prepared.Backings().Read(t.Context(), locator)
				require.NoError(t, err)
				require.Equal(t, frames[[]int{1, 2, 0}[i]], lease.Bytes)
				require.NoError(t, lease.Close())
			}
			require.NoError(t, prepared.Close())
			require.Zero(t, storage.Resources().DiskBytes)
			require.Zero(t, storage.Resources().InFlightBytes)
		})
	}
}

// OfflineFragmentVLANFixture is shared with the external hunter/tap entry-point test.
func OfflineFragmentVLANFixture(t *testing.T, ipv6 bool, firstPayload, secondPayload []byte) []byte {
	t.Helper()
	first := udpFragmentFrames(t, ipv6, 2000, firstPayload)
	second := udpFragmentFrames(t, ipv6, 2000, secondPayload)
	fixture := multidomainFixture{}
	fixture.section(binary.LittleEndian)
	fixture.intf(layers.LinkTypeEthernet, 6, 0)
	add := func(seq uint32, vlan uint16, ip []byte) {
		frame := fragmentEthernet(t, ip, ipv6)
		fixture.packet(6, 0, uint64(seq), espCacheVLAN(t, frame.Data(), vlan))
	}
	add(1, 10, first[0])
	add(2, 20, second[1])
	add(3, 10, first[1])
	add(4, 20, second[0])
	return fixture.raw
}

// Interleave fragments with identical IP tuples and IDs on one file interface.
// A mixed datagram is syntactically valid, so assert the selected payload and
// completing physical ordinal as well as the number of emitted packets.
func TestOfflineFragmentVLANIsolation(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		t.Run(map[bool]string{false: "IPv4", true: "IPv6"}[ipv6], func(t *testing.T) {
			firstPayload := bytes.Repeat([]byte("a"), 64)
			secondPayload := bytes.Repeat([]byte("b"), 64)
			fixture := OfflineFragmentVLANFixture(t, ipv6, firstPayload, secondPayload)
			cursor, err := cursorFromBytes(t, fixture)
			require.NoError(t, err)
			for i, want := range [][]byte{firstPayload, secondPayload} {
				info, err := cursor.Next(t.Context())
				require.NoError(t, err)
				require.EqualValues(t, i+2, info.Provenance.PhysicalOrdinal)
				require.Equal(t, want, info.Packet.TransportLayer().LayerPayload())
				require.EqualValues(t, 10*(i+1), info.Packet.Layer(layers.LayerTypeDot1Q).(*layers.Dot1Q).VLANIdentifier)
			}
			_, err = cursor.Next(t.Context())
			require.ErrorIs(t, err, io.EOF)
		})
	}
}

func TestOfflineFragmentVLANSharesCapacityUntilSectionRetires(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, newSection := range []bool{false, true} {
			t.Run(map[bool]string{false: "IPv4", true: "IPv6"}[ipv6]+"/"+map[bool]string{false: "shared limit", true: "released section"}[newSection], func(t *testing.T) {
				frames := udpFragmentFrames(t, ipv6, 2000, bytes.Repeat([]byte("x"), 64))
				fixture := multidomainFixture{}
				section := func() { fixture.section(binary.LittleEndian); fixture.intf(layers.LinkTypeEthernet, 6, 0) }
				add := func(tick uint64, vlan uint16, part int) {
					fixture.packet(6, 0, tick, espCacheVLAN(t, fragmentEthernet(t, frames[part], ipv6).Data(), vlan))
				}
				section()
				add(1, 10, 0)
				if newSection {
					section()
				}
				add(2, 20, 0)
				add(3, 20, 1)
				options := CaptureOptions{ReassembleIPFragments: true, IPv4Defrag: IPv4DefragConfig{MaxDatagrams: 1}, IPv6Defrag: IPv6DefragConfig{MaxDatagrams: 1}}
				var got []PacketInfo
				err := RunOfflineSourceOrderStream(t.Context(), []string{multidomainPath(t, fixture.raw)}, "", options, func(_ context.Context, in <-chan PacketInfo) error {
					for info := range in {
						got = append(got, info)
					}
					return nil
				})
				if !newSection {
					require.ErrorContains(t, err, "capacity exhausted")
					require.Empty(t, got)
					return
				}
				require.NoError(t, err)
				require.Len(t, got, 1)
				require.EqualValues(t, 1, got[0].Provenance.Context.SectionID)
				require.EqualValues(t, 20, got[0].Packet.Layer(layers.LayerTypeDot1Q).(*layers.Dot1Q).VLANIdentifier)
			})
		}
	}
}

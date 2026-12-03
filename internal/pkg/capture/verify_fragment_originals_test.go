package capture

import (
	"bytes"
	"encoding/binary"
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func verificationReplay(t *testing.T, frames [][]byte, link layers.LinkType, missingLast bool) PacketInfo {
	t.Helper()
	f := multidomainFixture{}
	f.section(binary.BigEndian)
	f.intf(link, 9, 0)
	for i, frame := range frames {
		if missingLast && i == len(frames)-1 {
			f.packet(3, 0, 0, frame)
			continue
		}
		at := f.packet(6, 0, uint64(300-i)*1e9+uint64(i), frame)
		f.order.PutUint32(f.raw[at-4:at], uint32(len(frame)+i+1))
	}
	var infos []PacketInfo
	require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{multidomainPath(t, f.raw)}, "", CaptureOptions{ReassembleIPFragments: true, RetainFragmentOriginals: true}, sourceIntegrationCollect(&infos)))
	require.Len(t, infos, 1)
	return infos[0]
}

func verificationRecords(g *packetview.FragmentOriginals) []packetview.FragmentRecord {
	var result []packetview.FragmentRecord
	for i := 0; i < g.Len(); i++ {
		data, link, ci, o, known := g.Record(i)
		result = append(result, packetview.FragmentRecord{Data: bytes.Clone(data), LinkType: link, Capture: ci, PhysicalOrdinal: o, TimestampKnown: known})
	}
	return result
}

func TestVerifyFragmentOriginalsFromFiniteCapture(t *testing.T) {
	for name, ip6 := range map[string]bool{"IPv4": false, "IPv6": true} {
		for _, transport := range []string{"tcp", "udp"} {
			t.Run(name+"/"+transport, func(t *testing.T) {
				payload := bytes.Repeat([]byte{7}, 64)
				if transport == "tcp" {
					// Eight UDP header bytes precede this fixture payload.
					// Set byte 12 of the segment to a five-word TCP data offset.
					payload[4] = 0x50
				}
				frames := udpFragmentFrames(t, ip6, 5060, payload)
				for i, frame := range frames {
					if transport == "tcp" {
						if ip6 {
							frame[40] = byte(layers.IPProtocolTCP)
						} else {
							frame[9] = byte(layers.IPProtocolTCP)
						}
					}
					frames[i] = fragmentEthernet(t, frame, ip6).Data()
				}
				// The completing link header and capture time can differ from an
				// earlier record. Out-of-offset order and capture padding survive.
				frames[0][0]++
				frames[0] = append(frames[0], 0xee)
				for _, missing := range []bool{false, true} {
					info := verificationReplay(t, [][]byte{frames[1], frames[1], frames[0]}, layers.LinkTypeEthernet, missing)
					group := info.FragmentOriginalRecords()
					require.Equal(t, 2, group.Len())
					require.NoError(t, VerifyFragmentOriginals(group, info.Packet.Data(), info.Provenance))
					recipe, err := DeriveFragmentRecipe(group, info.Packet.Data(), info.Provenance)
					require.NoError(t, err)
					require.Nil(t, recipe)
					scope, udp, err := VerifyFiniteFragmentObservation(group, info.Packet.Data(), info.Provenance, nil)
					require.NoError(t, err)
					if transport == "udp" {
						require.NotNil(t, udp)
						require.Same(t, group, udp.FiniteOriginals())
						packets, ipBytes, payloadBytes := udp.Counts()
						require.EqualValues(t, 2, packets)
						expectedIP := 2*20 + 8 + len(payload)
						if ip6 {
							expectedIP = 2*(40+8) + 8 + len(payload)
						}
						require.EqualValues(t, expectedIP, ipBytes)
						require.EqualValues(t, len(payload), payloadBytes)
						_, _, known := udp.TimeRange()
						require.Equal(t, !missing, known)
					} else {
						require.Nil(t, udp)
					}
					require.NoError(t, err)
					require.Equal(t, observationscope.Scope{}, scope)
					require.Error(t, VerifyFragmentRecipe(group, info.Packet.Data(), info.Provenance, &packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN}}}))
				}
			})
		}
	}
}

func TestVerifyFragmentOriginalsRejectsUnboundEvidence(t *testing.T) {
	for name, ip6 := range map[string]bool{"IPv4": false, "IPv6": true} {
		t.Run(name, func(t *testing.T) {
			frames := udpFragmentFrames(t, ip6, 5060, bytes.Repeat([]byte{9}, 44))
			info := verificationReplay(t, [][]byte{frames[1], frames[0]}, layers.LinkTypeRaw, false)
			group := info.FragmentOriginalRecords()
			require.NoError(t, VerifyFragmentOriginals(group, info.Packet.Data(), info.Provenance))
			for _, tc := range []struct {
				name   string
				change func([]packetview.FragmentRecord) []packetview.FragmentRecord
			}{
				{"foreign IP ID", func(r []packetview.FragmentRecord) []packetview.FragmentRecord {
					if ip6 {
						r[0].Data[47]++
					} else {
						r[0].Data[5]++
					}
					return r
				}},
				{"foreign endpoint", func(r []packetview.FragmentRecord) []packetview.FragmentRecord {
					if ip6 {
						r[0].Data[10]++
					} else {
						r[0].Data[12]++
					}
					return r
				}},
				{"swapped group with matching lengths", func(r []packetview.FragmentRecord) []packetview.FragmentRecord {
					r[0].Data[len(r[0].Data)-1] ^= 1
					return r
				}},
				{"duplicate", func(r []packetview.FragmentRecord) []packetview.FragmentRecord {
					return []packetview.FragmentRecord{r[0], r[0], r[1]}
				}},
				{"early completion", func(r []packetview.FragmentRecord) []packetview.FragmentRecord { return append(r, r[1]) }},
				{"hole", func(r []packetview.FragmentRecord) []packetview.FragmentRecord { return r[1:] }},
				{"conflicting overlap", func(r []packetview.FragmentRecord) []packetview.FragmentRecord {
					if ip6 {
						binary.BigEndian.PutUint16(r[0].Data[42:], 16)
					} else {
						binary.BigEndian.PutUint16(r[0].Data[6:], 2)
					}
					return r
				}},
				{"missing leading capture time with nonzero timestamp", func(r []packetview.FragmentRecord) []packetview.FragmentRecord { r[0].TimestampKnown = false; return r }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					records := tc.change(verificationRecords(group))
					for i := range records {
						records[i].PhysicalOrdinal = uint64(i)
					}
					changed, err := packetview.NewFragmentOriginals(records)
					require.NoError(t, err)
					p := *info.Provenance
					last := records[len(records)-1]
					p.OriginalCapture, p.PhysicalOrdinal = last.Capture, last.PhysicalOrdinal
					require.Error(t, VerifyFragmentOriginals(changed, info.Packet.Data(), &p))
				})
			}
			for _, change := range []func(*offline.PacketProvenance){
				func(p *offline.PacketProvenance) { p.Derived = false },
				func(p *offline.PacketProvenance) { p.ViewRecipe = &packetview.Recipe{Version: 1} },
				func(p *offline.PacketProvenance) { p.PhysicalOrdinal++ },
				func(p *offline.PacketProvenance) { p.OriginalCapture.CaptureLength-- },
				func(p *offline.PacketProvenance) { p.OriginalCapture.Length++ },
				func(p *offline.PacketProvenance) {
					p.OriginalCapture.Timestamp = p.OriginalCapture.Timestamp.Add(time.Second)
				},
				func(p *offline.PacketProvenance) {
					p.EffectiveCapture.Timestamp = p.EffectiveCapture.Timestamp.Add(time.Second)
				},
				func(p *offline.PacketProvenance) { p.EffectiveCapture.Length-- },
				func(p *offline.PacketProvenance) { p.Context.TimestampMissing = true },
				func(p *offline.PacketProvenance) { p.Context.Snaplen = 1 },
				func(p *offline.PacketProvenance) { p.EffectiveLinkType = layers.LinkTypeNull },
			} {
				p := *info.Provenance
				change(&p)
				require.Error(t, VerifyFragmentOriginals(group, info.Packet.Data(), &p))
			}
		})
	}
}

func TestVerifyFragmentOriginalsRejectsCrossVLANAndNestedTunnel(t *testing.T) {
	inner := multidomainUDP(t, layers.LinkTypeEthernet, 5060, "inner")
	vxlan := append([]byte{8, 0, 0, 0, 0, 0, 9, 0}, inner...)
	parts := udpFragmentFrames(t, false, 4789, vxlan)
	tunneled := verificationReplay(t, parts, layers.LinkTypeRaw, false)
	require.Equal(t, inner, tunneled.Packet.Data())
	require.Error(t, VerifyFragmentOriginals(tunneled.FragmentOriginalRecords(), inner, tunneled.Provenance))

	parts = udpFragmentFrames(t, false, 5060, bytes.Repeat([]byte{1}, 48))
	for i, part := range parts {
		parts[i] = espCacheVLAN(t, fragmentEthernet(t, part, false).Data(), 8)
	}
	info := verificationReplay(t, parts, layers.LinkTypeEthernet, false)
	require.NoError(t, VerifyFragmentOriginals(info.FragmentOriginalRecords(), info.Packet.Data(), info.Provenance))
	r := verificationRecords(info.FragmentOriginalRecords())
	r[0].Data[15]++ // Change only the VLAN of an earlier offset.
	g, err := packetview.NewFragmentOriginals(r)
	require.NoError(t, err)
	require.Error(t, VerifyFragmentOriginals(g, info.Packet.Data(), info.Provenance))
}

func TestVerifyFragmentRecipeVXLANFromFiniteCapture(t *testing.T) {
	want := &packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN}}}
	for family, ip6 := range map[string]bool{"IPv4": false, "IPv6": true} {
		for _, link := range []layers.LinkType{layers.LinkTypeRaw, layers.LinkTypeEthernet} {
			t.Run(family+"/"+link.String(), func(t *testing.T) {
				inner := multidomainUDP(t, layers.LinkTypeEthernet, 5060, "inner message")
				if link == layers.LinkTypeEthernet {
					tcp := orderedTCPPacket(t, false, 1, "ack", "inner TCP message")
					inner = fragmentEthernet(t, tcp.Packet.Data(), false).Data()
				}
				inner = espCacheVLAN(t, inner, 102)
				parts := udpFragmentFrames(t, ip6, 4789, append([]byte{8, 0, 0, 0, 0, 2, 1, 0}, inner...))
				if link == layers.LinkTypeEthernet {
					for i, part := range parts {
						parts[i] = espCacheVLAN(t, fragmentEthernet(t, part, ip6).Data(), 101)
					}
				}
				info := verificationReplay(t, [][]byte{parts[1], parts[0]}, link, false)
				provenance := info.Provenance
				group := info.FragmentOriginalRecords()
				require.Equal(t, inner, info.Packet.Data())
				require.Equal(t, link, provenance.OriginalLinkType)
				require.Equal(t, layers.LinkTypeEthernet, provenance.EffectiveLinkType)
				recipe, err := DeriveFragmentRecipe(group, inner, provenance)
				require.NoError(t, err)
				require.Equal(t, want, recipe)
				require.NoError(t, VerifyFragmentRecipe(group, inner, provenance, recipe))
				scope, err := VerifyFragmentRecipeScope(group, inner, provenance, recipe)
				require.NoError(t, err)
				version := uint8(observationscope.IPv4)
				src, dst := "192.0.2.1:40000", "192.0.2.2:4789"
				if ip6 {
					version = observationscope.IPv6
					src, dst = "[2001:db8::1]:40000", "[2001:db8::2]:4789"
				}
				var path []observationscope.Layer
				if link == layers.LinkTypeEthernet {
					outerTag, err := observationscope.NewVLANLayer(0x8100, 101)
					require.NoError(t, err)
					path = append(path, outerTag)
				}
				tunnel, err := observationscope.NewVXLANLayer(netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst), 0x0201)
				require.NoError(t, err)
				innerTag, err := observationscope.NewVLANLayer(0x8100, 102)
				require.NoError(t, err)
				require.Equal(t, observationscope.Facts{IPVersion: version, EncapsulationKnown: true, Layers: append(path, tunnel, innerTag)}, scope.Facts())
				require.Error(t, VerifyFragmentOriginals(group, inner, provenance))
				for _, bad := range []*packetview.Recipe{
					{}, {Version: packetview.Version}, {Version: 2, Steps: want.Steps},
					{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN, Protocol: 17}}},
					{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.ESPNULL, Protocol: 17, InnerLength: 8}}},
					{Version: packetview.Version, Steps: []packetview.Step{want.Steps[0], want.Steps[0]}},
				} {
					require.Error(t, VerifyFragmentRecipe(group, inner, provenance, bad))
				}
				changed := bytes.Clone(inner)
				changed[0]++
				require.Error(t, VerifyFragmentRecipe(group, changed, provenance, want))
				wrong := *provenance
				wrong.EffectiveLinkType = layers.LinkTypeRaw
				require.Error(t, VerifyFragmentRecipe(group, inner, &wrong, want))
				wrong = *provenance
				wrong.EffectiveCapture.Length++
				require.Error(t, VerifyFragmentRecipe(group, inner, &wrong, want))
			})
		}
	}
}

func TestVerifyFragmentRecipeRejectsMalformedAndAdditionalViews(t *testing.T) {
	inner := multidomainUDP(t, layers.LinkTypeEthernet, 5060, "inner")
	outer := []byte{8, 0, 0, 0, 0, 2, 1, 0}
	innerESP := buildESPNullIPv6Packet(42, buildMinimalTCPHeader(5060, 5060, []byte("inner")), 6, 2, 12)
	tests := []struct {
		name   string
		change func([]byte) []byte
	}{
		{"reserved VXLAN bit", func(v []byte) []byte { v[0] |= 1; return v }},
		{"reserved VXLAN byte", func(v []byte) []byte { v[7] = 1; return v }},
		{"inner IPv4 zero length", func(v []byte) []byte { binary.BigEndian.PutUint16(v[8+14+2:], 0); return v }},
		{"inner UDP zero length", func(v []byte) []byte { binary.BigEndian.PutUint16(v[8+14+20+4:], 0); return v }},
		{"inner UDP ends early", func(v []byte) []byte { binary.BigEndian.PutUint16(v[8+14+20+4:], 8); return v }},
		{"inner IPv4 fragmented", func(v []byte) []byte { v[8+14+6] |= 0x20; return v }},
		{"nested VXLAN", func(v []byte) []byte { return append(v[:8], espCacheVXLAN(t, inner, 9, "198.51.100.1")...) }},
		{"inner ESP", func(v []byte) []byte { return append(v[:8], innerESP...) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.change(append(bytes.Clone(outer), inner...))
			parts := udpFragmentFrames(t, false, 4789, body)
			info := verificationReplay(t, parts, layers.LinkTypeRaw, false)
			_, err := DeriveFragmentRecipe(info.FragmentOriginalRecords(), info.Packet.Data(), info.Provenance)
			require.Error(t, err)
		})
	}
	// A UDP length shorter than the IP payload is clipped by gopacket. Even
	// when the clipped inner frame is otherwise complete, reject the extra
	// octet at the outer IP level.
	parts := udpFragmentFrames(t, false, 4789, append(append(bytes.Clone(outer), inner...), 0xff))
	binary.BigEndian.PutUint16(parts[0][20+4:], uint16(8+len(outer)+len(inner)))
	info := verificationReplay(t, parts, layers.LinkTypeRaw, false)
	require.Equal(t, inner, info.Packet.Data())
	_, err := DeriveFragmentRecipe(info.FragmentOriginalRecords(), inner, info.Provenance)
	require.Error(t, err)
}

func TestVerifyFragmentRecipeScopeBoundsWholeTunnelPath(t *testing.T) {
	frame := multidomainUDP(t, layers.LinkTypeEthernet, 5060, "inner")
	want := &packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN}}}
	// Each separately decoded Ethernet frame fits. The outer tag and the
	// tunnel also count against the bound on the complete physical path.
	for _, tagCount := range []int{observationscope.MaxEncapsulationLayers - 2, observationscope.MaxEncapsulationLayers - 1} {
		tags := make([]uint16, tagCount)
		inner := espCacheVLAN(t, frame, tags...)
		parts := udpFragmentFrames(t, false, 4789, append([]byte{8, 0, 0, 0, 0, 0, 7, 0}, inner...))
		for i, part := range parts {
			parts[i] = espCacheVLAN(t, fragmentEthernet(t, part, false).Data(), 101)
		}
		info := verificationReplay(t, parts, layers.LinkTypeEthernet, false)
		require.Equal(t, inner, info.Packet.Data())
		scope, err := VerifyFragmentRecipeScope(info.FragmentOriginalRecords(), inner, info.Provenance, want)
		if tagCount+2 > observationscope.MaxEncapsulationLayers {
			require.Error(t, err)
			require.Equal(t, observationscope.Scope{}, scope)
			_, err = DeriveFragmentRecipe(info.FragmentOriginalRecords(), inner, info.Provenance)
			require.Error(t, err)
		} else {
			require.NoError(t, err)
			path, known := scope.Encapsulation()
			require.True(t, known)
			require.Len(t, path, observationscope.MaxEncapsulationLayers)
		}
	}
}

func TestVerifyFragmentOriginalsAtomicIPv6AndBounds(t *testing.T) {
	parts := udpFragmentFrames(t, true, 5060, bytes.Repeat([]byte{3}, 40))
	const ipAndFragment = 48
	atomic := append(bytes.Clone(parts[0]), parts[1][ipAndFragment:]...)
	binary.BigEndian.PutUint16(atomic[4:], uint16(len(atomic)-40))
	binary.BigEndian.PutUint16(atomic[42:], 0)
	info := verificationReplay(t, [][]byte{atomic}, layers.LinkTypeRaw, false)
	group := info.FragmentOriginalRecords()
	require.Equal(t, 1, group.Len())
	require.NoError(t, VerifyFragmentOriginals(group, info.Packet.Data(), info.Provenance))
	records := verificationRecords(group)
	extra := records[0]
	extra.Data = parts[0]
	extra.Capture.CaptureLength, extra.Capture.Length = len(extra.Data), len(extra.Data)
	records[0].PhysicalOrdinal = 1
	group, err := packetview.NewFragmentOriginals(append([]packetview.FragmentRecord{extra}, records...))
	require.NoError(t, err)
	source := *info.Provenance
	source.PhysicalOrdinal = 1
	require.Error(t, VerifyFragmentOriginals(group, info.Packet.Data(), &source))

	excess := make([]packetview.FragmentRecord, IPv6MaximumFragmentListLen+1)
	for i := range excess {
		excess[i] = extra
		excess[i].PhysicalOrdinal = uint64(i)
	}
	group, err = packetview.NewFragmentOriginals(excess)
	require.NoError(t, err)
	require.ErrorContains(t, VerifyFragmentOriginals(group, info.Packet.Data(), info.Provenance), "group size")
}

func TestVerifyFragmentOriginalsAdmitsConsistentIPv4Overlap(t *testing.T) {
	frames := udpFragmentFrames(t, false, 5060, bytes.Repeat([]byte{4}, 64))
	overlap := append(bytes.Clone(frames[0]), frames[1][20:28]...)
	binary.BigEndian.PutUint16(overlap[2:], uint16(len(overlap)))
	info := verificationReplay(t, [][]byte{frames[0], overlap, frames[1]}, layers.LinkTypeRaw, false)
	group := info.FragmentOriginalRecords()
	require.Equal(t, 3, group.Len())
	require.NoError(t, VerifyFragmentOriginals(group, info.Packet.Data(), info.Provenance))
}

func TestVerifyFragmentCaptureFacts(t *testing.T) {
	c := offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, TimestampResolutionBase: 2, TimestampResolutionExponent: 10, TimestampOffset: -11}
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(-11, 976562), CaptureLength: 64, Length: 100}
	require.True(t, validFragmentCaptureInfo(ci, true, c)) // floor of one tick at 1/1024 s
	ci.Timestamp = ci.Timestamp.Add(time.Nanosecond)
	require.False(t, validFragmentCaptureInfo(ci, true, c))
	c.TimestampResolutionBase, c.TimestampResolutionExponent = 10, 19
	// At a subnanosecond resolution even whole seconds can exceed the
	// 64-bit tick counter. Check the last representable nanosecond.
	reader := checkedNGReader{resolution: 19, timestampOffset: c.TimestampOffset}
	last, err := reader.timestamp(math.MaxUint64)
	require.NoError(t, err)
	ci.Timestamp = last
	require.True(t, validFragmentCaptureInfo(ci, true, c))
	ci.Timestamp = last.Add(time.Nanosecond)
	require.False(t, validFragmentCaptureInfo(ci, true, c))
	ci.Timestamp = time.Time{}
	c.Snaplen = 64
	require.True(t, validFragmentCaptureInfo(ci, false, c))
	ci.CaptureLength--
	require.False(t, validFragmentCaptureInfo(ci, false, c))

	c.Format, c.TimestampResolutionExponent = offline.CaptureFormatPCAP, 6
	ci.Timestamp = time.Unix(math.MaxUint32, 123000)
	require.True(t, validFragmentCaptureInfo(ci, true, c))
	ci.Timestamp = ci.Timestamp.Add(time.Nanosecond)
	require.False(t, validFragmentCaptureInfo(ci, true, c))
}

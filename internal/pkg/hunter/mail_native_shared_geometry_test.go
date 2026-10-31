//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestMailNativeSharedDirectionAndSequenceGeometry(t *testing.T) {
	for _, serverFirst := range []bool{false, true} {
		for _, wrap := range []bool{false, true} {
			name := "client first"
			if serverFirst {
				name = "server first"
			}
			if wrap {
				name += "/sequence wrap"
			}
			t.Run(name, func(t *testing.T) {
				originals, shared := nativeSharedMailOriginals(t, []string{"selected-a", "selected-b", "selected-c"})
				if serverFirst {
					originals[0], originals[1] = originals[1], originals[0]
				}
				for i := range originals {
					info := &originals[i]
					info.SourceSequence = uint64(i)
					if !wrap {
						continue
					}
					eth := *info.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
					ip := *info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
					tcp := *info.Packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
					offsets := [2]uint32{^uint32(0) - 1040, ^uint32(0) - 9040}
					dir := 0
					if tcp.SrcPort == 25 {
						dir = 1
					}
					tcp.Seq += offsets[dir]
					tcp.Ack += offsets[1-dir]
					require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
					wire := gopacket.NewSerializeBuffer()
					require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(tcp.Payload)))
					packet := gopacket.NewPacket(wire.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
					*packet.Metadata() = *info.Packet.Metadata()
					info.Packet = packet
				}
				h := newNativeSharedMailHarness(t, []*management.Filter{{Id: "all", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected-*", Enabled: true}}, nil)
				h.feed(t, originals)
				seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
				for seq := range shared {
					require.NotNil(t, seen[seq], "native scoped role and wrap must preserve shared original %d", seq)
				}
			})
		}
	}
}

// Multiple MAIL commands in one captured original replace earlier incomplete
// envelopes. A later completed owner must not authorize those abandoned bytes.
func TestMailNativeOriginalSpanningThreeReplacementOwners(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ip, local bool
	}{{name: "email authority"}, {name: "independent IP", ip: true}, {name: "IP with mandatory local content", ip: true, local: true}} {
		t.Run(tc.name, func(t *testing.T) {
			originals, _ := nativeSharedMailOriginals(t, []string{"selected-a", "selected-b"})
			seq := [2]uint32{1000, 9000}
			for i := range originals {
				info := &originals[i]
				eth := *info.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
				ip := *info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
				tcp := *info.Packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
				payload := tcp.Payload
				if i == 3 {
					payload = append([]byte("MAIL FROM:<abandoned-one@example.test>\r\nMAIL FROM:<abandoned-two@example.test>\r\n"), payload...)
				}
				if i == 4 {
					payload = append([]byte("250 first replaced\r\n250 second replaced\r\n"), payload...)
				}
				dir := 0
				if tcp.SrcPort == 25 {
					dir = 1
				}
				tcp.Seq, tcp.Ack = seq[dir], seq[1-dir]
				require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
				wire := gopacket.NewSerializeBuffer()
				require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(payload)))
				packet := gopacket.NewPacket(wire.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
				*packet.Metadata() = *info.Packet.Metadata()
				packet.Metadata().CaptureLength = len(wire.Bytes())
				packet.Metadata().Length = len(wire.Bytes())
				info.Packet = packet
				seq[dir] += uint32(len(payload))
				if tcp.SYN || tcp.FIN {
					seq[dir]++
				}
			}
			rules := []*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected-*", Enabled: true}}
			if tc.ip {
				rules = append(rules, &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true})
			}
			var local *email.ContentFilter
			if tc.local {
				local = email.NewContentFilter(email.ContentFilterConfig{SubjectPatterns: []string{"selected-*"}})
			}
			h := newNativeSharedMailHarness(t, rules, local)
			h.feed(t, originals)
			seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
			if tc.ip && !tc.local {
				env := seen[3]
				require.NotNil(t, env)
				require.Equal(t, []string{"ip"}, env.DirectMatchedFilterIDs)
				require.Empty(t, env.InheritedMatchedFilterIDs)
				m := &data.PacketMetadata{}
				require.NoError(t, proto.Unmarshal(env.Metadata.Payload, m))
				require.Nil(t, m.Email)
			} else {
				require.NotContains(t, seen, uint64(3), "three-owner original cannot borrow the final envelope's content")
			}
			require.Contains(t, seen, uint64(7), "later standalone completed body retains its own valid owner")
		})
	}
}

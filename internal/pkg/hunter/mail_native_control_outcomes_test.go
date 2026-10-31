//go:build hunter || all

package hunter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type nativeMailControlPart struct {
	server bool
	text   string
}

func TestMailNativeControlOriginalsCannotBorrowLaterMessage(t *testing.T) {
	const command = "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n"
	const approval = "250 sender\r\n250 recipient\r\n354 continue\r\n"
	const body = "Subject: selected\r\n\r\nbody\r\n.\r\n"
	for _, tc := range []struct {
		name     string
		parts    []nativeMailControlPart
		selected []uint64
	}{
		{"coalesced RSET replacement", []nativeMailControlPart{{true, "220 ready\r\n"}, {false, "MAIL FROM:<abandoned@example.test>\r\nRCPT TO:<abandoned@example.test>\r\nRSET\r\n" + command}, {true, "250 old sender\r\n250 old recipient\r\n250-resetting\r\n250 reset\r\n" + approval}, {false, body}, {true, "250 accepted\r\n"}}, []uint64{5, 6}},
		{"rejected DATA replacement", []nativeMailControlPart{{true, "220 ready\r\n"}, {false, command}, {true, "250 sender\r\n250 recipient\r\n550 denied\r\n"}, {false, command}, {true, approval}, {false, body}, {true, "250 accepted\r\n"}}, []uint64{5, 6, 7, 8}},
		{"rejected STARTTLS", []nativeMailControlPart{{true, "220 ready\r\n"}, {false, "STARTTLS\r\n"}, {true, "454 TLS unavailable\r\n"}, {false, command}, {true, approval}, {false, body}, {true, "250 accepted\r\n"}}, []uint64{5, 6, 7, 8}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, selection := range []string{"email", "IP", "IP with local"} {
				t.Run(selection, func(t *testing.T) {
					originals := nativeMailControlOriginals(t, tc.parts)
					rules := []*management.Filter{nativeSharedSubjectRule("subject", "selected")}
					independent := selection == "IP"
					if selection != "email" {
						rules = append(rules, &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true})
					}
					var local *email.ContentFilter
					if selection == "IP with local" {
						local = email.NewContentFilter(email.ContentFilterConfig{SubjectPatterns: []string{"selected"}})
					}
					h := newNativeSharedMailHarness(t, rules, local)
					h.feed(t, originals)
					seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
					for i := range tc.parts {
						sequence := uint64(i + 2)
						selected := false
						for _, value := range tc.selected {
							selected = selected || sequence == value
						}
						if !selected && !independent {
							require.NotContains(t, seen, sequence, "control or abandoned owner cannot borrow the later subject")
							continue
						}
						env := seen[sequence]
						require.NotNil(t, env, "expected original %d", sequence)
						metadata := &data.PacketMetadata{}
						require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
						if !selected {
							require.Equal(t, []string{"ip"}, env.DirectMatchedFilterIDs)
							require.Empty(t, env.InheritedMatchedFilterIDs)
							require.Nil(t, metadata.Email)
						} else if !independent {
							require.NotNil(t, metadata.Email)
							require.Equal(t, "selected", metadata.Email.Subject)
							require.Equal(t, "sender@example.test", metadata.Email.MailFrom)
						}
					}
					require.Zero(t, h.processor.GetBufferStats().RetainedBytes)
				})
			}
		})
	}
}

// Keep real raw capture provenance while varying control framing and sequence
// lengths. The first two and last two originals are the native TCP lifecycle.
func nativeMailControlOriginals(t *testing.T, parts []nativeMailControlPart) []capture.PacketInfo {
	t.Helper()
	templates, _ := nativeSharedMailOriginals(t, []string{"template"})
	originals := append([]capture.PacketInfo(nil), templates[:2]...)
	for _, part := range parts {
		index := 3
		if part.server {
			index = 4
		}
		originals = append(originals, templates[index])
	}
	originals = append(originals, templates[len(templates)-2:]...)
	seq := [2]uint32{1000, 9000}
	for i := range originals {
		info := &originals[i]
		eth := *info.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
		ip := *info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		tcp := *info.Packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
		dir := 0
		if tcp.SrcPort == 25 {
			dir = 1
		}
		payload := ""
		if i >= 2 && i < len(originals)-2 {
			payload = parts[i-2].text
		}
		tcp.Seq, tcp.Ack = seq[dir], seq[1-dir]
		require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
		wire := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(payload)))
		packet := gopacket.NewPacket(wire.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
		*packet.Metadata() = *info.Packet.Metadata()
		packet.Metadata().Timestamp = templates[0].Packet.Metadata().Timestamp.Add(time.Duration(i) * time.Millisecond)
		packet.Metadata().CaptureLength, packet.Metadata().Length = len(wire.Bytes()), len(wire.Bytes())
		info.Packet, info.SourceSequence = packet, uint64(i)
		seq[dir] += uint32(len(payload))
		if tcp.SYN || tcp.FIN {
			seq[dir]++
		}
	}
	return originals
}

func TestMailNativeDataRetryPreservesEnvelope(t *testing.T) {
	for _, rejection := range []string{"450 busy\r\n", "503 bad sequence\r\n"} {
		t.Run(rejection[:3], func(t *testing.T) {
			originals := nativeMailControlOriginals(t, []nativeMailControlPart{
				{true, "220 ready\r\n"},
				{false, "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n"},
				{true, "250 sender\r\n250 recipient\r\n" + rejection},
				{false, "RCPT TO:<added@example.test>\r\nDATA\r\n"},
				{true, "250 added\r\n354-first line\r\n354 continue\r\n"},
				{false, "Subject: selected\r\n\r\nbody\r\n.\r\n"},
				{true, "250 accepted\r\n"},
			})
			for _, kind := range []management.FilterType{management.FilterType_FILTER_EMAIL_ADDRESS, management.FilterType_FILTER_EMAIL_SUBJECT} {
				t.Run(kind.String(), func(t *testing.T) {
					pattern := "sender@example.test"
					if kind == management.FilterType_FILTER_EMAIL_SUBJECT {
						pattern = "selected"
					}
					h := newNativeSharedMailHarness(t, []*management.Filter{{Id: "mail", Type: kind, Pattern: pattern, Enabled: true}}, nil)
					h.feed(t, originals)
					seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
					for sequence := uint64(3); sequence <= 8; sequence++ {
						env := seen[sequence]
						require.NotNil(t, env, "the retried DATA retains its original envelope and contributors: %d", sequence)
						metadata := &data.PacketMetadata{}
						require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
						require.NotNil(t, metadata.Email)
						require.Equal(t, "sender@example.test", metadata.Email.MailFrom)
						require.Equal(t, []string{"recipient@example.test", "added@example.test"}, metadata.Email.RcptTo)
						require.Equal(t, "selected", metadata.Email.Subject)
					}
					require.Len(t, seen, 6)
					require.Zero(t, h.processor.GetBufferStats().RetainedBytes)
				})
			}
		})
	}
}

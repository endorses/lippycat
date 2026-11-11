package eventanalysis

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	tlsparser "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/stretchr/testify/require"
)

func echOuterAndOpaqueInner(outer string) []byte {
	hello := testClientHello()
	extensionLength := len(hello) - 2
	var extensions []byte
	extension := func(kind uint16, body []byte) {
		extensions = binary.BigEndian.AppendUint16(extensions, kind)
		extensions = binary.BigEndian.AppendUint16(extensions, uint16(len(body)))
		extensions = append(extensions, body...)
	}
	sni := func(name string) []byte {
		body := binary.BigEndian.AppendUint16(nil, uint16(3+len(name)))
		body = append(body, 0)
		body = binary.BigEndian.AppendUint16(body, uint16(len(name)))
		return append(body, name...)
	}
	if outer != "" {
		extension(0, sni(outer))
	}
	opaque := sni("hidden.private.test")
	body := []byte{0, 0, 1, 0, 1, 7, 0, 0}
	body = binary.BigEndian.AppendUint16(body, uint16(len(opaque)))
	body = append(body, opaque...)
	extension(65037, body)
	binary.BigEndian.PutUint16(hello[extensionLength:], uint16(len(extensions)))
	hello = append(hello, extensions...)
	binary.BigEndian.PutUint16(hello[3:5], uint16(len(hello)-5))
	size := len(hello) - 9
	hello[6], hello[7], hello[8] = byte(size>>16), byte(size>>8), byte(size)
	return hello
}
func TestECHOpaqueInnerUnavailableAcrossNativeAndTransportedEvents(t *testing.T) {
	for _, captured := range []bool{false, true} {
		for _, outer := range []string{"", "cover.public.test"} {
			t.Run(outer+map[bool]string{false: "/local", true: "/transported"}[captured], func(t *testing.T) {
				r, dispatcher, sink := testRuntime(t, 16)
				t.Cleanup(r.Close)
				source := Source{NodeID: "ech-edge", CaptureSource: "ech-source"}
				base := time.Unix(100, 0)
				observe := func(info capture.PacketInfo) {
					if !captured {
						require.NoError(t, r.ObservePacket(source, info))
						return
					}
					metadata := protocolmeta.Enrich(info.Packet, nil, false)
					// A packet-local/remote hint cannot override native reassembled evidence,
					// supply a hidden name, or manufacture ClientHello counts on the bare SYN.
					metadata.Tls = &data.TLSMetadata{Sni: "hidden.private.test", HandshakeType: "ClientHello", ClientHelloObserved: true, EchOffered: false}
					raw := &data.CapturedPacket{Data: info.Packet.Data(), TimestampNs: info.Packet.Metadata().Timestamp.UnixNano(), LinkType: uint32(info.LinkType), Metadata: metadata}
					require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{raw}))
				}
				observe(tcpPacket(t, 40000, 443, 1000, true, nil, base))
				hello := echOuterAndOpaqueInner(outer)
				parsed := tlsparser.NewParser().ParsePayload(hello)
				require.NotNil(t, parsed)
				converted := protocolmeta.TLSToProto(parsed)
				require.True(t, converted.ClientHelloObserved)
				require.True(t, converted.EchOffered)
				require.Equal(t, outer, converted.Sni)
				packet := tcpPacket(t, 40000, 443, 1001, false, hello, base.Add(time.Second))
				observe(packet)
				observe(packet)
				r.EOF()
				require.NoError(t, dispatcher.Close(context.Background()))
				require.Equal(t, uint64(1), r.Stats().TLSClientHelloCount)
				require.Equal(t, uint64(1), r.Stats().TLSECHOfferedCount)
				count := 0
				for _, event := range sink.events {
					if e, ok := event.(events.TLSEvent); ok {
						count++
						require.Equal(t, outer, e.ServerName)
						require.NotEqual(t, "hidden.private.test", e.ServerName)
						require.Equal(t, uint64(1), e.ClientHelloCount)
						require.Equal(t, uint64(1), e.ECHOfferedCount)
					}
				}
				require.Equal(t, 1, count)
			})
		}
	}
}

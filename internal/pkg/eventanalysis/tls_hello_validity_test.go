package eventanalysis

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/stretchr/testify/require"
)

func tlsHelloLengths(record []byte) []byte {
	binary.BigEndian.PutUint16(record[3:5], uint16(len(record)-5))
	n := len(record) - 9
	record[6], record[7], record[8] = byte(n>>16), byte(n>>8), byte(n)
	return record
}

func TestTLSHelloValidityThroughSegmentedProducerInputs(t *testing.T) {
	base := testClientHello()
	noExtensions := tlsHelloLengths(append([]byte(nil), base[:len(base)-2]...))
	duplicate := append([]byte(nil), base...)
	binary.BigEndian.PutUint16(duplicate[len(duplicate)-2:], 8)
	duplicate = append(duplicate, 0xfa, 0xfa, 0, 0, 0xfa, 0xfa, 0, 0)
	tlsHelloLengths(duplicate)
	trailing := append([]byte(nil), base...)
	binary.BigEndian.PutUint16(trailing[len(trailing)-2:], 1)
	trailing = tlsHelloLengths(append(trailing, 0xff))
	badRecordVersion := append([]byte(nil), base...)
	badRecordVersion[2] = 255
	for _, captured := range []bool{false, true} {
		for _, tc := range []struct {
			name  string
			raw   []byte
			valid bool
		}{
			{"absent extensions", noExtensions, true}, {"empty extensions", base, true}, {"duplicate unknown extension", duplicate, false}, {"trailing extension header", trailing, false}, {"invalid record version", badRecordVersion, false},
		} {
			for split := 1; split < len(tc.raw); split++ {
				t.Run(fmt.Sprintf("captured=%t/%s/split=%d", captured, tc.name, split), func(t *testing.T) {
					runtime, dispatcher, sink := testRuntime(t, 16)
					defer runtime.Close()
					source := Source{NodeID: "hello-producer", CaptureSource: "fixture"}
					now := time.Unix(100, 0)
					observe := func(info capture.PacketInfo) {
						if captured {
							raw := &data.CapturedPacket{Data: info.Packet.Data(), TimestampNs: info.Packet.Metadata().Timestamp.UnixNano(), LinkType: uint32(info.LinkType), Metadata: protocolmeta.Enrich(info.Packet, nil, false)}
							require.NoError(t, runtime.ObserveCaptured(source, []*data.CapturedPacket{raw}))
						} else {
							require.NoError(t, runtime.ObservePacket(source, info))
						}
					}
					observe(tcpPacket(t, 40000, 443, 1000, true, nil, now))
					first := tcpPacket(t, 40000, 443, 1001, false, tc.raw[:split], now.Add(time.Second))
					observe(first)
					observe(first) // Same TCP bytes cannot count twice.
					require.Zero(t, runtime.Stats().TLSClientHelloCount)
					observe(tcpPacket(t, 40000, 443, 1001+uint32(split), false, tc.raw[split:], now.Add(2*time.Second)))
					runtime.EOF()
					require.NoError(t, dispatcher.Close(context.Background()))
					var hellos []events.TLSEvent
					for _, event := range sink.events {
						if e, ok := event.(events.TLSEvent); ok {
							hellos = append(hellos, e)
						}
					}
					if !tc.valid {
						require.Empty(t, hellos)
						require.Positive(t, runtime.Stats().Invalid)
						require.Zero(t, runtime.Stats().TLSClientHelloCount)
						return
					}
					require.Len(t, hellos, 1)
					require.NotEmpty(t, hellos[0].JA3)
					require.NotEmpty(t, hellos[0].JA4)
					require.EqualValues(t, 1, hellos[0].ClientHelloCount)
					require.EqualValues(t, 1, runtime.Stats().TLSClientHelloCount)
				})
			}
		}
	}
}

func TestRetryEventDoesNotEstablishSession(t *testing.T) {
	random, err := hex.DecodeString("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
	require.NoError(t, err)
	body := binary.BigEndian.AppendUint16(nil, 0x0303)
	body = append(body, random...)
	body = append(body, 0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4)
	raw := append([]byte{22, 3, 3, 0, 0, 2, 0, 0, 0}, body...)
	tlsHelloLengths(raw)
	runtime, dispatcher, sink := testRuntime(t, 16)
	defer runtime.Close()
	source := Source{NodeID: "retry-producer", CaptureSource: "fixture"}
	now := time.Unix(100, 0)
	require.NoError(t, runtime.ObservePacket(source, tcpPacket(t, 443, 40000, 1000, true, nil, now)))
	packet := tcpPacket(t, 443, 40000, 1001, false, raw, now.Add(time.Second))
	metadata := protocolmeta.Enrich(packet.Packet, nil, false)
	wire := metadata.Tls
	require.NotNil(t, wire)
	require.Equal(t, "HelloRetryRequest", wire.HandshakeType)
	require.EqualValues(t, 0x0303, wire.VersionRaw)
	require.Equal(t, "TLS 1.3", wire.Version)
	require.NoError(t, runtime.ObserveCaptured(source, []*data.CapturedPacket{{Data: packet.Packet.Data(), TimestampNs: packet.Packet.Metadata().Timestamp.UnixNano(), LinkType: uint32(packet.LinkType), Metadata: metadata}}))
	runtime.EOF()
	require.NoError(t, dispatcher.Close(context.Background()))
	var hellos []events.TLSEvent
	for _, observed := range sink.events {
		if event, ok := observed.(events.TLSEvent); ok {
			hellos = append(hellos, event)
		}
	}
	require.Len(t, hellos, 1)
	event := hellos[0]
	require.False(t, event.Established)
	require.NotEmpty(t, event.JA3S)
	require.Equal(t, "TLS 1.3", event.Version)
	// Even stale correlation metadata must not convert an explicit retry to success.
	require.False(t, MapTLS(events.Envelope{}, &data.TLSMetadata{HandshakeType: "HelloRetryRequest", IsServer: true, CorrelatedPeer: true}).Established)
}

func TestTLSInvalidRecordDoesNotResynchronizeIntoLaterHello(t *testing.T) {
	for _, invalid := range [][]byte{{22, 3, 3, 0x40, 1}, {22, 3, 255, 0, 0}, {19, 3, 3, 0, 0}} {
		t.Run(fmt.Sprintf("header=%x", invalid), func(t *testing.T) {
			runtime, dispatcher, sink := testRuntime(t, 16)
			defer runtime.Close()
			source := Source{NodeID: "record-producer", CaptureSource: "fixture"}
			now := time.Unix(100, 0)
			valid := testClientHello()
			require.NoError(t, runtime.ObservePacket(source, tcpPacket(t, 40000, 443, 1000, true, nil, now)))
			require.NoError(t, runtime.ObservePacket(source, tcpPacket(t, 40000, 443, 1001, false, valid, now.Add(time.Second))))
			tail := append(append([]byte(nil), invalid...), valid...)
			require.NoError(t, runtime.ObservePacket(source, tcpPacket(t, 40000, 443, 1001+uint32(len(valid)), false, tail, now.Add(2*time.Second))))
			runtime.EOF()
			require.NoError(t, dispatcher.Close(context.Background()))
			var count int
			for _, event := range sink.events {
				if _, ok := event.(events.TLSEvent); ok {
					count++
				}
			}
			require.Equal(t, 1, count, "bad framing must not invent a boundary for a later positive match")
			require.EqualValues(t, 1, runtime.Stats().TLSClientHelloCount)
			require.Positive(t, runtime.Stats().Invalid)
		})
	}
}

func TestTLSFramingFailurePreservesIndependentReverseHello(t *testing.T) {
	for name, invalid := range map[string][]byte{
		"invalid record":      {22, 3, 255, 0, 0},
		"oversized handshake": {22, 3, 3, 0, 4, 1, 0x10, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			runtime, dispatcher, sink := testRuntime(t, 16)
			defer runtime.Close()
			source := Source{NodeID: "direction-producer", CaptureSource: "fixture"}
			now := time.Unix(100, 0)
			observe := func(reverse bool, sequence uint32, flags string, payload []byte) {
				require.NoError(t, runtime.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", reverse, sequence, 0, flags, string(payload), now)))
			}
			observe(false, 1000, "S", nil)
			observe(true, 2000, "SA", nil)
			hello := testClientHello()
			observe(false, 1001, "A", hello)
			observe(false, 1001+uint32(len(hello)), "A", invalid)
			stream := onlyApplicationStream(t, runtime)
			require.True(t, stream.tlsFramingLost)
			require.False(t, stream.integrityFailed)
			require.Nil(t, stream.bufferStorage)
			require.Nil(t, stream.tlsFramer.Handshake)
			require.Nil(t, stream.tlsFramer.Headers)
			observe(false, 1001+uint32(len(hello)+len(invalid)), "A", hello)
			body := make([]byte, 38)
			body[0], body[1], body[35], body[36] = 3, 3, 0x13, 1
			server := tlsHelloLengths(append([]byte{22, 3, 3, 0, 0, 2, 0, 0, 0}, body...))
			observe(true, 2001, "A", server)
			runtime.EOF()
			require.NoError(t, dispatcher.Close(context.Background()))
			var hellos []events.TLSEvent
			for _, event := range sink.events {
				if event, ok := event.(events.TLSEvent); ok {
					hellos = append(hellos, event)
				}
			}
			require.Len(t, hellos, 2)
			require.NotEmpty(t, hellos[0].JA3)
			require.NotEmpty(t, hellos[1].JA3S)
			require.EqualValues(t, 1, runtime.Stats().TLSClientHelloCount, "later bytes in the failed direction stay unavailable")
		})
	}
}

func TestTLSOpaqueInterruptionPreservesCompletedAndReverseHellos(t *testing.T) {
	for _, kind := range []byte{21, 23, 24} {
		t.Run(fmt.Sprintf("type=%d", kind), func(t *testing.T) {
			runtime, dispatcher, sink := testRuntime(t, 16)
			defer runtime.Close()
			source := Source{NodeID: "interrupted-producer", CaptureSource: "fixture"}
			now := time.Unix(100, 0)
			observe := func(reverse bool, sequence uint32, flags string, payload []byte) {
				require.NoError(t, runtime.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", reverse, sequence, 0, flags, string(payload), now)))
			}
			observe(false, 1000, "S", nil)
			observe(true, 2000, "SA", nil)
			hello := testClientHello()
			observe(false, 1001, "A", hello)
			// Retain a second hello fragment, then interrupt its record sequence.
			header := append([]byte(nil), hello[:5]...)
			binary.BigEndian.PutUint16(header[3:5], 5)
			prefix := append(header, hello[5:10]...)
			sequence := uint32(1001 + len(hello))
			observe(false, sequence, "A", prefix)
			sequence += uint32(len(prefix))
			opaque := []byte{kind, 3, 3, 0, 1, 0}
			observe(false, sequence, "A", opaque)
			sequence += uint32(len(opaque))
			stream := onlyApplicationStream(t, runtime)
			require.True(t, stream.tlsFramingLost)
			require.False(t, stream.integrityFailed)
			require.Nil(t, stream.tlsFramer.Handshake)
			// Even a fresh positive boundary cannot revive the failed direction.
			observe(false, sequence, "A", hello)
			body := make([]byte, 38)
			body[0], body[1], body[35], body[36] = 3, 3, 0x13, 1
			server := tlsHelloLengths(append([]byte{22, 3, 3, 0, 0, 2, 0, 0, 0}, body...))
			observe(true, 2001, "A", server)
			runtime.EOF()
			require.NoError(t, dispatcher.Close(context.Background()))
			var hellos []events.TLSEvent
			for _, event := range sink.events {
				if event, ok := event.(events.TLSEvent); ok {
					hellos = append(hellos, event)
				}
			}
			require.Len(t, hellos, 2)
			require.NotEmpty(t, hellos[0].JA3)
			require.NotEmpty(t, hellos[1].JA3S)
			require.EqualValues(t, 1, runtime.Stats().TLSClientHelloCount)
			require.Positive(t, runtime.Stats().Invalid)
		})
	}
}

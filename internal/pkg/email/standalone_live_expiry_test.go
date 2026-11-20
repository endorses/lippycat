//go:build cli || all

package email

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/pcapsink"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type standaloneMailClock struct {
	mu      sync.Mutex
	now     time.Time
	started chan struct{}
	once    sync.Once
}

func (c *standaloneMailClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *standaloneMailClock) set(at time.Time) {
	c.mu.Lock()
	c.now = at
	c.mu.Unlock()
}
func (c *standaloneMailClock) NewTicker(time.Duration) pipeline.Ticker {
	c.once.Do(func() { close(c.started) })
	return standaloneMailTicker{make(chan time.Time)}
}

type standaloneMailTicker struct{ ch <-chan time.Time }

func (t standaloneMailTicker) C() <-chan time.Time { return t.ch }
func (standaloneMailTicker) Stop()                 {}

// This uses the same core envelope hook, multi-protocol factory and live engine
// as consumeEmailPass. The injected maintenance ticker never fires: acceptance
// must retire old parser state before the new packet can refresh or finish it.
func TestStandaloneMailLiveExpiryBeforeContinuation(t *testing.T) {
	for _, protocol := range []string{"SMTP", "POP3", "IMAP"} {
		for _, boundary := range []struct {
			name string
			idle time.Duration
			want int
		}{{"before", 10*time.Second - time.Nanosecond, 1}, {"exact", 10 * time.Second, 0}, {"after", 11 * time.Second, 0}} {
			t.Run(protocol+"/"+boundary.name, func(t *testing.T) {
				clock := &standaloneMailClock{now: time.Unix(10, 0), started: make(chan struct{})}
				handler := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 64)}
				// Match supported command policy: body capture is available for
				// SMTP/POP3; IMAP literal framing remains active without previews.
				factoryConfig := MultiProtocolFactoryConfig{
					Protocol: strings.ToLower(protocol), CaptureBody: protocol != "IMAP", MaxBodySize: 4096,
					SMTPPorts: map[uint16]bool{}, POP3Ports: map[uint16]bool{}, IMAPPorts: map[uint16]bool{},
				}
				switch protocol {
				case "SMTP":
					factoryConfig.SMTPPorts[25] = true
				case "POP3":
					factoryConfig.POP3Ports[110] = true
				case "IMAP":
					factoryConfig.IMAPPorts[143] = true
				}
				factory, err := NewMultiProtocolFactoryChecked(context.Background(), handler, factoryConfig)
				require.NoError(t, err)
				engine := pipeline.NewReassemblyEngine(factory, pipeline.ReassemblyConfig{Clock: clock, IdleTimeout: 10 * time.Second, FlushInterval: 30 * time.Second})
				ctx, cancel := context.WithCancel(context.Background())
				runDone := make(chan error, 1)
				go func() { runDone <- engine.Run(ctx) }()
				t.Cleanup(func() { cancel(); require.NoError(t, engine.Close()); require.NoError(t, <-runDone) })
				select {
				case <-clock.started:
				case <-time.After(time.Second):
					t.Fatal("live reassembly maintenance did not start")
				}
				path := filepath.Join(t.TempDir(), "originals.pcap")
				sink, err := pcapsink.New(path)
				require.NoError(t, err)
				previousSink := emailPacketSink
				emailPacketSink = sink
				t.Cleanup(func() { emailPacketSink = previousSink; require.NoError(t, sink.Close(context.Background())) })
				scope, err := observationscope.New(observationscope.Facts{NodeID: "standalone", ProducerSessionID: "live-pass", CaptureEpoch: "epoch", InterfaceName: "eth0"})
				require.NoError(t, err)
				port := layers.TCPPort(map[string]uint16{"SMTP": 25, "POP3": 110, "IMAP": 143}[protocol])
				sequence := [2]uint32{100, 900}
				var originals []capture.PacketInfo
				feed := func(server, syn, fin bool, text string) {
					t.Helper()
					index := 0
					if server {
						index = 1
					}
					info := standaloneMailPacket(t, scope, port, sequence[index], sequence[1-index], server, syn, fin, text, len(originals))
					originals = append(originals, info)
					require.False(t, processEmailEnvelope(captureadapter.FromPacketInfo(info, pipeline.SourceLiveCapture), engine))
					sequence[index] += uint32(len(text))
					if syn {
						sequence[index]++
					}
					if fin {
						sequence[index]++
					}
				}
				feed(false, true, false, "")
				feed(true, true, false, "")
				body := "Subject: pending-live\r\n\r\nretained body\r\n"
				prefix := "Subject: pending-live\r\n\r\nretained "
				switch protocol {
				case "SMTP":
					feed(false, false, false, "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n")
					feed(true, false, false, "250 sender\r\n250 recipient\r\n354 continue\r\n")
					feed(false, false, false, prefix)
				case "POP3":
					feed(false, false, false, "RETR 1\r\n")
					feed(true, false, false, "+OK message follows\r\n"+prefix)
				case "IMAP":
					feed(false, false, false, "a1 FETCH 1 BODY[]\r\n")
					feed(true, false, false, fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s", len(body), prefix))
				}
				require.Equal(t, 1, factory.ReaderStats().ActiveSessions)
				require.Positive(t, factory.ReaderStats().RetainedBytes)
				clock.set(clock.Now().Add(boundary.idle))
				if protocol == "SMTP" {
					feed(false, false, false, "body\r\n.\r\n")
				} else if protocol == "POP3" {
					feed(true, false, false, "body\r\n.\r\n")
				} else {
					feed(true, false, false, "body\r\n)\r\na1 OK done\r\n")
				}
				// Real two-sided capture EOF joins both directional readers before
				// the negative assertion; parser scheduling cannot hide completion.
				feed(false, false, true, "")
				feed(true, false, true, "")
				require.Eventually(t, func() bool { return factory.GetActiveGoroutines() == 0 }, time.Second, time.Millisecond)
				require.NoError(t, engine.Close())
				require.Zero(t, factory.ReaderStats().ActiveSessions)
				require.Zero(t, factory.ReaderStats().RetainedBytes)
				completed := 0
				for len(handler.messages) > 0 {
					message := <-handler.messages
					if message.metadata.Subject != "pending-live" {
						continue
					}
					if protocol == "SMTP" && message.metadata.Command == "DATA_COMPLETE" || protocol == "POP3" && message.line == "" && message.metadata.POP3Command == "RETR" || protocol == "IMAP" && message.line == body {
						completed++
					}
				}
				require.Equal(t, boundary.want, completed, "an idle continuation cannot complete the earlier captured message")
				require.NoError(t, sink.Close(context.Background()))
				file, err := os.Open(path)
				require.NoError(t, err)
				defer func() { require.NoError(t, file.Close()) }()
				reader, err := pcapgo.NewReader(file)
				require.NoError(t, err)
				for _, original := range originals {
					data, ci, err := reader.ReadPacketData()
					require.NoError(t, err)
					require.Equal(t, original.Packet.Data(), data)
					require.True(t, original.Packet.Metadata().Timestamp.Equal(ci.Timestamp))
					require.Equal(t, original.Packet.Metadata().CaptureLength, ci.CaptureLength)
					require.Equal(t, original.Packet.Metadata().Length, ci.Length)
				}
				_, _, err = reader.ReadPacketData()
				require.ErrorIs(t, err, io.EOF)
			})
		}
	}
}

func standaloneMailPacket(t *testing.T, scope observationscope.Scope, port layers.TCPPort, sequence, acknowledgment uint32, server, syn, fin bool, text string, ordinal int) capture.PacketInfo {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(10, 0, 0, 2)}
	tcp := &layers.TCP{SrcPort: 12345, DstPort: port, Seq: sequence, SYN: syn, FIN: fin, ACK: server || !syn, Window: 4096}
	if tcp.ACK {
		tcp.Ack = acknowledgment
	}
	if server {
		ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
		tcp.SrcPort, tcp.DstPort = tcp.DstPort, tcp.SrcPort
	}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload(text)))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	// Physical capture time is deliberately unrelated to the selected live
	// maintenance clock. Neither parser expiry nor raw output may rewrite it.
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(1500000000, int64(ordinal)), CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes()) + 5}
	return capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeRaw, Interface: "eth0", ObservationScope: scope}
}

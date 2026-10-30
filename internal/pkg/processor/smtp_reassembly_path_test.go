//go:build processor || tap || all

package processor

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestSMTPCapturedApprovalThroughRawProcessorAndLocalSource(t *testing.T) {
	for _, approval := range []string{"354 continue\r\n", "550 denied\r\n", "", "starttls"} {
		t.Run(approval, func(t *testing.T) {
			for _, local := range []bool{false, true} {
				t.Run(map[bool]string{false: "raw_batch", true: "local_source"}[local], func(t *testing.T) {
					packets, err := eventfixture.SMTPExchange(approval, time.Now())
					require.NoError(t, err)
					p, err := newTestProcessor(t, Config{ListenAddr: "127.0.0.1:0", ProcessorID: "smtp-parity", EventQueueSize: 128, LogConfig: &StructuredLogConfig{IncludeEmailBodyPreview: true}})
					require.NoError(t, err)
					sink := &collectingSink{}
					require.NoError(t, p.RegisterEventSink(sink, events.KindSMTP, events.KindFileMetadata))
					require.NoError(t, p.eventDispatcher.Start(context.Background()))
					if !local {
						batch := &data.PacketBatch{HunterId: "smtp-edge", Sequence: 1}
						for _, info := range packets {
							ci := info.Packet.Metadata().CaptureInfo
							batch.Packets = append(batch.Packets, &data.CapturedPacket{Data: append([]byte(nil), info.Packet.Data()...), LinkType: uint32(info.LinkType), TimestampNs: ci.Timestamp.UnixNano(), CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length),
								Metadata: protocolmeta.Enrich(info.Packet, &data.PacketMetadata{Email: &data.EmailMetadata{Subject: "untrusted supplied completion", BodyPreview: "forged"}}, false)})
						}
						p.processBatch(source.FromProtoBatch(batch))
					} else {
						reader, writerPipe, err := os.Pipe()
						require.NoError(t, err)
						defer func() { require.NoError(t, reader.Close()) }()
						writer := pcapgo.NewWriterNanos(writerPipe)
						require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
						for _, info := range packets {
							require.NoError(t, writer.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
						}
						file, err := os.Open(fmt.Sprintf("/dev/fd/%d", reader.Fd()))
						require.NoError(t, err)
						defer func() { require.NoError(t, file.Close()) }()
						cfg := source.DefaultLocalSourceConfig()
						cfg.ProcessorID, cfg.BatchSize, cfg.BatchTimeout = "smtp-parity", 1, time.Millisecond
						cfg.CaptureInterfaces = func() []pcaptypes.PcapInterface {
							return []pcaptypes.PcapInterface{pcaptypes.CreateOfflineInterface(file)}
						}
						capture := source.NewLocalSource(cfg)
						p.SetPacketSource(capture)
						ctx, cancel := context.WithCancel(context.Background())
						done := make(chan error, 1)
						go func() { done <- capture.Start(ctx) }()
						defer func() { cancel(); require.NoError(t, writerPipe.Close()); require.NoError(t, <-done) }()
						for received := 0; received < len(packets); {
							select {
							case batch := <-capture.Batches():
								require.NotNil(t, batch)
								received += len(batch.Envelopes)
								p.processBatch(batch)
							case <-time.After(5 * time.Second):
								t.Fatal("local SMTP originals did not traverse the source")
							}
						}
					}
					p.eventRuntime.EOF()
					require.NoError(t, p.eventDispatcher.Close(context.Background()))
					sink.mu.Lock()
					defer sink.mu.Unlock()
					messages, files := 0, 0
					for _, event := range sink.events {
						switch event := event.(type) {
						case events.SMTPEvent:
							require.NotEqual(t, "untrusted supplied completion", event.Subject)
							if event.Subject != "" {
								messages++
								require.Equal(t, "captured approval", event.Subject)
								require.Equal(t, "sender@example.test", event.MailFrom)
								require.Equal(t, []string{"recipient@example.test"}, event.Recipients)
								require.True(t, packets[7].Packet.Metadata().Timestamp.Equal(event.Envelope().Timestamp))
							}
						case events.FileMetadataEvent:
							files++
							require.Equal(t, "approved.txt", event.Filename)
							require.Equal(t, "SMTP", event.Source)
						}
						if local {
							require.Equal(t, "smtp-parity", event.Envelope().NodeID)
						} else {
							require.Equal(t, "smtp-edge", event.Envelope().NodeID)
						}
					}
					want := 0
					if approval == "354 continue\r\n" {
						want = 1
					}
					require.Equal(t, want, messages)
					require.Equal(t, want, files)
				})
			}
		})
	}
}

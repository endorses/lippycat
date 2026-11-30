//go:build all

package hunter

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func TestSMTPActualHunterEventsRequireCapturedApproval(t *testing.T) {
	for _, approval := range []string{"354 continue\r\n", "550 denied\r\n", "", "starttls"} {
		t.Run(approval, func(t *testing.T) {
			pair, certificate, key, roots := rawIntegrationCertificate(t)
			directory := t.TempDir()
			receiver, err := processor.New(processor.Config{ProcessorID: "smtp-receiver", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(t.TempDir(), "managed", "filters.yaml"), TLSEnabled: true, TLSClientAuth: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key,
				EventIngressProfile: "memory_only", EventQueueSize: 128, EventAllowSensitiveFields: true, GracefulShutdownTimeout: 100 * time.Millisecond,
				LogConfig: &processor.StructuredLogConfig{Enabled: true, Directory: directory, Format: "json", Streams: []string{"smtp"}, QueueSize: 128}})
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(context.Background())
			receiverDone := make(chan error, 1)
			go func() { receiverDone <- receiver.Start(ctx) }()
			stopReceiver := sync.OnceFunc(func() { cancel(); require.NoError(t, <-receiverDone) })
			t.Cleanup(stopReceiver)
			require.Eventually(t, func() bool { return receiver.ListenAddr() != "" }, 5*time.Second, time.Millisecond)
			conn, err := grpc.NewClient(receiver.ListenAddr(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, RootCAs: roots})))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, conn.Close()) })
			subctx, subcancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer subcancel()
			subscription, err := eventsv1.NewEventServiceClient(conn).SubscribeEvents(subctx, &eventsv1.EventSubscribeRequest{SubscriptionVersion: 1, EventKinds: []eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_SMTP, eventsv1.EventKind_EVENT_KIND_DNS}, IncludeSensitiveFields: true})
			require.NoError(t, err)
			_, err = subscription.Recv()
			require.NoError(t, err)
			policy := eventconfig.Default()
			policy.Inventory.Enabled = false
			elapsedNow := time.Now()
			h, err := New(Config{LiveObservationNow: func() time.Time { return elapsedNow }, CaptureInterfaces: emptyPathCaptureInterfaces(t), HunterID: "smtp-edge", ProcessorAddr: receiver.ListenAddr(), ForwardMode: "events", EventAnalysis: &policy, EventDeliveryProfile: "memory_only", EventSpoolDir: t.TempDir(), BufferSize: 128, BatchSize: 16, BatchTimeout: time.Millisecond,
				TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, NoFilterPolicy: "allow", Failover: failover.Config{AttemptTimeout: time.Second, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond}})
			require.NoError(t, err)
			require.NoError(t, h.captureManager.PrepareBuffer())
			hctx, hcancel := context.WithCancel(context.Background())
			hunterDone := make(chan error, 1)
			go func() { hunterDone <- h.Start(hctx) }()
			stopHunter := sync.OnceFunc(func() { hcancel(); require.NoError(t, <-hunterDone); require.NoError(t, h.Close()) })
			t.Cleanup(stopHunter)
			require.Eventually(t, func() bool { return h.statsCollector.ToProto(0).GetProcessorSelection().GetState() == "connected" }, 5*time.Second, time.Millisecond)
			packets, err := eventfixture.SMTPExchange(approval, time.Now())
			require.NoError(t, err)
			var completion time.Time
			for _, packet := range packets {
				if tcp := packet.Packet.TransportLayer().(*layers.TCP); string(tcp.Payload) == ".\r\n" {
					completion = packet.Packet.Metadata().Timestamp
					// Different flow between the captured DATA and its terminator.
					// Local elapsed time is unchanged despite the NIC time jump.
					skew, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 47000, 47001, []byte("clock"), completion.Add(24*time.Hour))
					require.NoError(t, err)
					require.True(t, h.captureManager.GetPacketBuffer().Send(eventFixtureInActiveCapture(t, h, skew)))
				}
				require.True(t, h.captureManager.GetPacketBuffer().Send(eventFixtureInActiveCapture(t, h, packet)))
			}
			// A later DNS observation is a production queue barrier, so negative
			// SMTP assertions do not depend on an arbitrary quiet-period sleep.
			buffer := gopacket.NewSerializeBuffer()
			require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, &layers.DNS{ID: 990, Questions: []layers.DNSQuestion{{Name: []byte("smtp-barrier.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}))
			barrier, err := eventfixture.NetworkDatagram("192.0.2.10", "192.0.2.53", 44000, 53, buffer.Bytes(), time.Now().Add(time.Second))
			require.NoError(t, err)
			require.True(t, h.captureManager.GetPacketBuffer().Send(eventFixtureInActiveCapture(t, h, barrier)))
			messages := 0
			barrierSeen := false
			for !barrierSeen {
				message, err := subscription.Recv()
				require.NoError(t, err)
				for _, wire := range message.GetBatch().Events {
					event, omitted, err := protoadapter.FromProto(wire)
					require.NoError(t, err)
					require.Nil(t, omitted)
					require.True(t, events.HasValidDeliveryIdentity(event.Envelope()))
					require.Equal(t, "smtp-edge", event.Envelope().NodeID)
					switch event := event.(type) {
					case events.SMTPEvent:
						if event.Subject != "" {
							messages++
							require.Equal(t, "captured approval", event.Subject)
							require.True(t, completion.Equal(event.Envelope().Timestamp))
						}
					case events.DNSEvent:
						barrierSeen = barrierSeen || event.Query == "smtp-barrier.test"
					}
				}
			}
			want := 0
			if approval == "354 continue\r\n" {
				want = 1
			}
			require.Equal(t, want, messages)
			require.Zero(t, receiver.GetStats().TotalPacketsReceived, "event ingress cannot reparse transported SMTP")
			subcancel()
			stopHunter()
			stopReceiver()
			raw, err := os.ReadFile(filepath.Join(directory, "smtp.log"))
			require.NoError(t, err)
			logged := 0
			for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
				if line == "" {
					continue
				}
				var row map[string]any
				require.NoError(t, json.Unmarshal([]byte(line), &row))
				if subject, ok := row["subject"].(string); ok && subject != "" {
					logged++
					require.Equal(t, "captured approval", subject)
				}
			}
			require.Equal(t, want, logged)
		})
	}
}

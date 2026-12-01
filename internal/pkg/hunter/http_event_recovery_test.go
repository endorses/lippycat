//go:build hunter || all

package hunter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestCompletedHTTPAndSMTPEventRevisionPreservesPriorCustody(t *testing.T) {
	for _, protocol := range []string{"http", "smtp"} {
		t.Run(protocol, func(t *testing.T) {
			config := Config{HunterID: "http-edge", ProcessorAddr: "processor:55555", ForwardMode: "events", HTTPEvents: httpEventConfigFixture()}
			if protocol == "smtp" {
				config = smtpEventHunterConfig()
			}
			config.EventSpoolDir, config.EventDeliveryProfile = t.TempDir(), "reliable"
			config.OfflineFiles = []string{completedEventRecoveryPCAP(t)}
			h, err := New(eventFixtureConfig(t, config))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, h.Close()) })

			const session = "30313233343536373839616263646566"
			want := h.eventSessionPolicy(session)
			previous := want
			var encoded []byte
			if protocol == "http" {
				encoded, err = json.Marshal(struct {
					HTTP                       *HTTPEventConfig
					NoFilterPolicy, CaptureBPF string
				}{h.config.HTTPEvents, h.config.NoFilterPolicy, h.config.BPFFilter})
			} else {
				encoded, err = json.Marshal(struct {
					SMTP                       *SMTPEventConfig
					NoFilterPolicy, CaptureBPF string
				}{h.config.SMTPEvents, h.config.NoFilterPolicy, h.config.BPFFilter})
			}
			require.NoError(t, err)
			base := eventconfig.ReplayActivityRevision + ":" + eventconfig.Default().Fingerprint()
			revision := protocol + "-completed-selection-v1"
			digest := sha256.Sum256(append([]byte(base+"\x00"+revision+"\x00"), encoded...))
			previous.AnalysisFingerprint = revision + ":" + hex.EncodeToString(digest[:])
			require.NotEqual(t, previous.AnalysisFingerprint, want.AnalysisFingerprint)

			spoolConfig := eventFixtureSpoolConfig(t, eventspool.Config{Directory: config.EventSpoolDir})
			spool, err := eventspool.Open(spoolConfig)
			require.NoError(t, err)
			require.NoError(t, spool.BindSessionPolicy(previous))
			env := events.Envelope{Timestamp: time.Unix(1, 0), NodeID: config.HunterID, ProducerSessionID: session, EventSequence: 1, EventID: events.DeliveryEventID(config.HunterID, session, 1), UID: "uid", Flow: events.FlowTuple{Protocol: 6, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.2"), SourcePort: 42000, DestinationPort: 18080}, CaptureScope: events.CaptureScopeFiltered}
			var event events.Event
			if protocol == "http" {
				message := events.NewHTTPEvent(env)
				message.Method, message.URI = "GET", "/retained"
				event = message
			} else {
				env.Flow.DestinationPort = 2525
				message := events.NewSMTPEvent(env)
				message.Subject = "retained"
				event = message
			}
			batch, err := protoadapter.ToProtoBatch(config.HunterID, session, 1, []events.Event{event}, nil, 1)
			require.NoError(t, err)
			result, err := spool.Enqueue(batch)
			require.NoError(t, err)
			require.True(t, result.Stored)
			saved := spool.Batches()[0]
			require.NoError(t, spool.Close())

			h.ctx = t.Context()
			require.ErrorContains(t, h.initializeEventForwarding(), "pending records use policy")
			reopened, err := eventspool.Open(spoolConfig)
			require.NoError(t, err)
			defer func() { require.NoError(t, reopened.Close()) }()
			require.True(t, proto.Equal(saved, reopened.Batches()[0]))
			got, ok := reopened.SessionPolicy()
			require.True(t, ok)
			require.Equal(t, previous, got)
			require.NoError(t, reopened.BindSessionPolicy(previous))
			require.NoError(t, reopened.Ack(config.HunterID, session, 1))
			current := h.eventSessionPolicy("404142434445464748496a6b6c6d6e6f")
			require.NoError(t, reopened.BindSessionPolicy(current))
		})
	}
}

func TestHTTPEventRecoveryBindsCompletedSelectionProfile(t *testing.T) {
	for _, drained := range []bool{false, true} {
		for _, change := range []string{"unchanged", "local method", "ports", "preview", "sessions", "aggregate bytes", "empty policy", "capture restriction"} {
			t.Run(change+map[bool]string{false: " pending", true: " drained"}[drained], func(t *testing.T) {
				const node = "http-edge"
				const session = "30313233343536373839616263646566"
				config := Config{HunterID: node, ProcessorAddr: "processor:55555", ForwardMode: "events", HTTPEvents: httpEventConfigFixture(), EventDeliveryProfile: "reliable", EventSpoolDir: t.TempDir()}
				old, err := New(eventFixtureConfig(t, config))
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, old.Close()) })
				policy := old.eventSessionPolicy(session)
				spool, err := eventspool.Open(eventFixtureSpoolConfig(t, eventspool.Config{Directory: config.EventSpoolDir}))
				require.NoError(t, err)
				require.NoError(t, spool.BindSessionPolicy(eventFixturePolicy(t, policy)))
				e := events.NewHTTPEvent(events.Envelope{Timestamp: time.Unix(1, 0), NodeID: node, ProducerSessionID: session, EventSequence: 1, EventID: events.DeliveryEventID(node, session, 1), UID: "uid", Flow: events.FlowTuple{Protocol: 6, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.2"), SourcePort: 42000, DestinationPort: 18080}, CaptureScope: events.CaptureScopeFiltered})
				e.Method, e.URI = "GET", "/retained"
				batch, err := protoadapter.ToProtoBatch(node, session, 1, []events.Event{e}, nil, 1)
				require.NoError(t, err)
				result, err := spool.Enqueue(batch)
				require.NoError(t, err)
				require.True(t, result.Stored)
				saved := spool.Batches()[0]
				if drained {
					require.NoError(t, spool.Ack(node, session, 1))
				}
				require.NoError(t, spool.Close())
				nextConfig := config
				nextConfig.HTTPEvents = httpEventConfigFixture()
				switch change {
				case "local method":
					nextConfig.HTTPEvents.Content.Methods = []string{"POST"}
				case "ports":
					nextConfig.HTTPEvents.Ports = []uint16{28080}
				case "preview":
					nextConfig.HTTPEvents.MaxBodySize++
				case "sessions":
					nextConfig.HTTPEvents.MaxSessions++
				case "aggregate bytes":
					nextConfig.HTTPEvents.MaxRetainedBytes *= 2
				case "empty policy":
					nextConfig.NoFilterPolicy = "allow"
				case "capture restriction":
					nextConfig.BPFFilter = "tcp port 18080"
				}
				next, err := New(eventFixtureConfig(t, nextConfig))
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, next.Close()) })
				next.ctx = context.Background()
				err = next.initializeEventForwarding()
				if change != "unchanged" && !drained {
					require.ErrorContains(t, err, "pending records use policy")
					reopened, err := eventspool.Open(eventFixtureSpoolConfig(t, eventspool.Config{Directory: config.EventSpoolDir}))
					require.NoError(t, err)
					defer func() { require.NoError(t, reopened.Close()) }()
					require.True(t, proto.Equal(saved, reopened.Batches()[0]), "mismatched startup cannot rewrite accepted historical events")
					got, ok := reopened.SessionPolicy()
					require.True(t, ok)
					require.Equal(t, policy, got)
					return
				}
				require.NoError(t, err)
				defer func() {
					next.eventRuntime.Close()
					require.NoError(t, next.eventDispatcher.Close(context.Background()))
					require.NoError(t, next.eventSpool.Close())
				}()
				_, gotSession, _, _, err := next.eventSpool.RecoveryState()
				require.NoError(t, err)
				if change == "unchanged" {
					require.Equal(t, session, gotSession)
				} else {
					require.NotEqual(t, session, gotSession)
				}
			})
		}
	}
}

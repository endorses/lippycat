//go:build all

package hunter

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

// The barriers sit at real native completed-message callbacks. The real parser,
// its queues and its EOF/Close joins remain owned by the default hunter run.
type shutdownNativeSelection struct {
	*Hunter
	once             sync.Once
	entered, release chan struct{}
}

func (p *shutdownNativeSelection) hold() {
	p.once.Do(func() { close(p.entered); <-p.release })
}
func (p *shutdownNativeSelection) SelectDNSMessage(snapshot dnscapture.PacketSelectionSnapshot, message dnscapture.PacketMessage, limit int) (dnscapture.PacketMessageProof, error) {
	p.hold()
	return p.Hunter.SelectDNSMessage(snapshot, message, limit)
}
func (p *shutdownNativeSelection) SelectMailOriginalOwners(snapshot email.MailSelectionSnapshot, owners []email.MailOwnerSelection, limit int) (email.MailSelectedContribution, error) {
	for _, owner := range owners {
		if owner.Metadata != nil && owner.Metadata.Subject == "selected-shutdown" {
			p.hold()
			break
		}
	}
	return p.Hunter.SelectMailOriginalOwners(snapshot, owners, limit)
}

func shutdownNativePCAP(t *testing.T, path string, originals []capture.PacketInfo) {
	t.Helper()
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for _, original := range originals {
		require.NoError(t, writer.WritePacket(original.Packet.Metadata().CaptureInfo, original.Packet.Data()))
	}
	require.NoError(t, file.Close())
}

func TestConfiguredShutdownJoinsBlockedNativeCallbacksBeforeStoreRelease(t *testing.T) {
	for _, protocol := range []string{"dns", "smtp", "pop3", "imap"} {
		for _, late := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/after-total=%t", protocol, late), func(t *testing.T) {
				filter := dnsNativeRule("dns", "selected.test")
				if protocol != "dns" {
					filter = nativeSharedSubjectRule("mail", "selected-shutdown")
				}
				f := newFiniteHunterFixture(t, false, false, filter)
				require.NoError(t, f.hunter.Close())
				catalogProtocol := protocol
				if protocol != "dns" {
					catalogProtocol = "email"
				}
				f.config.SupportedFilterTypes = protocolcatalog.MustLookup(catalogProtocol).SupportedFilterTypes
				var originals []capture.PacketInfo
				if protocol == "dns" {
					frame := nativeDNSFrame(t, "selected.test")
					originals = nativeDNSOriginals(t, frame[:5], frame[5:])
				} else if protocol == "smtp" {
					originals, _ = nativeSharedMailOriginals(t, []string{"selected-shutdown"})
				} else {
					message := "Subject: selected-shutdown\r\n\r\nbody\r\n"
					parts := []pop3NativePart{{syn: true}, {server: true, syn: true}}
					port := uint16(110)
					if protocol == "pop3" {
						parts = append(parts, pop3NativePart{server: true, text: "+OK ready\r\n"}, pop3NativePart{text: "RETR 1\r\n"}, pop3NativePart{server: true, text: "+OK message\r\n" + message + ".\r\n"})
					} else {
						port = 143
						parts = append(parts, pop3NativePart{server: true, text: "* OK ready\r\n"}, pop3NativePart{text: "a1 FETCH 1 BODY[]\r\n"}, pop3NativePart{server: true, text: fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s)\r\na1 OK done\r\n", len(message), message)})
					}
					parts = append(parts, pop3NativePart{fin: true}, pop3NativePart{server: true, fin: true})
					originals = pop3NativeOriginals(t, parts, port)
				}
				shutdownNativePCAP(t, f.config.OfflineFiles[0], originals)
				clock := manualclock.New()
				request, cancel := context.WithCancel(t.Context())
				defer cancel()
				entered, release, prepared, cleaned := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
				unblock := sync.OnceFunc(func() { close(release) })
				defer unblock()
				var nativeClosed atomic.Bool
				var factories atomic.Int32
				var owner *Hunter
				var retained func() uint64
				result := make(chan error, 1)
				go func() {
					result <- runConfigured(request, f.config, Preparation{Setup: func(ctx, _ context.Context, h *Hunter) (func() error, error) {
						owner = h
						f.hunter = h
						f.heartbeat.settled = h.finiteCaptureCompleted.Load
						err := h.ConfigureCaptureProtocolPass(ctx, func(lifetime context.Context, h *Hunter) (CaptureProtocolPass, error) {
							factories.Add(1)
							provider := &shutdownNativeSelection{Hunter: h, entered: entered, release: release}
							if protocol == "dns" {
								processor, err := dnscapture.NewPacketProcessor(lifetime, provider, dnscapture.PacketProcessorConfig{MaxBytes: 64 << 20, MaxSessions: 100, Ports: []uint16{53}, MaxAge: time.Minute, ObservationClock: observationclock.NewReplay()})
								if err != nil {
									return CaptureProtocolPass{}, err
								}
								retained = func() uint64 { return processor.Stats().RetainedBytes }
								return CaptureProtocolPass{Processor: processor, Close: func() error { processor.Close(); nativeClosed.Store(true); return nil }}, nil
							}
							constructor := email.NewEmailPacketProcessorChecked
							if protocol == "pop3" {
								constructor = email.NewPOP3PacketProcessorChecked
							}
							if protocol == "imap" {
								constructor = email.NewIMAPPacketProcessorChecked
							}
							processor, err := constructor(lifetime, provider, nil, email.SMTPStreamFactoryConfig{CaptureBody: true})
							if err != nil {
								return CaptureProtocolPass{}, err
							}
							retained = func() uint64 { return processor.GetBufferStats().RetainedBytes }
							return CaptureProtocolPass{Processor: processor, Close: func() error { processor.Close(); nativeClosed.Store(true); return nil }}, nil
						})
						close(prepared)
						return func() error {
							defer close(cleaned)
							if !nativeClosed.Load() {
								return fmt.Errorf("preparation cleanup preceded native callback join")
							}
							return nil
						}, err
					}}, clock)
				}()
				shutdownTestWait(t, prepared)
				t.Cleanup(func() { cancel(); unblock(); shutdownTestWait(t, owner.RunDone()) })
				shutdownTestWait(t, entered)
				beforeStop := owner.packetSpool.Status()
				identity := beforeStop.Identity
				var installed []string
				for _, rule := range owner.filterManager.GetFilters() {
					installed = append(installed, rule.Id)
				}
				require.Contains(t, installed, filter.Id, "native callback uses the actual command's completed-message selector")
				require.NotEmpty(t, identity.CaptureEpoch)
				cancel()
				shutdownTestWait(t, owner.shutdown.Load().coordinator.StopRequested())
				shutdownTestTimers(t, clock)
				clock.Advance(5*time.Second - time.Nanosecond)
				require.NoError(t, owner.ctx.Err())
				require.Equal(t, identity, owner.packetSpool.Status().Identity)
				require.ErrorIs(t, owner.Close(), ErrHunterRunning)
				spoolConfig, err := f.config.Packets.SpoolConfig("edge")
				require.NoError(t, err)
				configuredStoreLocked(t, spoolConfig)
				if late {
					clock.Advance(time.Nanosecond)
					shutdownTestWait(t, owner.ctx.Done())
					clock.Advance(5 * time.Second)
					configuredDeadlineResult(t, result)
					configuredStoreLocked(t, spoolConfig)
					require.False(t, nativeClosed.Load())
					select {
					case <-cleaned:
						t.Fatal("deadline released preparation resources under native callback")
					default:
					}
					select {
					case <-owner.RunDone():
						t.Fatal("deadline claimed native join")
					default:
					}
					unblock()
				} else {
					unblock()
					err := finiteHunterResult(t, result)
					require.NoError(t, err)
				}
				shutdownTestWait(t, owner.RunDone())
				shutdownTestWait(t, cleaned)
				require.NoError(t, owner.Close())
				require.True(t, nativeClosed.Load())
				require.Zero(t, retained(), "native reservations must retire before persistent resources")
				require.EqualValues(t, 1, factories.Load(), "stop cannot construct another native pass")
				require.EqualValues(t, 1, f.registrations.Load())
				spool, err := packetspool.Open(spoolConfig)
				require.NoError(t, err)
				defer func() { require.NoError(t, spool.Close()) }()
				snapshot := spool.Status()
				require.Equal(t, identity, snapshot.Identity)
				clock.Advance(time.Hour)
				require.Equal(t, snapshot, spool.Status(), "joined owners cannot mutate reopened custody")
				if !late {
					require.NotZero(t, snapshot.LastSequence)
					require.Equal(t, snapshot.LastSequence, snapshot.AckedSequence)
					require.Zero(t, snapshot.PendingRecords)
					require.False(t, owner.shutdown.Load().coordinator.DrainExpired())
				} else {
					require.True(t, owner.shutdown.Load().coordinator.TotalExpired())
					require.Equal(t, beforeStop.LastSequence, snapshot.LastSequence, "late native completion cannot publish after total expiry")
				}
			})
		}
	}
}

var _ dnscapture.PacketSelectionProvider = (*shutdownNativeSelection)(nil)
var _ email.MailGroupedSelectionProvider = (*shutdownNativeSelection)(nil)

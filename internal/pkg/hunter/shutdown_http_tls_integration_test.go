//go:build all

package hunter

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/stretchr/testify/require"
)

// Only the real native completed-message provider call is held. All snapshots,
// proof construction, publication guards and forwarding still use Hunter.
type shutdownHTTPSelection struct {
	*Hunter
	once             sync.Once
	entered, release chan struct{}
}

func (p *shutdownHTTPSelection) SelectHTTPOriginalOwners(snapshot httpcapture.HTTPSelectionSnapshot, owners []httpcapture.HTTPOwnerSelection, limit int) (httpcapture.HTTPSelectedContribution, error) {
	for _, owner := range owners {
		if owner.Metadata != nil && owner.Metadata.Host == "selected.test" {
			p.once.Do(func() { close(p.entered); <-p.release })
			break
		}
	}
	return p.Hunter.SelectHTTPOriginalOwners(snapshot, owners, limit)
}

type shutdownTLSSelection struct {
	*Hunter
	once             sync.Once
	entered, release chan struct{}
}

func (p *shutdownTLSSelection) SelectTLSMessage(snapshot tlscapture.PacketSelectionSnapshot, message tlscapture.PacketMessage, limit int) (tlscapture.PacketMessageProof, error) {
	if message.Metadata != nil && message.Metadata.SNI == "selected.test" {
		p.once.Do(func() { close(p.entered); <-p.release })
	}
	return p.Hunter.SelectTLSMessage(snapshot, message, limit)
}

func TestConfiguredShutdownJoinsBlockedHTTPAndTLSBeforeStoreRelease(t *testing.T) {
	for _, protocol := range []string{"http", "tls"} {
		for _, late := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/after-total=%t", protocol, late), func(t *testing.T) {
				rule := nativeTLSRule("selected", "selected.test")
				if protocol == "http" {
					rule = &management.Filter{Id: "selected", Enabled: true, Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "selected.test"}
				}
				f := newFiniteHunterFixture(t, false, false, rule)
				require.NoError(t, f.hunter.Close())
				f.config.SupportedFilterTypes = protocolcatalog.MustLookup(protocol).SupportedFilterTypes
				var originals []capture.PacketInfo
				if protocol == "tls" {
					hello := selectorECHHello("selected.test")
					originals = nativeTLSOriginals(t, hello[:len(hello)/2], hello[len(hello)/2:])
				} else {
					first := "GET /shutdown HTTP/1.1\r\nHo"
					originals = []capture.PacketInfo{httpIngressOriginal(t, 100, first), httpIngressOriginal(t, 100+uint32(len(first)), "st: selected.test\r\n\r\n")}
					for _, original := range originals {
						// This PCAP contains complete wire records, unlike the separate
						// truncation-provenance exercise in httpIngressOriginal.
						original.Packet.Metadata().Length = original.Packet.Metadata().CaptureLength
					}
				}
				shutdownNativePCAP(t, f.config.OfflineFiles[0], originals)
				clock := manualclock.New()
				request, cancel := context.WithCancel(t.Context())
				defer cancel()
				entered, release, prepared, cleaned := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
				unblock := sync.OnceFunc(func() { close(release) })
				defer unblock()
				var factories atomic.Int32
				var owner *Hunter
				var retained func() uint64
				if protocol == "http" {
					// This is the concrete HTTP constructor path used by the command,
					// not a processor wrapper or an alternate run implementation.
					f.config.HTTPPacketProcessorFactory = func(ctx context.Context, h *Hunter) (*httpcapture.HTTPPacketProcessor, error) {
						factories.Add(1)
						stream := httpcapture.DefaultHTTPStreamFactoryConfig()
						stream.MaxHeaderBytes, stream.MaxGoroutines = 1024, 4
						framing, err := httpcapture.HunterFramingReservation(stream)
						if err != nil {
							return nil, err
						}
						provider := &shutdownHTTPSelection{Hunter: h, entered: entered, release: release}
						processor, err := httpcapture.NewHTTPPacketProcessor(ctx, provider, nil, httpcapture.HTTPHunterProcessorConfig{
							Stream: stream, FramingBytes: framing,
							Buffer: httpcapture.HunterBufferConfig{MaxBytes: 64 << 20, MaxPackets: 32, MaxSessions: 4, MaxContentBytes: 16 << 20, MaxBodySize: 64 << 10},
						})
						if err == nil {
							retained = func() uint64 { return processor.GetBufferStats().RetainedBytes }
						}
						return processor, err
					}
				}
				result := make(chan error, 1)
				go func() {
					result <- runConfigured(request, f.config, Preparation{Setup: func(ctx, _ context.Context, h *Hunter) (func() error, error) {
						owner, f.hunter = h, h
						f.heartbeat.settled = h.finiteCaptureCompleted.Load
						var err error
						if protocol == "tls" {
							err = h.ConfigureCaptureProtocolPass(ctx, func(lifetime context.Context, h *Hunter) (CaptureProtocolPass, error) {
								factories.Add(1)
								provider := &shutdownTLSSelection{Hunter: h, entered: entered, release: release}
								processor, err := tlscapture.NewPacketProcessor(lifetime, provider, tlscapture.PacketProcessorConfig{MaxBytes: 64 << 20, MaxSessions: 4, MaxApplicationBytes: 1 << 20, Ports: []uint16{18443}, MaxAge: time.Minute, ObservationClock: observationclock.NewReplay()})
								if err != nil {
									return CaptureProtocolPass{}, err
								}
								retained = func() uint64 { return processor.Stats().RetainedBytes }
								return CaptureProtocolPass{Processor: processor, Close: func() error { processor.Close(); return nil }}, nil
							})
						}
						close(prepared)
						return func() error {
							defer close(cleaned)
							if retained != nil && retained() != 0 {
								return fmt.Errorf("preparation cleanup preceded native reservations release")
							}
							return nil
						}, err
					}}, clock)
				}()
				shutdownTestWait(t, prepared)
				t.Cleanup(func() { cancel(); unblock(); shutdownTestWait(t, owner.RunDone()) })
				shutdownTestWait(t, entered)
				var installed []string
				for _, filter := range owner.filterManager.GetFilters() {
					installed = append(installed, filter.Id)
				}
				require.Contains(t, installed, rule.Id, "completed-message callback uses the installed managed selector")
				beforeStop := owner.packetSpool.Status()
				identity := beforeStop.Identity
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
					require.NoError(t, finiteHunterResult(t, result))
				}
				shutdownTestWait(t, owner.RunDone())
				shutdownTestWait(t, cleaned)
				require.NoError(t, owner.Close())
				require.Zero(t, retained())
				require.EqualValues(t, 1, factories.Load())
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

var _ httpcapture.HTTPGroupedSelectionProvider = (*shutdownHTTPSelection)(nil)
var _ tlscapture.PacketSelectionProvider = (*shutdownTLSSelection)(nil)

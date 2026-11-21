//go:build all

package hunter

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/failover"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/stretchr/testify/require"
)

func rawDestinationStartupConfig(t *testing.T, intent destinationaccess.Intent, maxAge time.Duration) (Config, net.Listener, packetspool.Identity) {
	t.Helper()
	_, certificate, key, _ := rawIntegrationCertificate(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	})
	delivery := packetforwarding.Config{DeliveryProfile: "reliable", AckScope: "receiver", DestinationID: "receiver", TrustedCert: certificate, Spool: packetforwarding.SpoolConfig{Directory: filepath.Join(t.TempDir(), "origin"), Protection: "private", MaxBytes: 1 << 20, MaxRecords: 16, MaxAge: maxAge}}
	spoolConfig, err := delivery.SpoolConfig("edge")
	require.NoError(t, err)
	require.NoError(t, packetspool.Initialize(spoolConfig))
	spool, err := packetspool.Open(spoolConfig)
	require.NoError(t, err)
	packet := offlineRawPacket(t, 1)
	_, err = spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: packet.Packet.Data(), TimestampNs: packet.Packet.Metadata().Timestamp.UnixNano(), LinkType: uint32(packet.LinkType)}}})
	require.NoError(t, err)
	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	identity := spool.Identity()
	require.NoError(t, spool.Close())
	return Config{HunterID: "edge", Processors: []failover.Endpoint{{Address: listener.Addr().String()}}, Failover: failover.Config{AttemptTimeout: 200 * time.Millisecond, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond}, BufferSize: 16, BatchSize: 1, BatchTimeout: 10 * time.Millisecond, TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, NoFilterPolicy: "allow", Packets: delivery, PacketDestinationAccess: intent, SupportedFilterTypes: []string{"bpf", "ip_address"}}, listener, identity
}

func startRawDestinationProcessor(t *testing.T, config Config) {
	t.Helper()
	store := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "receiver"), DestinationID: "receiver", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 4096, MaxSessions: 4, MaxRecords: 16, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(store))
	p, err := processor.New(processor.Config{ProcessorID: "receiver", ListenAddr: config.Processors[0].Address, FilterFile: filepath.Join(t.TempDir(), "filters", "filters.yaml"), TLSEnabled: true, TLSClientAuth: true, TLSCAFile: config.TLSCAFile, TLSCertFile: config.TLSCertFile, TLSKeyFile: config.TLSKeyFile, PacketCustody: processor.PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: "receiver", SigningCertificate: config.TLSCertFile, SigningKey: config.TLSKeyFile}})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Error("processor did not join")
		}
	})
}

func TestRawDestinationStartupRequiresFreshGrantBeforeNativeCapture(t *testing.T) {
	for _, test := range []struct {
		name    string
		intent  destinationaccess.Intent
		enabled bool
	}{
		{"explicit enabled", destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}, true},
		{"omitted", destinationaccess.Intent{}, false},
		{"explicit blocked", destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			maxAge := time.Hour
			if !test.enabled {
				maxAge = 100 * time.Millisecond
			}
			config, listener, identity := rawDestinationStartupConfig(t, test.intent, maxAge)
			var factories, starts, captures, closes atomic.Int32
			var matcherInstalled atomic.Bool
			provider := emptyPathCaptureInterfaces(t)
			config.CaptureInterfaces = func() []pcaptypes.PcapInterface { captures.Add(1); return provider() }
			h, err := New(config)
			require.NoError(t, err)
			require.Equal(t, identity, h.packetSpool.Identity())
			require.NoError(t, h.filterManager.SetInitialFilters(nil))
			require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(_ context.Context, got *Hunter) (CaptureProtocolPass, error) {
				factories.Add(1)
				p := &protocolPassTestProcessor{}
				return CaptureProtocolPass{Processor: p, Start: func() { matcherInstalled.Store(p.filter == got.applicationFilter && p.filter != nil); starts.Add(1) }, Close: func() error { closes.Add(1); return nil }}, nil
			}))
			require.Zero(t, factories.Load(), "saved block must defer construction itself")
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- h.Start(ctx) }()
			joined := false
			t.Cleanup(func() {
				cancel()
				if !joined {
					select {
					case err := <-done:
						joined = true
						require.NoError(t, err)
					case <-time.After(5 * time.Second):
						t.Error("blocked hunter did not join")
					}
				}
				require.NoError(t, h.Close())
				if t.Failed() {
					t.Logf("startup catalog=%v concrete catalog=%v factories=%d starts=%d matcher=%t", h.packetStartupFilterTypes, h.config.SupportedFilterTypes, factories.Load(), starts.Load(), matcherInstalled.Load())
				}
			})
			attempted := make(chan net.Conn, 1)
			go func() {
				conn, err := listener.Accept()
				if err == nil {
					attempted <- conn
				}
			}()
			select {
			case conn := <-attempted:
				require.NoError(t, conn.Close())
			case <-time.After(5 * time.Second):
				t.Fatal("hunter did not attempt its processor before the no-grant barrier")
			}
			require.Zero(t, factories.Load())
			require.Zero(t, starts.Load())
			require.Zero(t, captures.Load())
			require.Nil(t, h.reliablePacketProducer())
			require.False(t, h.packetProductionPrepared.Load())
			if !test.enabled {
				require.Eventually(t, func() bool {
					state := h.packetSpool.Status()
					return state.PendingRecords == 0 && state.DroppedRecords == 1
				}, 5*time.Second, 5*time.Millisecond, "blocked custody must expire without an accepting processor or producer")
			}
			require.NoError(t, listener.Close())
			startRawDestinationProcessor(t, config)
			require.Eventually(t, func() bool {
				control := h.finalControl.Load()
				if control == nil {
					return false
				}
				manager, ok := control.control.(*connection.Manager)
				return ok && manager.Status().State == "connected"
			}, 10*time.Second, 5*time.Millisecond, "actual mTLS registration and fresh raw authentication must complete")
			// Connection readiness and native factory/provider invocation precede
			// delivery. Wait for the real verified receipt: enabled sends the saved
			// record, while blocked modes send its already-recorded expiry loss.
			require.Eventually(t, func() bool {
				state := h.packetSpool.Status()
				return state.AckedSequence == 1 && state.PendingRecords == 0 && state.PendingLosses == 0
			}, 10*time.Second, 5*time.Millisecond, "the retained tail must settle through actual signed receiver custody before successful shutdown")
			if test.enabled {
				require.Eventually(t, func() bool {
					return h.packetProductionPrepared.Load() && captures.Load() > 0 && h.captureManager.ActiveCaptureEpoch() != ""
				}, 5*time.Second, 5*time.Millisecond)
				// This provider is an actual empty file: join its successful EOF,
				// rather than treating factory/provider invocation as source readiness.
				completion := h.captureManager.Completion()
				require.NotNil(t, completion)
				readyCtx, readyCancel := context.WithTimeout(t.Context(), 5*time.Second)
				t.Cleanup(readyCancel)
				require.NoError(t, completion.Wait(readyCtx))
				require.False(t, h.captureManager.CaptureActive())
				require.EqualValues(t, 1, factories.Load())
				require.EqualValues(t, 1, starts.Load())
				require.True(t, matcherInstalled.Load())
				require.Equal(t, []string{"bpf", "ip_address"}, h.config.SupportedFilterTypes)
				require.NotNil(t, h.reliablePacketProducer())
				require.Equal(t, destinationaccess.Enabled, h.packetSpool.Status().DestinationAccess.Mode)
			} else {
				require.Zero(t, factories.Load())
				require.Zero(t, starts.Load())
				require.Zero(t, captures.Load())
				require.Nil(t, h.reliablePacketProducer())
				require.False(t, h.packetProductionPrepared.Load())
				require.Equal(t, destinationaccess.Blocked, h.packetSpool.Status().DestinationAccess.Mode)
			}
			settled := h.packetSpool.Status()
			require.Equal(t, identity, settled.Identity)
			require.EqualValues(t, 1, settled.LastSequence)
			if test.enabled {
				require.Zero(t, settled.DroppedRecords, "the saved record reached custody rather than expiring into a loss")
			} else {
				require.EqualValues(t, 1, settled.DroppedRecords)
			}
			cancel()
			select {
			case err := <-done:
				joined = true
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("hunter did not join after cancellation")
			}
			if test.enabled {
				require.EqualValues(t, 1, closes.Load())
			} else {
				require.Zero(t, closes.Load())
			}
		})
	}
}

func TestRawDestinationStartupDefersTypedHTTPConstructorWhileBlocked(t *testing.T) {
	config, _, _ := rawDestinationStartupConfig(t, destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}, time.Hour)
	var calls atomic.Int32
	stream := httpcapture.DefaultHTTPStreamFactoryConfig()
	stream.MaxHeaderBytes = 1024
	framing, err := httpcapture.HunterFramingReservation(stream)
	require.NoError(t, err)
	config.SupportedFilterTypes = []string{"bpf", "ip_address", "http_host", "http_path"}
	config.HTTPPacketProcessorFactory = func(ctx context.Context, h *Hunter) (*httpcapture.HTTPPacketProcessor, error) {
		calls.Add(1)
		return httpcapture.NewHTTPPacketProcessor(ctx, h, nil, httpcapture.HTTPHunterProcessorConfig{Stream: stream, FramingBytes: framing, Buffer: httpcapture.HunterBufferConfig{MaxBytes: 16 << 20, MaxPackets: 16, MaxSessions: 2, MaxContentBytes: 16 << 20, MaxBodySize: 65536}})
	}
	h, err := New(config)
	require.NoError(t, err)
	require.Zero(t, calls.Load(), "typed constructor may start native owners, so a saved block must defer it")
	require.Nil(t, h.ownedHTTPProcessor)
	require.Nil(t, h.packetProcessor)
	require.Equal(t, destinationaccess.Blocked, h.packetSpool.Status().DestinationAccess.Mode)
	require.NoError(t, h.Close())
	require.Zero(t, calls.Load())
}

type rawStartupNarrowProcessor struct{ protocolPassTestProcessor }

func (*rawStartupNarrowProcessor) SupportedCaptureFilterTypes() []string { return []string{"bpf"} }

func TestRawDestinationStartupRejectsAuthenticatedNativeCatalogMismatch(t *testing.T) {
	config, listener, identity := rawDestinationStartupConfig(t, destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}, time.Hour)
	var factories, starts, captures, closes atomic.Int32
	provider := emptyPathCaptureInterfaces(t)
	config.CaptureInterfaces = func() []pcaptypes.PcapInterface { captures.Add(1); return provider() }
	h, err := New(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	require.NoError(t, h.filterManager.SetInitialFilters(nil))
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(context.Context, *Hunter) (CaptureProtocolPass, error) {
		factories.Add(1)
		return CaptureProtocolPass{Processor: &rawStartupNarrowProcessor{}, Start: func() { starts.Add(1) }, Close: func() error { closes.Add(1); return nil }}, nil
	}))
	require.Zero(t, factories.Load())
	require.NoError(t, listener.Close())
	startRawDestinationProcessor(t, config)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.Start(ctx) }()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "deferred native capture capabilities differ from the registered catalog")
		require.ErrorIs(t, err, h.terminalError(), "typed shutdown outcome retains the original catalog rejection")
	case <-time.After(10 * time.Second):
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("hunter did not join after failed catalog setup")
		}
		t.Fatal("authenticated native catalog mismatch did not stop hunter")
	}
	require.EqualValues(t, 1, factories.Load())
	require.EqualValues(t, 1, starts.Load())
	require.EqualValues(t, 1, closes.Load())
	require.Zero(t, captures.Load())
	require.Nil(t, h.reliablePacketProducer())
	require.False(t, h.packetProductionPrepared.Load())
	require.Equal(t, identity, h.packetSpool.Identity())
	require.EqualValues(t, 1, h.packetSpool.Status().LastSequence, "failed local setup must not allocate new raw custody")
}

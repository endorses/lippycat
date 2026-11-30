//go:build hunter || all

package hunt

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type captureFinishForwarder struct {
	mu         sync.Mutex
	ids        []string
	interfaces []string
	entered    chan struct{}
	release    chan struct{}
	once       sync.Once
}

func (f *captureFinishForwarder) ForwardPacketWithMetadata(_ gopacket.Packet, metadata *data.PacketMetadata, iface string, _ layers.LinkType) error {
	if f.entered != nil {
		f.once.Do(func() { close(f.entered) })
		<-f.release
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ids = append(f.ids, metadata.GetSip().GetCallId())
	f.interfaces = append(f.interfaces, iface)
	return nil
}
func (f *captureFinishForwarder) snapshot() ([]string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ids...), append([]string(nil), f.interfaces...)
}

func testCaptureOwner(t *testing.T, parent context.Context, forwarder voip.PacketForwarder) *hunterVoIPCaptureOwner {
	t.Helper()
	cfg := *voip.DefaultConfig()
	cfg.ObservationClock = observationclock.NewLive(nil)
	if source, ok := forwarder.(interface{ IsOfflineCapture() bool }); ok && source.IsOfflineCapture() {
		cfg.ObservationClock = observationclock.NewReplay()
	}
	tracker := voip.NewCallTrackerWithConfig(&cfg)
	t.Cleanup(tracker.Shutdown)
	buffers := voip.NewBufferManagerWithObservationClock(time.Minute, 20, cfg.ObservationClock)
	t.Cleanup(buffers.Close)
	owner := newHunterVoIPCaptureOwner(parent, tracker, forwarder, buffers, cfg)
	t.Cleanup(func() { require.NoError(t, owner.Close()) })
	owner.SetApplicationFilter(&admissionMatch{selected: true})
	owner.start()
	return owner
}
func captureOwnerMessage(id string) []byte {
	return []byte(fmt.Sprintf("INVITE sip:b@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: %s\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n", id))
}

func TestHunterVoIPLiveTCPExpiresSplitInviteOnRunClock(t *testing.T) {
	idle := pipeline.DefaultReassemblyConfig().IdleTimeout
	for _, tc := range []struct {
		name string
		idle time.Duration
		want []string
	}{{"before", idle - time.Nanosecond, []string{"split-invite"}}, {"at deadline", idle, nil}} {
		t.Run(tc.name, func(t *testing.T) {
			base := time.Unix(1000, 0)
			var elapsed atomic.Int64
			h := liveProtocolPassHunter(t, func() time.Time { return base.Add(time.Duration(elapsed.Load())) })
			cfg := voip.WithSIPRetention(*voip.DefaultConfig())
			cfg.ObservationClock = h.CaptureProtocolClock()
			tracker := voip.NewCallTrackerWithConfig(&cfg)
			t.Cleanup(tracker.Shutdown)
			buffer := voip.NewBufferManagerWithObservationClock(time.Minute, 20, cfg.ObservationClock)
			t.Cleanup(buffer.Close)
			forwarder := &captureFinishForwarder{}
			owner := newHunterVoIPCaptureOwner(t.Context(), tracker, forwarder, buffer, cfg)
			t.Cleanup(func() { require.NoError(t, owner.Close()) })
			owner.SetApplicationFilter(&admissionMatch{selected: true})
			owner.start()
			message := captureOwnerMessage("split-invite")
			// Neither side contains a Call-ID header on its own.
			split := bytes.Index(message, []byte("Call-ID:")) + len("Call-")
			prefix, suffix := message[:split], message[split:]
			first := retirementTCPPacket(t, 100, prefix)
			first.Packet.Metadata().Timestamp = base.Add(24 * time.Hour)
			owner.ProcessPacket(first)
			elapsed.Store(int64(tc.idle))
			second := retirementTCPPacket(t, 100+uint32(len(prefix)), suffix)
			second.Packet.Metadata().Timestamp = base.Add(-time.Hour)
			owner.ProcessPacket(second)
			require.NoError(t, owner.FinishCapture(t.Context()))
			ids, _ := forwarder.snapshot()
			require.Equal(t, tc.want, ids)
		})
	}
}

func TestHunterVoIPCaptureFinishDrainsNativeAndSinksBeforeSeal(t *testing.T) {
	forwarder := &captureFinishForwarder{}
	owner := testCaptureOwner(t, t.Context(), forwarder)
	seq := uint32(1)
	for i := 0; i < 8; i++ {
		message := captureOwnerMessage(fmt.Sprintf("finite-%d", i))
		info := retirementTCPPacket(t, seq, message)
		info.SourcePath = "capture.pcap"
		info.SourceIndex = 2
		info.SourceSequence = uint64(i)
		owner.ProcessPacket(info)
		seq += uint32(len(message))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, owner.FinishCapture(ctx))
	ids, _ := forwarder.snapshot()
	require.Len(t, ids, 8)
	for i, id := range ids {
		require.Equal(t, fmt.Sprintf("finite-%d", i), id)
	}
	require.NoError(t, owner.FinishCapture(ctx))
	owner.start() // A completed owner cannot register another maintenance worker.
	require.NoError(t, owner.Close())
}

func TestHunterVoIPCaptureFinishJoinsInFlightForwardingOnEOFAndCancel(t *testing.T) {
	for _, abort := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancel-%t", abort), func(t *testing.T) {
			forwarder := &captureFinishForwarder{entered: make(chan struct{}), release: make(chan struct{})}
			release := sync.OnceFunc(func() { close(forwarder.release) })
			defer release()
			owner := testCaptureOwner(t, t.Context(), forwarder)
			owner.ProcessPacket(retirementTCPPacket(t, 1, captureOwnerMessage("pending-output")))
			select {
			case <-forwarder.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("native message did not reach forwarding sink")
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- owner.FinishCapture(ctx) }()
			if abort {
				cancel()
			}
			select {
			case err := <-result:
				t.Fatalf("finish abandoned in-flight forwarding: %v", err)
			case <-time.After(20 * time.Millisecond):
			}
			release()
			select {
			case err := <-result:
				if abort {
					require.ErrorIs(t, err, context.Canceled)
				} else {
					require.NoError(t, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("capture owner did not join forwarding sink")
			}
			ids, _ := forwarder.snapshot()
			require.Equal(t, []string{"pending-output"}, ids)
		})
	}
}

func TestHunterVoIPCaptureCallerCancelReachesWorkersBeforeFinish(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	owner := testCaptureOwner(t, parent, &captureFinishForwarder{})
	cancel()
	select {
	case <-owner.ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("caller cancellation did not reach capture workers")
	}
	done := make(chan error, 1)
	go func() { done <- owner.Close() }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("aborted capture owner did not join")
	}
}

func TestScopedHunterRouterFinishJoinsEveryDomain(t *testing.T) {
	forwarder := &captureFinishForwarder{}
	cfg := mediaadmission.Config{InterfaceDomains: map[string]mediaadmission.DomainID{"other": 1}}
	router, err := newScopedHunterRouter(t.Context(), forwarder, cfg, []string{"first", "other"}, *voip.DefaultConfig(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close()) })
	router.SetApplicationFilter(&admissionMatch{selected: true})
	for _, scope := range router.domains {
		scope.owner.start()
	}
	for _, iface := range []string{"first", "other"} {
		packet := retirementTCPPacket(t, 1, captureOwnerMessage("same-id"))
		packet.Interface = iface
		router.ProcessPacket(packet)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, router.FinishCapture(ctx))
	ids, ifaces := forwarder.snapshot()
	require.Len(t, ids, 2)
	require.ElementsMatch(t, []string{"first", "other"}, ifaces)
}

func TestScopedHunterRouterDrainSIPWaitsForEachDomain(t *testing.T) {
	for _, iface := range []string{"first", "other"} {
		t.Run(iface, func(t *testing.T) {
			forwarder := &captureFinishForwarder{entered: make(chan struct{}), release: make(chan struct{})}
			cfg := mediaadmission.Config{InterfaceDomains: map[string]mediaadmission.DomainID{"other": 1}}
			router, err := newScopedHunterRouter(t.Context(), forwarder, cfg, []string{"first", "other"}, *voip.DefaultConfig(), nil)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, router.Close()) })
			release := sync.OnceFunc(func() { close(forwarder.release) })
			defer release()
			router.SetApplicationFilter(&admissionMatch{selected: true})
			sdp := "v=0\r\nc=IN IP4 192.0.2.2\r\nm=audio 4000 RTP/AVP 0\r\n"
			router.ProcessPacket(admissionUDPPacket(t, iface, admissionMessage(sdp)))
			select {
			case <-forwarder.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("selected UDP signalling did not enter its sink")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			require.ErrorIs(t, router.DrainSIP(ctx), context.DeadlineExceeded)
			release()
			require.NoError(t, router.DrainSIP(t.Context()))
			ids, ifaces := forwarder.snapshot()
			require.Equal(t, []string{"shared-id"}, ids)
			require.Equal(t, []string{iface}, ifaces)
		})
	}
}

var _ interface {
	ProcessPacket(capture.PacketInfo) bool
	FinishCapture(context.Context) error
} = (*hunterVoIPCaptureOwner)(nil)

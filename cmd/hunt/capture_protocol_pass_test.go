//go:build hunter || all

package hunt

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func protocolPassHunter(t *testing.T) *hunter.Hunter {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pass-input.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, file.Close())
	h, err := hunter.New(hunter.Config{HunterID: "protocol-pass", ProcessorAddr: "processor:55555", ForwardMode: "events", EventDeliveryProfile: "memory_only", OfflineFiles: []string{path}})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	return h
}

func liveProtocolPassHunter(t *testing.T, now func() time.Time) *hunter.Hunter {
	t.Helper()
	h, err := hunter.New(hunter.Config{
		HunterID: "live-protocol", ProcessorAddr: "processor:55555", Interfaces: []string{"eth0"},
		ForwardMode: "events", EventDeliveryProfile: "memory_only", LiveObservationNow: now,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	return h
}

func TestLiveDNSAndTLSProtocolPassUseRunClockForIngressAndMaintenance(t *testing.T) {
	dns := hunterDNSConfig{Ports: []uint16{53}, BufferBytes: 64 << 20, MaxSessions: 3}
	tls := hunterconfig.TLSNativePacketProcessorConfig([]uint16{443}, 64<<20)
	for name, factory := range map[string]hunter.CaptureProtocolPassFactory{
		"dns": hunterDNSProtocolPassFactory(dns.packetProcessorConfig()),
		"tls": hunterTLSProtocolPassFactory(tls),
	} {
		t.Run(name, func(t *testing.T) {
			base := time.Unix(1000, 0)
			var elapsed atomic.Int64
			h := liveProtocolPassHunter(t, func() time.Time { return base.Add(time.Duration(elapsed.Load())) })
			pass, err := factory(t.Context(), h)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, pass.Close()) })

			// Only ingress sees this elapsed time before the injected source rewinds.
			// The run's high-water therefore identifies the clock the pass actually used.
			info := retirementTCPPacket(t, 1, nil)
			info.Packet.Metadata().Timestamp = base.Add(24 * time.Hour)
			elapsed.Store(int64(time.Minute))
			pass.Processor.ProcessPacket(info)
			elapsed.Store(0)
			require.Equal(t, base.Add(time.Minute), h.CaptureProtocolClock().Now())

			elapsed.Store(int64(2 * time.Minute))
			require.NoError(t, pass.Processor.(interface{ AdvanceObservation() error }).AdvanceObservation())
			elapsed.Store(0)
			require.Equal(t, base.Add(2*time.Minute), h.CaptureProtocolClock().Now())
		})
	}
}

func TestLiveVoIPProtocolPassExpiresCallOnRunClock(t *testing.T) {
	for _, name := range []string{"single", "scoped"} {
		t.Run(name, func(t *testing.T) {
			base := time.Unix(1000, 0)
			var elapsed atomic.Int64
			h := liveProtocolPassHunter(t, func() time.Time { return base.Add(time.Duration(elapsed.Load())) })
			config := hunter.Config{Interfaces: []string{"eth0"}}
			if name == "scoped" {
				config.VoIPInterfaceDomains = map[string]mediaadmission.DomainID{"eth0": 1}
			}
			t.Setenv(hunterconfig.CallExpirationEnvironment, "2s")
			stream, err := huntSIPStreamConfig(voipHuntCmd)
			require.NoError(t, err)
			require.Equal(t, 2*time.Second, stream.CallExpirationTime)
			pass, err := hunterVoIPProtocolPassFactory(config, stream, voip.CapturePolicies{})(t.Context(), h)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, pass.Close()) })
			var owner *hunterVoIPCaptureOwner
			if router, ok := pass.Processor.(*admissionHunterRouter); ok {
				owner = router.domains[1].owner
			} else {
				owner = pass.Processor.(*hunterVoIPCaptureOwner)
			}
			require.Same(t, h.CaptureProtocolClock(), owner.observationClock)
			physical := base.Add(24 * time.Hour)
			call := owner.tracker.GetOrCreateCallAt("live-call", layers.LinkTypeEthernet, physical)
			require.NotNil(t, call)
			require.Equal(t, physical, call.Created)
			elapsed.Store(int64(stream.CallExpirationTime - time.Nanosecond))
			require.True(t, owner.tracker.IsCallActive("live-call"))
			elapsed.Store(int64(stream.CallExpirationTime))
			require.False(t, owner.tracker.IsCallActive("live-call"))
		})
	}
}

func TestVoIPProtocolPassFactoryRebuildsFinishedClockTrackerAndNativeWorkers(t *testing.T) {
	for _, scoped := range []bool{false, true} {
		name := "single"
		if scoped {
			name = "scoped"
		}
		t.Run(name, func(t *testing.T) {
			h := protocolPassHunter(t)
			config := hunter.Config{Interfaces: []string{"eth0"}}
			if scoped {
				config.VoIPInterfaceDomains = map[string]mediaadmission.DomainID{"eth0": 1}
			}
			stream := voip.WithSIPRetention(*voip.DefaultConfig())
			factory := hunterVoIPProtocolPassFactory(config, stream, voip.CapturePolicies{})
			owners := func(pass hunter.CaptureProtocolPass) []*hunterVoIPCaptureOwner {
				if router, ok := pass.Processor.(*admissionHunterRouter); ok {
					var result []*hunterVoIPCaptureOwner
					for _, scope := range router.domains {
						result = append(result, scope.owner)
					}
					return result
				}
				return []*hunterVoIPCaptureOwner{pass.Processor.(*hunterVoIPCaptureOwner)}
			}
			first, err := factory(t.Context(), h)
			require.NoError(t, err)
			defer func() { require.NoError(t, first.Close()) }()
			first.Start()
			old := owners(first)
			require.Len(t, old, 1)
			require.True(t, old[0].observationClock.Replay())
			at := time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
			old[0].observationClock.Advance(at)
			oldCall := old[0].tracker.GetOrCreateCall("same-call", layers.LinkTypeEthernet)
			require.NotNil(t, oldCall)
			require.NoError(t, first.Processor.(interface{ FinishCapture(context.Context) error }).FinishCapture(t.Context()))
			require.NoError(t, first.Close())
			second, err := factory(t.Context(), h)
			require.NoError(t, err)
			defer func() { require.NoError(t, second.Close()) }()
			next := owners(second)
			require.Len(t, next, 1)
			require.NotSame(t, old[0], next[0])
			require.NotSame(t, old[0].tracker, next[0].tracker)
			require.NotSame(t, old[0].assembler, next[0].assembler)
			require.NotSame(t, old[0].observationClock, next[0].observationClock)
			require.True(t, next[0].observationClock.Now().IsZero(), "prior pass high-water cannot age the next pass")
			_, err = next[0].tracker.GetCall("same-call")
			require.Error(t, err)
			nextCall := next[0].tracker.GetOrCreateCall("same-call", layers.LinkTypeEthernet)
			require.NotNil(t, nextCall)
			require.NotSame(t, oldCall, nextCall)
			second.Start()
			require.NoError(t, second.Processor.(interface{ FinishCapture(context.Context) error }).FinishCapture(t.Context()))
		})
	}
}

func TestEmailProtocolPassFactoryRecreatesTerminalNativeProcessor(t *testing.T) {
	h := protocolPassHunter(t)
	factory := hunterEmailProtocolPassFactory(hunterEmailConfig{Protocol: "smtp", Ports: []uint16{25}, CaptureBody: true, MaxBodySize: 65536, Content: email.ContentFilterConfig{SenderPatterns: []string{"alice@example.test"}}})
	first, err := factory(t.Context(), h)
	require.NoError(t, err)
	defer func() { require.NoError(t, first.Close()) }()
	old := first.Processor.(*email.EmailPacketProcessor)
	require.NoError(t, old.FinishCapture(t.Context()))
	require.NoError(t, first.Close())
	second, err := factory(t.Context(), h)
	require.NoError(t, err)
	defer func() { require.NoError(t, second.Close()) }()
	next := second.Processor.(*email.EmailPacketProcessor)
	require.NotSame(t, old, next)
	require.NotSame(t, old.GetHandler(), next.GetHandler())
	require.Zero(t, next.GetBufferStats().RetainedBytes)
	require.Zero(t, next.GetBufferStats().InFlightBytes)
	require.NoError(t, next.FinishCapture(t.Context()))
}

func TestDNSProtocolPassFactoryRecreatesRetiredCaptureOwner(t *testing.T) {
	h := protocolPassHunter(t)
	config := hunterDNSConfig{Ports: []uint16{18053}, BufferBytes: 64 << 20, MaxSessions: 3}
	factory := hunterDNSProtocolPassFactory(config.packetProcessorConfig())
	first, err := factory(t.Context(), h)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, first.Close()) })
	old := first.Processor.(*dnscapture.PacketProcessor)
	require.Equal(t, []string{"bpf", "ip_address", "dns_domain"}, old.SupportedCaptureFilterTypes())
	require.True(t, old.PreservesSelectionLifetimes())
	require.NoError(t, old.AdvanceReplayObservation(time.Unix(1000, 0)))
	require.NoError(t, old.FinishCapture(t.Context()))
	require.NoError(t, first.Close())
	second, err := factory(t.Context(), h)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, second.Close()) })
	next := second.Processor.(*dnscapture.PacketProcessor)
	require.NotSame(t, old, next)
	require.Positive(t, next.Stats().RetainedBytes, "the new owner's fixed descriptors use its own reservation")
	require.Zero(t, next.Stats().RetainedPackets)
	require.Zero(t, next.Stats().ActiveSessions)
	require.Zero(t, old.Stats().RetainedBytes)
	require.Error(t, old.AdvanceReplayObservation(time.Unix(1001, 0)))
	require.NoError(t, next.AdvanceReplayObservation(time.Time{}))
	require.NoError(t, next.FinishCapture(t.Context()))
	require.Zero(t, next.Stats().RetainedBytes)
}

func TestTLSProtocolPassFactoryRecreatesRetiredCaptureOwner(t *testing.T) {
	h := protocolPassHunter(t)
	config := hunterconfig.TLSNativePacketProcessorConfig([]uint16{18443}, 64<<20)
	factory := hunterTLSProtocolPassFactory(config)
	first, err := factory(t.Context(), h)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, first.Close()) })
	old := first.Processor.(*tlscapture.PacketProcessor)
	require.Equal(t, []string{"bpf", "ip_address", "tls_sni", "tls_ja3", "tls_ja3s", "tls_ja4"}, old.SupportedCaptureFilterTypes())
	require.True(t, old.PreservesSelectionLifetimes())
	require.NoError(t, old.AdvanceReplayObservation(time.Unix(1000, 0)))
	require.NoError(t, old.FinishCapture(t.Context()))
	require.NoError(t, first.Close())
	second, err := factory(t.Context(), h)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, second.Close()) })
	next := second.Processor.(*tlscapture.PacketProcessor)
	require.NotSame(t, old, next)
	require.Positive(t, next.Stats().RetainedBytes)
	require.Zero(t, next.Stats().RetainedPackets)
	require.Zero(t, next.Stats().ActiveSessions)
	require.Zero(t, old.Stats().RetainedBytes)
	require.Error(t, old.AdvanceReplayObservation(time.Unix(1001, 0)))
	require.NoError(t, next.AdvanceReplayObservation(time.Time{}))
	require.NoError(t, next.FinishCapture(t.Context()))
	require.Zero(t, next.Stats().RetainedBytes)
}

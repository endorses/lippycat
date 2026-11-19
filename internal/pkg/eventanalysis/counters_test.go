package eventanalysis

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestRuntimeOwnedCountersObserveConcurrentAndLifetime(t *testing.T) {
	r, d, _ := testRuntime(t, 128)
	t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
	epoch := r.Stats().CounterEpoch
	require.NotEmpty(t, epoch)
	var calls atomic.Uint64
	r.cfg.OnCountersSaturated = func() {
		// This callback deliberately does not re-enter the locked runtime.
		require.True(t, r.stats.OwnedCountersSaturated)
		calls.Add(1)
	}
	r.stats.Observed, r.stats.Invalid = math.MaxUint64-1, math.MaxUint64-1
	source := Source{NodeID: "node"}
	require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{packet(time.Unix(100, 0))}))
	require.Error(t, r.ObserveCaptured(source, []*data.CapturedPacket{nil}))
	exact := r.Stats()
	require.EqualValues(t, uint64(math.MaxUint64), exact.Observed)
	require.EqualValues(t, uint64(math.MaxUint64), exact.Invalid)
	require.False(t, exact.OwnedCountersSaturated)
	require.Zero(t, calls.Load())
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			// Distinct inputs exercise serialized production observation and
			// concurrent snapshots, rather than calling the addition helper.
			if err := r.ObserveCaptured(source, []*data.CapturedPacket{packet(time.Unix(100, 0))}); err != nil {
				t.Error(err)
			}
			if err := r.ObserveCaptured(source, []*data.CapturedPacket{nil}); err == nil {
				t.Error("nil input must remain invalid after saturation")
			}
			_ = r.Stats()
		})
	}
	workers.Wait()
	require.EqualValues(t, 1, calls.Load())
	require.EqualValues(t, uint64(math.MaxUint64), r.Stats().Observed)
	require.EqualValues(t, uint64(math.MaxUint64), r.Stats().Invalid)
	require.True(t, r.Stats().OwnedCountersSaturated)
	require.Zero(t, r.Stats().Dropped, "telemetry overflow is not an output refusal")
	oldGeneration := r.generation
	r.EOF()
	require.NoError(t, r.Reset())
	require.Equal(t, oldGeneration+1, r.generation, "reset keeps its existing authority transition")
	r.Close()
	final := r.Stats()
	require.Equal(t, epoch, final.CounterEpoch)
	require.True(t, final.OwnedCountersSaturated)
	require.EqualValues(t, uint64(math.MaxUint64), final.Observed)
	require.EqualValues(t, 1, calls.Load(), "EOF/reset/close/snapshots must not repeat the callback")
	other, otherD, _ := testRuntime(t, 1)
	other.Close()
	require.NoError(t, otherD.Close(context.Background()))
	require.NotEqual(t, epoch, other.Stats().CounterEpoch)
	require.False(t, other.Stats().OwnedCountersSaturated)
}

func TestRuntimeOwnedCountersActualEmissionRefusal(t *testing.T) {
	for _, lossless := range []bool{false, true} {
		t.Run(fmt.Sprintf("lossless=%t", lossless), func(t *testing.T) {
			r, d, _ := testRuntime(t, 16)
			defer r.Close()
			r.cfg.LosslessDelivery = lossless
			require.NoError(t, d.Close(context.Background()))
			r.stats.Emitted, r.stats.Dropped = math.MaxUint64-1, math.MaxUint64-1
			var calls int
			r.cfg.OnCountersSaturated = func() { calls++ }
			for i := range 2 {
				require.NoError(t, r.ObserveCaptured(Source{NodeID: "node"}, []*data.CapturedPacket{packet(time.Unix(100, 0))}))
				stats := r.Stats()
				require.EqualValues(t, uint64(math.MaxUint64), stats.Emitted)
				require.EqualValues(t, uint64(math.MaxUint64), stats.Dropped)
				require.Equal(t, i == 1, stats.OwnedCountersSaturated)
			}
			require.Equal(t, 1, calls)
			require.EqualValues(t, 2, d.Stats().Dropped, "both real refusals remain accounted by the dispatcher")
		})
	}
}

func TestRuntimeOwnedCountersActualTLSHellos(t *testing.T) {
	r, d, sink := testRuntime(t, 32)
	defer r.Close()
	r.stats.TLSClientHelloCount, r.stats.TLSECHOfferedCount = math.MaxUint64-1, math.MaxUint64-1
	var calls int
	r.cfg.OnCountersSaturated = func() { calls++ }
	source := Source{NodeID: "tls"}
	for i := range 2 {
		at := time.Unix(100+int64(i), 0)
		port := uint16(40000 + i)
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, port, 443, 1000, true, nil, at)))
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, port, 443, 1001, false, echHello(), at)))
		stats := r.Stats()
		require.EqualValues(t, uint64(math.MaxUint64), stats.TLSClientHelloCount)
		require.EqualValues(t, uint64(math.MaxUint64), stats.TLSECHOfferedCount)
		require.Equal(t, i == 1, stats.OwnedCountersSaturated)
	}
	require.Equal(t, 1, calls)
	require.NoError(t, d.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var hellos, offered uint64
	for _, ev := range sink.events {
		if tls, ok := ev.(events.TLSEvent); ok {
			hellos += tls.ClientHelloCount
			offered += tls.ECHOfferedCount
		}
	}
	require.EqualValues(t, 2, hellos, "event observations stay exact; only cumulative telemetry saturates")
	require.EqualValues(t, 2, offered)
}

func TestRuntimeOwnedCountersActualDNSNotices(t *testing.T) {
	r, d, _ := dnsReassemblyRuntime(t, []uint16{53}, time.Minute)
	r.cfg.OnLocalNotice = func(events.NoticeEvent) error { return errors.New("action queue refused") }
	// A closed dispatcher refuses real findings without removing local actions
	// or changing detector debounce decisions.
	require.NoError(t, d.Close(context.Background()))
	r.stats.DNSNotices, r.stats.DNSNoticeDropped = math.MaxUint64-1, math.MaxUint64-1
	r.stats.DNSActionDropped, r.stats.DNSSuppressed = math.MaxUint64-1, math.MaxUint64-1
	source := Source{NodeID: "dns", CaptureSource: "capture"}
	observe := func(id uint16, name string) {
		t.Helper()
		info, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 40000, 53, canonicalDNSPayload(t, id, name, false), time.Unix(100, 0))
		require.NoError(t, err)
		require.NoError(t, r.ObservePacket(source, info))
	}
	observe(1, "first.example.test")
	require.False(t, r.Stats().OwnedCountersSaturated, "reaching exact maxima must not mark overflow")
	observe(2, "first.example.test")
	require.EqualValues(t, uint64(math.MaxUint64), r.Stats().DNSSuppressed)
	require.False(t, r.Stats().OwnedCountersSaturated)
	observe(3, "first.example.test")
	observe(4, "second.other.test")
	stats := r.Stats()
	for _, count := range []uint64{stats.DNSNotices, stats.DNSNoticeDropped, stats.DNSActionDropped, stats.DNSSuppressed} {
		require.EqualValues(t, uint64(math.MaxUint64), count)
	}
	require.True(t, stats.OwnedCountersSaturated)
	require.EqualValues(t, 2, stats.DNS.Alerts, "independent detector counters and state are unchanged")
	require.EqualValues(t, 2, stats.DNS.Suppressed)
	require.Equal(t, 2, stats.DNS.Domains)
}

func TestRuntimeOwnedCountersActualSSHAndGauges(t *testing.T) {
	r, d, sink := sshRuntime(t, eventconfig.DefaultSSH())
	r.stats.SSH.Admitted = math.MaxUint64 - 1
	r.stats.SSH.Banners, r.stats.SSH.Complete = math.MaxUint64-2, math.MaxUint64-2
	packets, err := eventfixture.SSHMessages()
	require.NoError(t, err)
	for pass := range 2 {
		source := Source{NodeID: "ssh", CaptureSource: "capture", CaptureEpoch: fmt.Sprint(pass)}
		for _, info := range packets {
			require.NoError(t, r.ObservePacket(source, info))
		}
		r.EOF()
		stats := r.Stats()
		require.EqualValues(t, uint64(math.MaxUint64), stats.SSH.Admitted)
		require.EqualValues(t, uint64(math.MaxUint64), stats.SSH.Banners)
		require.EqualValues(t, uint64(math.MaxUint64), stats.SSH.Complete)
		require.Equal(t, pass == 1, stats.OwnedCountersSaturated)
		require.Zero(t, stats.SSH.ActiveFlows)
		require.Zero(t, stats.SSH.ReservedBytes, "gauge release must remain exact after cumulative saturation")
	}
	require.Len(t, sshOutput(t, d, sink), 8)
}

func TestRuntimeOwnedCountersActualSSHPartialAndRefusal(t *testing.T) {
	policy := eventconfig.DefaultSSH()
	policy.MaxFlows = 1
	r, d, sink := sshRuntime(t, policy)
	r.stats.SSH.Rejected, r.stats.SSH.Partial = math.MaxUint64-1, math.MaxUint64-1
	for i := range 3 {
		source := Source{NodeID: "ssh", CaptureEpoch: fmt.Sprint(i)}
		sshHandshake(t, r, source, eventfixture.BaseTime, false)
		observeSSHSegment(t, r, source, true, layers.TCP{Seq: 1001, ACK: true}, []byte("SSH-2.0-partial\r\n"), eventfixture.BaseTime.Add(time.Millisecond), false)
		if i < 2 {
			require.Equal(t, i == 1, r.Stats().SSH.Rejected == math.MaxUint64)
			require.False(t, r.Stats().OwnedCountersSaturated)
		}
	}
	require.EqualValues(t, uint64(math.MaxUint64), r.Stats().SSH.Rejected)
	require.True(t, r.Stats().OwnedCountersSaturated)
	r.EOF()
	require.EqualValues(t, uint64(math.MaxUint64), r.Stats().SSH.Partial)
	require.Zero(t, r.Stats().SSH.ActiveFlows)
	require.Zero(t, r.Stats().SSH.ReservedBytes)
	got := sshOutput(t, d, sink)
	require.Len(t, got, 2, "one admitted flow has a real banner and EOF partial event")
	// A second admitted flow produces a second real partial after the previous
	// one reached the exact maximum. Neither counter saturation nor EOF changes
	// the bounded active-flow allowance.
	source := Source{NodeID: "ssh", CaptureEpoch: "after-eof"}
	sshHandshake(t, r, source, eventfixture.BaseTime, false)
	observeSSHSegment(t, r, source, true, layers.TCP{Seq: 1001, ACK: true}, []byte("SSH-2.0-partial\r\n"), eventfixture.BaseTime.Add(time.Millisecond), false)
	r.EOF()
	require.EqualValues(t, uint64(math.MaxUint64), r.Stats().SSH.Partial)
	require.Len(t, sshOutput(t, d, sink), 4)
	require.Zero(t, r.Stats().SSH.ActiveFlows)
	require.Zero(t, r.Stats().SSH.ReservedBytes)
}

func TestRuntimeOwnedCountersActualReassemblyAdmissionAndAbort(t *testing.T) {
	t.Run("admission", func(t *testing.T) {
		r, d, _ := testRuntime(t, 32)
		defer func() { r.Close(); require.NoError(t, d.Close(context.Background())) }()
		r.cfg.MaxReassemblyStreams = 1
		r.stats.ReassemblyRejected = math.MaxUint64 - 1
		for i := range 3 {
			require.NoError(t, r.ObservePacket(Source{NodeID: "node"}, tcpPacket(t, uint16(40000+i), 80, 1000, true, nil, time.Unix(100, 0))))
			require.Len(t, r.activeTCPFlows, 1, "capacity refusal must preserve the admitted connection")
			stats := r.Stats()
			require.Equal(t, i == 2, stats.OwnedCountersSaturated)
			if i > 0 {
				require.EqualValues(t, uint64(math.MaxUint64), stats.ReassemblyRejected)
			}
			require.Zero(t, stats.ReassemblyEvicted)
		}
	})
	t.Run("framing-abort", func(t *testing.T) {
		r, d, sink := testRuntime(t, 32)
		defer func() { r.Close(); require.NoError(t, d.Close(context.Background())) }()
		r.stats.ReassemblyAborts = math.MaxUint64 - 1
		for i := range 2 {
			at := time.Unix(100+int64(i), 0)
			port := uint16(40000 + i)
			source := Source{NodeID: "node"}
			require.NoError(t, r.ObservePacket(source, tcpPacket(t, port, 80, 1000, true, nil, at)))
			// A known byte gap remains a framing failure even though the queued
			// suffix looks like a complete HTTP request.
			require.NoError(t, r.ObservePacket(source, tcpPacket(t, port, 80, 1002, false, []byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"), at)))
			r.EOF()
			require.EqualValues(t, uint64(math.MaxUint64), r.Stats().ReassemblyAborts)
			require.Equal(t, i == 1, r.Stats().OwnedCountersSaturated)
		}
		require.NoError(t, d.Flush(context.Background()))
		sink.mu.Lock()
		defer sink.mu.Unlock()
		for _, event := range sink.events {
			require.NotEqual(t, events.KindHTTP, event.Kind(), "telemetry overflow must not restore framing authority")
		}
	})
}

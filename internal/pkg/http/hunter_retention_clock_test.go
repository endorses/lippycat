//go:build hunter || tap || all

package http

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type hunterHTTPReplayClock struct {
	calls   atomic.Int64
	tickers chan chan time.Time
}
type hunterHTTPReplayTicker struct{ ch chan time.Time }

func (c *hunterHTTPReplayClock) Now() time.Time {
	c.calls.Add(1)
	return time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
}
func (c *hunterHTTPReplayClock) NewTicker(time.Duration) pipeline.Ticker {
	ch := make(chan time.Time)
	c.tickers <- ch
	return &hunterHTTPReplayTicker{ch}
}
func (t *hunterHTTPReplayTicker) C() <-chan time.Time { return t.ch }
func (t *hunterHTTPReplayTicker) Stop()               {}

func newHTTPReplayClockProcessor(t *testing.T) (*HTTPPacketProcessor, *hunterHTTPTestProvider, *hunterHTTPReplayClock, chan time.Time) {
	t.Helper()
	clock := &hunterHTTPReplayClock{tickers: make(chan chan time.Time, 1)}
	cfg := hunterHTTPTestConfig()
	cfg.Reassembly.Clock = clock
	cfg.Reassembly.IdleTimeout = time.Minute
	provider := newHunterHTTPTestProvider()
	p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), cfg)
	var ticker chan time.Time
	select {
	case ticker = <-clock.tickers:
	case <-time.After(5 * time.Second):
		t.Fatal("ticker did not start")
	}
	return p, provider, clock, ticker
}
func httpReplayAt(info capture.PacketInfo, physical, effective time.Time) capture.PacketInfo {
	info.SourcePath = "clock.pcap"
	info.Packet.Metadata().Timestamp = physical
	info.ObservationTime, info.ObservationTimeKnown = effective, true
	return info
}

func TestHTTPHunterLiveSplitRequestExpiresAtObservedIdleDeadline(t *testing.T) {
	for _, tc := range []struct {
		name string
		idle time.Duration
		want bool
	}{{"before", time.Minute - time.Nanosecond, true}, {"at deadline", time.Minute, false}} {
		t.Run(tc.name, func(t *testing.T) {
			base := time.Unix(1000, 0)
			var elapsed atomic.Int64
			clock := observationclock.NewLive(func() time.Time { return base.Add(time.Duration(elapsed.Load())) })
			config := hunterHTTPTestConfig()
			config.Reassembly.Clock = pipeline.WithObservationNow(config.Reassembly.Clock, clock.Now)
			config.Reassembly.IdleTimeout = time.Minute
			filter := NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}})
			provider := newHunterHTTPTestProvider()
			processor := hunterHTTPTestProcessor(t, provider, filter, config)
			prefix := "GET / HTTP/1.1\r\nHost: allowed."
			first := hunterHTTPTestPacket(t, false, 100, true, prefix)
			first.Packet.Metadata().Timestamp = base.Add(24 * time.Hour)
			processor.ProcessPacket(first)
			require.Positive(t, processor.GetBufferStats().RetainedPackets)

			elapsed.Store(int64(tc.idle))
			last := hunterHTTPTestPacket(t, false, uint32(101+len(prefix)), false, "test\r\n\r\n")
			last.Packet.Metadata().Timestamp = base.Add(-time.Hour)
			processor.ProcessPacket(last)
			processor.FinishCapture()
			if tc.want {
				require.Equal(t, [][]byte{first.Packet.Data(), last.Packet.Data()}, provider.wire())
			} else {
				require.Empty(t, provider.wire())
				require.Positive(t, processor.GetBufferStats().DroppedPackets)
			}
			require.Zero(t, processor.GetBufferStats().RetainedPackets)
		})
	}
}

func TestHTTPHunterReplayUsesEffectiveClockAndPhysicalControlTime(t *testing.T) {
	for _, at := range []time.Time{{}, time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(at.String(), func(t *testing.T) {
			p, provider, clock, ticker := newHTTPReplayClockProcessor(t)
			// An empty pre-source maintenance tick cannot establish the replay clock.
			ticker <- time.Now()
			effective := at.Add(time.Hour)
			require.NoError(t, p.AdvanceReplayObservation(effective))
			prefix := "GET / HTTP/1.1\r\nHost: allowed."
			first := httpReplayAt(hunterHTTPTestPacket(t, false, 100, true, prefix), at, effective)
			original := append([]byte(nil), first.Packet.Data()...)
			p.ProcessPacket(first)
			require.True(t, p.highWaterKnown)
			baseline := clock.calls.Load()
			ticker <- time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
			require.NoError(t, p.AdvanceReplayObservation(effective.Add(30*time.Second)))
			second := httpReplayAt(hunterHTTPTestPacket(t, false, 101+uint32(len(prefix)), false, "test\r\n\r\n"), at.Add(-time.Second), effective.Add(30*time.Second))
			p.ProcessPacket(second)
			response := httpReplayAt(hunterHTTPTestPacket(t, true, 400, false, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), at.Add(time.Second), effective.Add(30*time.Second))
			p.ProcessPacket(response)
			require.NoError(t, p.AdvanceReplayObservation(effective.Add(29*time.Second)))
			require.True(t, p.highWater.Equal(effective.Add(30*time.Second)))
			p.FinishCapture()
			require.Equal(t, baseline, clock.calls.Load(), "paused replay maintenance must not sample wall time")
			require.Equal(t, [][]byte{first.Packet.Data(), second.Packet.Data(), response.Packet.Data()}, provider.wire())
			provider.mu.Lock()
			messages := provider.messages
			provider.mu.Unlock()
			require.NotEmpty(t, messages)
			found := false
			for _, m := range messages {
				if m.IsServer {
					found = true
					require.EqualValues(t, 1000, m.RequestResponseTimeMs)
				}
			}
			require.True(t, found, "real correlated response must be forwarded")
			require.Equal(t, original, first.Packet.Data())
			require.True(t, at.Equal(first.Packet.Metadata().Timestamp))
			require.True(t, at.Add(-time.Second).Equal(second.Packet.Metadata().Timestamp))
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedBytes)
		})
	}
}
func TestHTTPHunterReplayProgressExpiresBeforeTailAndRejectsMixedSources(t *testing.T) {
	p, provider, _, _ := newHTTPReplayClockProcessor(t)
	at := time.Time{}
	prefix := "GET / HTTP/1.1\r\nHost: allowed."
	p.ProcessPacket(httpReplayAt(hunterHTTPTestPacket(t, false, 100, true, prefix), at, at))
	native := p.factory.native.(*httpStreamFactory)
	native.admissionMu.Lock()
	var connection *nativeHTTPConnection
	for c := range native.controls {
		connection = c
	}
	native.admissionMu.Unlock()
	require.NotNil(t, connection, "an actual native prefix must be retained")
	require.NoError(t, p.AdvanceReplayObservation(at.Add(time.Minute-time.Nanosecond)))
	connection.lifecycle.Lock()
	completed := connection.completed
	connection.lifecycle.Unlock()
	require.False(t, completed, "prefix survives until the exact idle deadline")
	require.NoError(t, p.AdvanceReplayObservation(at.Add(time.Minute)))
	connection.lifecycle.Lock()
	completed = connection.completed
	connection.lifecycle.Unlock()
	require.True(t, completed, "exact cutoff delivers native EOF without another candidate packet")
	p.ProcessPacket(httpReplayAt(hunterHTTPTestPacket(t, false, 101+uint32(len(prefix)), false, "test\r\n\r\n"), at.Add(time.Second), at.Add(time.Minute)))
	p.FinishCapture()
	require.Empty(t, provider.wire(), "expired prefix cannot authorize a later tail")
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
	require.Error(t, p.AdvanceReplayObservation(at))

	live, liveProvider, _, _ := newHTTPReplayClockProcessor(t)
	live.ProcessPacket(hunterHTTPTestPacket(t, false, 100, true, ""))
	require.ErrorContains(t, live.AdvanceReplayObservation(at), "mix live and replay")
	require.False(t, live.offline)
	require.Zero(t, live.GetBufferStats().LostPackets)
	liveProvider.mu.Lock()
	incidents, lostRecords := liveProvider.incidents, liveProvider.losses
	liveProvider.mu.Unlock()
	require.EqualValues(t, 1, incidents)
	require.Zero(t, lostRecords)
}
func TestHTTPHunterReplayMissingPhysicalTimestampDoesNotClaimRTT(t *testing.T) {
	p, provider, _, _ := newHTTPReplayClockProcessor(t)
	at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	first := httpReplayAt(hunterHTTPTestPacket(t, false, 100, true, "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n"), at, at)
	first.Provenance = &offline.PacketProvenance{Context: offline.CaptureContext{TimestampMissing: true}}
	p.ProcessPacket(first)
	p.ProcessPacket(httpReplayAt(hunterHTTPTestPacket(t, true, 400, false, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), at.Add(time.Second), at.Add(time.Second)))
	p.FinishCapture()
	provider.mu.Lock()
	messages := provider.messages
	provider.mu.Unlock()
	found := false
	for _, m := range messages {
		if m.IsServer {
			found = true
			require.Zero(t, m.RequestResponseTimeMs)
		}
	}
	require.True(t, found)
}

func TestHTTPHunterReplayGenerationFreshnessUsesPhysicalTime(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		at                       time.Time
		equal, missing, replaced bool
	}{
		{name: "timed Go-zero"},
		{name: "timed year-zero", at: time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)},
		{name: "equal known zero", equal: true, replaced: true},
		{name: "missing timestamp", missing: true, replaced: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, _, _ := newHTTPReplayClockProcessor(t)
			peerAt := tc.at.Add(time.Second)
			if tc.equal {
				peerAt = tc.at
			}
			effective := peerAt.Add(time.Hour)
			peer := httpReplayAt(hunterHTTPTestPacket(t, true, 400, true, ""), peerAt, effective)
			ip := peer.Packet.NetworkLayer().(*layers.IPv4)
			tcp := peer.Packet.TransportLayer().(*layers.TCP)
			tcp.ACK, tcp.Ack = true, 501
			require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
			b := gopacket.NewSerializeBuffer()
			require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp))
			ci := peer.Packet.Metadata().CaptureInfo
			peer.Packet = gopacket.NewPacket(b.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
			peer.Packet.Metadata().CaptureInfo = ci
			raw := append([]byte(nil), peer.Packet.Data()...)
			p.ProcessPacket(peer)
			native := p.factory.native.(*httpStreamFactory)
			native.admissionMu.Lock()
			var old *nativeHTTPConnection
			for c := range native.controls {
				old = c
			}
			native.admissionMu.Unlock()
			require.NotNil(t, old)
			candidate := httpReplayAt(hunterHTTPTestPacket(t, false, 900, true, ""), tc.at, effective.Add(time.Second))
			if tc.missing {
				candidate.Provenance = &offline.PacketProvenance{Context: offline.CaptureContext{TimestampMissing: true}}
			}
			p.ProcessPacket(candidate)
			old.lifecycle.Lock()
			completed := old.completed
			old.lifecycle.Unlock()
			require.Equal(t, tc.replaced, completed, "effective retention timestamps cannot supply fresh-generation authority")
			require.Equal(t, raw, peer.Packet.Data())
			require.True(t, peerAt.Equal(peer.Packet.Metadata().Timestamp))
			require.True(t, tc.at.Equal(candidate.Packet.Metadata().Timestamp))
		})
	}
}

func TestHTTPHunterReplayForwardedOriginalsKeepPhysicalTime(t *testing.T) {
	p, provider, _, _ := newHTTPReplayClockProcessor(t)
	provider.hold = true
	physical := time.Time{}
	effective := physical.Add(time.Hour)
	prefix := "GET / HTTP/1.1\r\nHost: allowed."
	first := httpReplayAt(hunterHTTPTestPacket(t, false, 100, true, prefix), physical, effective)
	second := httpReplayAt(hunterHTTPTestPacket(t, false, 101+uint32(len(prefix)), false, "test\r\n\r\n"), physical.Add(-time.Second), effective.Add(time.Second))
	p.ProcessPacket(first)
	p.ProcessPacket(second)
	p.FinishCapture()
	provider.mu.Lock()
	pending := provider.pending
	provider.mu.Unlock()
	require.Len(t, pending, 2, "selected originals must transfer real producer custody")
	require.Equal(t, first.Packet.Data(), pending[0].info.Packet.Data())
	require.Equal(t, second.Packet.Data(), pending[1].info.Packet.Data())
	require.True(t, physical.Equal(pending[0].info.Packet.Metadata().Timestamp))
	require.True(t, physical.Add(-time.Second).Equal(pending[1].info.Packet.Metadata().Timestamp))
	require.Positive(t, p.GetBufferStats().RetainedBytes, "producer leases remain owned until seal")
	provider.seal()
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

func TestHTTPHunterReplayTimeoutDoesNotCompleteCloseDelimitedResponse(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(map[bool]string{false: "real EOF", true: "idle expiry before EOF"}[expired], func(t *testing.T) {
			p, provider, _, _ := newHTTPReplayClockProcessor(t)
			at := time.Time{}
			request := httpReplayAt(hunterHTTPTestPacket(t, false, 100, true, "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n"), at, at)
			response := httpReplayAt(hunterHTTPTestPacket(t, true, 400, false, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\npartial body"), at.Add(time.Second), at.Add(time.Second))
			p.ProcessPacket(request)
			p.ProcessPacket(response)
			if expired {
				require.NoError(t, p.AdvanceReplayObservation(at.Add(time.Hour)))
			}
			p.FinishCapture()
			if expired {
				require.Equal(t, [][]byte{request.Packet.Data()}, provider.wire(), "timeout cannot forge response EOF authority or revoke completed request")
				require.Positive(t, p.GetBufferStats().DroppedPackets)
			} else {
				require.ElementsMatch(t, [][]byte{request.Packet.Data(), response.Packet.Data()}, provider.wire(), "real source EOF retains close-delimited protocol behavior")
			}
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedBytes)
		})
	}
}

func TestHTTPHunterReplayExpiryRetiresQueuedSuffixWithoutRevokingCompletedLease(t *testing.T) {
	p, provider, _, _ := newHTTPReplayClockProcessor(t)
	provider.hold = true
	at := time.Time{}
	request := httpReplayAt(hunterHTTPTestPacket(t, false, 100, true, "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n"), at, at)
	head := "HTTP/1.1 200 OK\r\n\r\nbody"
	response := httpReplayAt(hunterHTTPTestPacket(t, true, 400, false, head), at.Add(time.Second), at.Add(time.Second))
	queued := httpReplayAt(hunterHTTPTestPacket(t, true, 400+uint32(len(head))+5, false, "later"), at.Add(2*time.Second), at.Add(2*time.Second))
	p.ProcessPacket(request)
	p.ProcessPacket(response)
	p.ProcessPacket(queued)
	require.NoError(t, p.AdvanceReplayObservation(at.Add(time.Hour)))
	p.FinishCapture()
	provider.seal()
	require.Equal(t, [][]byte{request.Packet.Data()}, provider.wire(), "queued expired bytes must neither gain authority nor revoke completed producer custody")
	require.Positive(t, p.GetBufferStats().DroppedPackets)
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

func TestHTTPHunterReplayIdleBoundaryJoinsClosedReaderBeforePublishingLaterObservations(t *testing.T) {
	p, provider, _, _ := newHTTPReplayClockProcessor(t)
	p.SetFinitePublication(true)
	entered, unblock := blockHunterHTTPReaders(t, p)
	at := time.Unix(100, 0)
	request := httpReplayAt(hunterHTTPTestPacket(t, false, 100, true, "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n"), at, at)
	p.ProcessPacket(request)
	awaitHunterHTTPReader(t, entered)

	boundary, err := p.AdvanceReplayObservationAndJoin(at.Add(time.Minute - time.Nanosecond))
	require.NoError(t, err)
	require.False(t, boundary)
	type observation struct {
		boundary bool
		err      error
	}
	done := make(chan observation, 1)
	go func() {
		boundary, err := p.AdvanceReplayObservationAndJoin(at.Add(time.Minute))
		done <- observation{boundary, err}
	}()

	native := p.factory.native.(*httpStreamFactory)
	require.Eventually(t, func() bool {
		native.admissionMu.Lock()
		defer native.admissionMu.Unlock()
		return native.retirementChanged != nil
	}, 3*time.Second, time.Millisecond, "idle expiry closed the worker input and is waiting for its publication")
	require.Empty(t, provider.wire())
	unblock()
	select {
	case result := <-done:
		require.NoError(t, result.err)
		require.True(t, result.boundary)
	case <-time.After(3 * time.Second):
		t.Fatal("idle boundary did not join the released parser")
	}
	require.Equal(t, [][]byte{request.Packet.Data()}, provider.wire())
	boundary, err = p.AdvanceReplayObservationAndJoin(at.Add(2 * time.Minute))
	require.NoError(t, err)
	require.True(t, boundary, "a later idle gap can still have pending output at the local source")
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

package source

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestLocalLiveReopenFencesQueuedRADIUSAndDNSByPhysicalEpoch(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{Interfaces: []string{"capture-pipe"}, BatchSize: 1, BufferSize: 8, BatchBuffer: 4})
	now := time.Unix(10000, 0)
	s.liveBoundaryNow = func() time.Time { return now }
	analysis := dns.NewAnalyzerWithObservationClock(true, s.ObservationClock())
	defer analysis.Stop()
	s.SetDNSProcessor(analysis)
	predicate, err := radius.CompilePredicate(radius.PredicateSpec{Kind: radius.PredicateUserName, Value: "alice@example.test", FilterID: "user", FilterRevision: 1})
	require.NoError(t, err)
	s.SetApplicationFilter(&radiusSourceFilter{predicate: predicate})
	current, active := installLivePipeCapture(t, s)
	s.ctx, s.cancel = context.WithCancel(t.Context())
	s.started = true
	buffer := capture.NewPacketBuffer(s.ctx, 8)
	s.packetBuffer.Store(buffer)
	defer func() {
		s.cancel()
		s.wg.Wait()
		buffer.Close()
		s.radiusProcessor.Close()
	}()
	start := func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.startCaptureLocked("udp", nil)
	}
	require.NoError(t, start())
	waitTerminalCapture(t, active)
	read := func(frame capture.PacketInfo, at time.Time) capture.PacketInfo {
		t.Helper()
		raw := frame.Packet.Data()
		err := pcapgo.NewWriter(current().writer).WritePacket(gopacket.CaptureInfo{Timestamp: at, Length: len(raw), CaptureLength: len(raw)}, raw)
		require.NoError(t, err)
		select {
		case packet := <-buffer.Receive():
			require.NotEmpty(t, packet.ObservationScope.CaptureEpoch())
			return packet
		case <-time.After(3 * time.Second):
			t.Fatal("live capture did not return the original")
			return capture.PacketInfo{}
		}
	}
	radiusFrames := localRADIUSRequestResponse(t)
	dnsBytes := gopacket.NewSerializeBuffer()
	query := layers.DNS{ID: 7, RD: true, Questions: []layers.DNSQuestion{{Name: []byte("q83bc7v1zx294hj56nk0m4pt7res9w2ya.selected.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	require.NoError(t, query.SerializeTo(dnsBytes, gopacket.SerializeOptions{FixLengths: true}))
	dnsFrame := buildUDPPacket(t, 53, string(dnsBytes.Bytes()))
	oldRequest := read(radiusFrames[0], now.Add(time.Hour))
	oldQuery := read(dnsFrame, now.Add(time.Hour))
	s.processCapturedPacket(oldRequest, nil)
	require.Len(t, s.batches, 1)
	require.Equal(t, radius.AssociationRequest, (<-s.Batches()).Envelopes[0].RADIUS.Association.Status)
	s.processCapturedPacket(oldQuery, nil)
	require.Len(t, analysis.GetSuspiciousDomains(0, 10), 1)
	for i, replace := range []func(string) error{s.SetBPFFilter, s.SetTransportBPFFilter, s.SetBPFFilter} {
		// The second join repeats wall time; the third goes backwards.
		if i == 2 {
			now = now.Add(-time.Minute)
		}
		filter := []string{"ip or ip6", "udp", "ip or ip6"}[i]
		require.NoError(t, replace(filter))
		waitTerminalCapture(t, active)
		require.Equal(t, now, s.liveBoundary.At)
		require.Equal(t, i > 0, s.liveBoundary.RequireEpoch)
		require.Empty(t, analysis.GetSuspiciousDomains(0, 10))
		s.processCapturedPacket(oldRequest, nil)
		require.Len(t, s.batches, 1)
		stale := (<-s.Batches()).Envelopes[0].RADIUS
		require.Len(t, stale.Direct, 1)
		require.Equal(t, radius.AssociationMissing, stale.Association.Status)
		s.processCapturedPacket(oldQuery, nil)
		require.Empty(t, analysis.GetSuspiciousDomains(0, 10))
		at := now.Add(-time.Hour)
		freshRequest := read(radiusFrames[0], at)
		require.NotEqual(t, oldRequest.ObservationScope.CaptureEpoch(), freshRequest.ObservationScope.CaptureEpoch())
		freshResponse := read(radiusFrames[1], at)
		s.processCapturedPacket(freshResponse, nil)
		require.Empty(t, s.batches)
		s.processCapturedPacket(freshRequest, nil)
		require.Len(t, s.batches, 1)
		request := (<-s.Batches()).Envelopes[0].RADIUS
		require.Equal(t, radius.AssociationRequest, request.Association.Status)
		s.processCapturedPacket(freshResponse, nil)
		require.Len(t, s.batches, 1)
		response := (<-s.Batches()).Envelopes[0].RADIUS
		require.Len(t, response.Inherited, 1)
		require.Equal(t, request.Association.RequestInstanceID, response.Association.RequestInstanceID)
		freshQuery := read(dnsFrame, at)
		s.processCapturedPacket(freshQuery, nil)
		require.Len(t, analysis.GetSuspiciousDomains(0, 10), 1)
		require.NoError(t, replace(filter))
		require.EqualValues(t, 1, analysis.GetSuspiciousDomains(0, 10)[0].QueryCount)
		oldRequest, oldQuery = freshRequest, freshQuery
	}
	previous := s.liveBoundary.Generation
	interfaces := s.config.CaptureInterfaces
	unavailable := errors.New("test capture unavailable")
	s.config.CaptureInterfaces = func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&localCaptureFixture{err: unavailable}}
	}
	for range 2 {
		require.ErrorIs(t, s.SetBPFFilter("udp"), unavailable)
		require.Equal(t, previous+1, s.liveBoundary.Generation)
		require.Empty(t, s.liveBoundary.Epoch)
		s.processCapturedPacket(oldQuery, nil)
		require.Empty(t, analysis.GetSuspiciousDomains(0, 10))
	}
	s.config.CaptureInterfaces = interfaces
	require.NoError(t, s.SetBPFFilter("udp"))
	waitTerminalCapture(t, active)
	require.Equal(t, previous+1, s.liveBoundary.Generation)
	fresh := read(dnsFrame, now.Add(-time.Hour))
	require.Equal(t, fresh.ObservationScope.CaptureEpoch(), s.liveBoundary.Epoch)
	s.processCapturedPacket(fresh, nil)
	require.Len(t, analysis.GetSuspiciousDomains(0, 10), 1)
}

package eventanalysis

import (
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/stretchr/testify/require"
)

func observeReplayFlowPacket(t *testing.T, r *Runtime, path string, info capture.PacketInfo, high time.Time) {
	t.Helper()
	info.Packet.Metadata().CaptureLength = len(info.Packet.Data())
	info.Packet.Metadata().Length = len(info.Packet.Data())
	info = preparedSessionPacket(t, info, "pass")
	info.ObservationTime = high
	src := Source{NodeID: "edge"}
	switch path {
	case "native":
		require.NoError(t, r.ObservePacket(src, info))
	case "envelope":
		require.NoError(t, r.ObserveEnvelopes(src, []*pipeline.PacketEnvelope{captureadapter.FromPacketInfo(info, pipeline.SourcePCAPReplay)}))
	case "prepared":
		require.NoError(t, r.ObservePreparedPacket(src, info))
	case "owned prepared":
		require.NoError(t, r.ObservePreparedPacketForOwner("receiver", src, info))
	}
}

func TestInFlightReplayFlowRenewsAtPassHighWater(t *testing.T) {
	for _, path := range []string{"native", "envelope", "prepared", "owned prepared"} {
		for _, prefixTime := range []int{0, 5} {
			t.Run(fmt.Sprintf("%s/prefix-at-%d", path, prefixTime), func(t *testing.T) {
				r, d, sink := observationExpiryRuntimeWithTimeout(t, 10*time.Second)
				const port = 42424
				start := time.Unix(1600000000, 0)
				at := func(seconds int) time.Time { return start.Add(time.Duration(seconds) * time.Second) }
				prefix := "GET /joined HTTP/1.1\r\nHost: pass."
				suffix := "test\r\n\r\n"
				observeReplayFlowPacket(t, r, path, tcpPacket(t, port, 80, 100, true, nil, at(0)), at(0))
				observeReplayFlowPacket(t, r, path, observationExpiryPacket(t, 41999, at(8)), at(8))
				observeReplayFlowPacket(t, r, path, tcpPacket(t, port, 80, 101, false, []byte(prefix), at(prefixTime)), at(8))
				observeReplayFlowPacket(t, r, path, tcpPacket(t, port, 80, 101+uint32(len(prefix)), false, []byte(suffix), at(16)), at(16))
				if path == "prepared" {
					require.NoError(t, r.FinishPreparedCapture(preparedScope(t, "edge", "producer", "pass", "same.pcapng")))
				} else {
					r.EOF()
				}
				connections := observationExpiryConnections(t, d, sink, port)
				require.Len(t, connections, 1)
				require.EqualValues(t, 3, connections[0].OriginPackets)
				require.Equal(t, 16*time.Second, connections[0].Duration)
				require.True(t, at(0).Equal(connections[0].Envelope().Timestamp))
				sink.mu.Lock()
				defer sink.mu.Unlock()
				var completed []events.HTTPEvent
				for _, event := range sink.events {
					if h, ok := event.(events.HTTPEvent); ok {
						completed = append(completed, h)
					}
				}
				require.Len(t, completed, 1)
				require.Equal(t, "pass.test", completed[0].Host)
				require.True(t, at(16).Equal(completed[0].Envelope().Timestamp))
				require.Equal(t, connections[0].Envelope().UID, completed[0].Envelope().UID)
			})
		}
	}
}

func TestReplayFlowKeepsPhysicalFreshnessAndInclusiveDeadline(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		first, prior, part, finish int
		known                      bool
	}{
		{"prior flow at its renewed deadline", 0, 8, 5, 18, true},
		{"missing physical time", 0, 8, 5, 16, false},
		{"already retired before backward packet", 0, 11, 5, 16, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, d, sink := observationExpiryRuntimeWithTimeout(t, 10*time.Second)
			const port = 42424
			base := time.Unix(1600000000, 0)
			at := func(seconds int) time.Time { return base.Add(time.Duration(seconds) * time.Second) }
			send := func(info capture.PacketInfo, high int, known bool) {
				info = preparedSessionPacket(t, info, "pass")
				info.ObservationTime = at(high)
				info.Provenance.Context.TimestampMissing = !known
				require.NoError(t, r.ObservePreparedPacketForOwner("receiver", Source{}, info))
			}
			send(tcpPacket(t, port, 80, 100, true, nil, at(tc.first)), tc.first, true)
			send(observationExpiryPacket(t, 41999, at(tc.prior)), tc.prior, true)
			prefix := "GET /joined HTTP/1.1\r\nHost: pass."
			send(tcpPacket(t, port, 80, 101, false, []byte(prefix), at(tc.part)), tc.prior, tc.known)
			send(tcpPacket(t, port, 80, 101+uint32(len(prefix)), false, []byte("test\r\n\r\n"), at(tc.finish)), tc.finish, true)
			require.NoError(t, r.FinishPreparedCaptureForOwner("receiver"))
			connections := observationExpiryConnections(t, d, sink, port)
			require.GreaterOrEqual(t, len(connections), 2)
			sink.mu.Lock()
			defer sink.mu.Unlock()
			for _, event := range sink.events {
				require.NotEqual(t, events.KindHTTP, event.Kind())
			}
		})
	}
}

func TestReplayTCPGapFillRenewsFlowAndPreservesQueuedByteTime(t *testing.T) {
	r, d, sink := observationExpiryRuntimeWithTimeout(t, 10*time.Second)
	base := time.Unix(1600000000, 0)
	at := func(s int) time.Time { return base.Add(time.Duration(s) * time.Second) }
	const port = 42424
	send := func(seq uint32, syn bool, payload string, physical, progress int) {
		observeReplayFlowPacket(t, r, "envelope", tcpPacket(t, port, 80, seq, syn, []byte(payload), at(physical)), at(progress))
	}
	first := "GET /first HTTP/1.1\r\n"
	gap := "Host: first."
	queued := "test\r\n\r\nGET /second HTTP/1.1\r\nHost: second."
	send(100, true, "", 0, 0)
	send(101, false, first, 4, 4)
	send(101+uint32(len(first)+len(gap)), false, queued, 7, 7)
	observeReplayFlowPacket(t, r, "envelope", observationExpiryPacket(t, 41999, at(12)), at(12))
	send(101+uint32(len(first)), false, gap, 5, 12)
	send(101+uint32(len(first)+len(gap)+len(queued)), false, "test\r\n\r\n", 19, 19)
	r.EOF()
	connections := observationExpiryConnections(t, d, sink, port)
	require.Len(t, connections, 1)
	require.EqualValues(t, 5, connections[0].OriginPackets)
	require.Equal(t, 19*time.Second, connections[0].Duration)
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var completed []events.HTTPEvent
	for _, event := range sink.events {
		if h, ok := event.(events.HTTPEvent); ok {
			completed = append(completed, h)
		}
	}
	require.Len(t, completed, 2)
	require.Equal(t, "first.test", completed[0].Host)
	require.True(t, at(7).Equal(completed[0].Envelope().Timestamp))
	require.Equal(t, "second.test", completed[1].Host)
	require.True(t, at(19).Equal(completed[1].Envelope().Timestamp))
	for _, event := range completed {
		require.Equal(t, connections[0].Envelope().UID, event.Envelope().UID)
	}
}

func TestReplayHistoricalSYNKeepsNewParserGenerationPhysicalAge(t *testing.T) {
	for _, predecessor := range []bool{false, true} {
		t.Run(fmt.Sprintf("predecessor-%t", predecessor), func(t *testing.T) {
			r, d, sink := observationExpiryRuntimeWithTimeout(t, 10*time.Second)
			const port = 42424
			base := time.Unix(1600000000, 0)
			at := func(s int) time.Time { return base.Add(time.Duration(s) * time.Second) }
			if predecessor {
				observeReplayFlowPacket(t, r, "native", tcpPacket(t, port, 80, 100, true, nil, at(0)), at(0))
			}
			observeReplayFlowPacket(t, r, "native", observationExpiryPacket(t, 41999, at(8)), at(8))
			prefix := "GET /new HTTP/1.1\r\nHost: pass."
			observeReplayFlowPacket(t, r, "native", tcpPacket(t, port, 80, 900, true, []byte(prefix), at(5)), at(8))
			observeReplayFlowPacket(t, r, "native", tcpPacket(t, port, 80, 901+uint32(len(prefix)), false, []byte("test\r\n\r\n"), at(15)), at(15))
			r.EOF()
			physical := observationExpiryConnections(t, d, sink, port)
			if !predecessor {
				require.Len(t, physical, 2, "a newly created physical row is due at record time plus TTL")
			}
			sink.mu.Lock()
			defer sink.mu.Unlock()
			for _, event := range sink.events {
				require.NotEqual(t, events.KindHTTP, event.Kind(), "a new ISN cannot inherit a predecessor's retention")
			}
		})
	}
}

func TestReplayBilateralUDPActivityAtPassHighWater(t *testing.T) {
	for _, responseAt := range []time.Duration{0, 5 * time.Second} {
		t.Run(responseAt.String(), func(t *testing.T) {
			r, d, sink := observationExpiryRuntimeWithTimeout(t, 10*time.Second)
			at := time.Unix(1600000000, 0)
			observeReplayFlowPacket(t, r, "native", dnsInventoryPacket(t, at, false, 1, "flow.test"), at)
			observeReplayFlowPacket(t, r, "native", observationExpiryPacket(t, 41999, at.Add(8*time.Second)), at.Add(8*time.Second))
			observeReplayFlowPacket(t, r, "native", dnsInventoryPacket(t, at.Add(responseAt), true, 1, "flow.test"), at.Add(8*time.Second))
			observeReplayFlowPacket(t, r, "native", dnsInventoryPacket(t, at.Add(16*time.Second), false, 2, "flow.test"), at.Add(16*time.Second))
			r.EOF()
			connections := observationExpiryConnections(t, d, sink, 40000)
			require.Len(t, connections, 1)
			require.EqualValues(t, 2, connections[0].OriginPackets)
			require.EqualValues(t, 1, connections[0].ResponsePackets)
			require.Equal(t, 16*time.Second, connections[0].Duration)
			require.True(t, at.Equal(connections[0].Envelope().Timestamp))
		})
	}
}

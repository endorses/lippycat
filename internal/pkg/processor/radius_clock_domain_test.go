//go:build processor || tap || all

package processor

import (
	"context"
	"github.com/endorses/lippycat/internal/pkg/events"
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func radiusClockNative(t *testing.T, p *Processor, raw *data.CapturedPacket, at time.Time, sourceID string, timestampMissing ...bool) *radius.Observation {
	t.Helper()
	packet := gopacket.NewPacket(append([]byte(nil), raw.Data...), layers.LinkType(raw.LinkType), gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw.Data), Length: len(raw.Data)}
	envelope := pipeline.NewDecodedPacketEnvelope(packet, layers.LinkType(raw.LinkType))
	envelope.Source = pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, NodeID: sourceID, InterfaceName: raw.InterfaceName, InterfaceIndex: raw.InterfaceIndex, InputFile: "radius-clock.pcapng", ObservationTime: at, ObservationTimeKnown: true}
	if len(timestampMissing) > 0 && timestampMissing[0] {
		envelope.Source.PacketProvenance = &offline.PacketProvenance{Context: offline.CaptureContext{TimestampMissing: true}}
	}
	carrier, err := grpcadapter.NativeCapturedPacketCarrier(envelope)
	require.NoError(t, err)
	p.normalizeNativeRADIUS(&source.PacketBatch{SourceID: sourceID, HistoricalReplay: true, Envelopes: []*pipeline.PacketEnvelope{envelope}}, []*data.CapturedPacket{carrier})
	require.NotNil(t, envelope.RADIUS)
	// Revalidation on the native event carrier must preserve explicit known time.
	_, err = grpcadapter.NativeCapturedPacketCarrier(envelope)
	require.NoError(t, err)
	return envelope.RADIUS
}

func TestNativeRADIUSReplaySurvivesRemoteLiveClock(t *testing.T) {
	for _, at := range []time.Time{time.Date(0, 1, 1, 0, 0, 0, 123, time.UTC), time.Time{}, time.Unix(0, 0)} {
		t.Run(at.Format(time.RFC3339Nano), func(t *testing.T) {
			p, err := newTestProcessor(t, Config{ProcessorID: "radius-domain", ListenAddr: "127.0.0.1:0"})
			require.NoError(t, err)
			packets := radiusOutputFixtures(t)
			request := radiusClockNative(t, p, packets[0], at, "shared-source")
			require.Equal(t, radius.AssociationRequest, request.Association.Status)
			require.True(t, at.Equal(request.Capture.Timestamp))
			require.True(t, at.Equal(request.Association.RequestFirstSeen))
			// Same source text and tuple do not merge clock ownership. Advancing remote
			// live capture to the present must not expire or consume a replay request.
			live := proto.Clone(packets[0]).(*data.CapturedPacket)
			live.TimestampNs = time.Unix(1700000000, 0).UnixNano()
			p.normalizeRADIUS("shared-source", []*data.CapturedPacket{live})
			require.NotNil(t, live.Radius)
			require.Equal(t, "request", live.Radius.AssociationStatus)
			response := radiusClockNative(t, p, packets[1], at.Add(time.Second), "shared-source")
			require.Equal(t, radius.AssociationUnique, response.Association.Status)
			require.Equal(t, request.Association.RequestInstanceID, response.Association.RequestInstanceID)
			require.True(t, at.Equal(response.Association.RequestFirstSeen))
			require.True(t, at.Add(time.Second).Equal(response.Capture.Timestamp))
			remoteReply := proto.Clone(packets[1]).(*data.CapturedPacket)
			remoteReply.TimestampNs = time.Unix(1700000001, 0).UnixNano()
			p.normalizeRADIUS("shared-source", []*data.CapturedPacket{remoteReply})
			require.NotNil(t, remoteReply.Radius)
			require.Equal(t, "unique", remoteReply.Radius.AssociationStatus)
		})
	}
}

func TestFiniteReplayDrainResetsOnlyReplayRADIUSFallback(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "radius-drain", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	packets := radiusOutputFixtures(t)
	at := time.Unix(100, 0)
	request := radiusClockNative(t, p, packets[0], at, "shared-source")
	require.Equal(t, radius.AssociationRequest, request.Association.Status)
	live := proto.Clone(packets[0]).(*data.CapturedPacket)
	live.TimestampNs = time.Unix(1700000000, 0).UnixNano()
	p.normalizeRADIUS("shared-source", []*data.CapturedPacket{live})
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{replayDrainFile(t, at, at.Add(time.Second))}, BPFFilter: "tcp", ProcessorID: p.config.ProcessorID, BatchSize: 1, BatchBuffer: 1, BufferSize: 4})
	done := make(chan error, 1)
	go func() { done <- local.Start(t.Context()) }()
	drained := make(chan struct{})
	go func() { p.consumeLocalSourceBatches(local); close(drained) }()
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("finite replay did not drain")
	}
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("finite replay did not join")
	}
	afterEOF := radiusClockNative(t, p, packets[1], at.Add(2*time.Second), "shared-source")
	require.Equal(t, radius.AssociationUnmatched, afterEOF.Association.Status, "finite capture EOF retires replay-only fallback requests")
	remoteReply := proto.Clone(packets[1]).(*data.CapturedPacket)
	remoteReply.TimestampNs = time.Unix(1700000001, 0).UnixNano()
	p.normalizeRADIUS("shared-source", []*data.CapturedPacket{remoteReply})
	require.NotNil(t, remoteReply.Radius)
	require.Equal(t, "unique", remoteReply.Radius.AssociationStatus, "live sibling association remains after replay EOF")
	require.NoError(t, p.Shutdown())
}

func TestNativeRADIUSMissingTimestampNeverCreatesUniqueAuthority(t *testing.T) {
	for _, competing := range []bool{false, true} {
		t.Run(map[bool]string{false: "untimed request", true: "untimed competing request taints timed request"}[competing], func(t *testing.T) {
			p, err := newTestProcessor(t, Config{ProcessorID: "radius-untimed", ListenAddr: "127.0.0.1:0"})
			require.NoError(t, err)
			packets := radiusOutputFixtures(t)
			at := time.Unix(100, 0)
			if competing {
				known := radiusClockNative(t, p, packets[0], at, "shared-source")
				require.Equal(t, radius.AssociationRequest, known.Association.Status)
			}
			missing := proto.Clone(packets[0]).(*data.CapturedPacket)
			if competing {
				missing.Data = append([]byte(nil), missing.Data...)
				missing.Data[46] ^= 0xff
			}
			synthetic := time.Time{}
			if competing {
				synthetic = at
			}
			unknown := radiusClockNative(t, p, missing, synthetic, "shared-source", true)
			require.NotEqual(t, radius.AssociationRequest, unknown.Association.Status)
			require.Equal(t, radius.Identity{}, unknown.Association.RequestInstanceID)
			response := radiusClockNative(t, p, packets[1], at.Add(time.Second), "shared-source")
			require.NotEqual(t, radius.AssociationUnique, response.Association.Status)
			require.Equal(t, radius.Identity{}, response.Association.RequestInstanceID)
		})
	}
}

func TestRemoteRADIUSWireZeroHasNoPhysicalAssociationAuthority(t *testing.T) {
	for _, competing := range []bool{false, true} {
		t.Run(map[bool]string{false: "unknown wire request", true: "unknown wire competitor"}[competing], func(t *testing.T) {
			p, err := newTestProcessor(t, Config{ProcessorID: "radius-wire-unknown", ListenAddr: "127.0.0.1:0"})
			require.NoError(t, err)
			packets := radiusOutputFixtures(t)
			at := time.Unix(1700000000, 0)
			if competing {
				known := proto.Clone(packets[0]).(*data.CapturedPacket)
				known.TimestampNs = at.UnixNano()
				p.normalizeRADIUS("same-peer", []*data.CapturedPacket{known})
				require.NotNil(t, known.Radius)
				require.Equal(t, "request", known.Radius.AssociationStatus)
			}
			missing := proto.Clone(packets[0]).(*data.CapturedPacket)
			missing.TimestampNs = 0
			if competing {
				missing.Data = append([]byte(nil), missing.Data...)
				missing.Data[46] ^= 0xff
			}
			p.normalizeRADIUS("same-peer", []*data.CapturedPacket{missing})
			require.NotNil(t, missing.Radius)
			require.NotEqual(t, "request", missing.Radius.AssociationStatus)
			require.Nil(t, missing.Radius.RequestInstanceId)
			reply := proto.Clone(packets[1]).(*data.CapturedPacket)
			reply.TimestampNs = at.Add(time.Second).UnixNano()
			p.normalizeRADIUS("same-peer", []*data.CapturedPacket{reply})
			require.NotNil(t, reply.Radius)
			require.NotEqual(t, "unique", reply.Radius.AssociationStatus)
			require.Nil(t, reply.Radius.RequestInstanceId)
		})
	}
}

func radiusClockNativeBatch(t *testing.T, raw *data.CapturedPacket, at time.Time, sourceID string) *source.PacketBatch {
	t.Helper()
	packet := gopacket.NewPacket(append([]byte(nil), raw.Data...), layers.LinkType(raw.LinkType), gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw.Data), Length: len(raw.Data)}
	e := pipeline.NewDecodedPacketEnvelope(packet, layers.LinkType(raw.LinkType))
	e.Source = pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, NodeID: sourceID, InterfaceName: raw.InterfaceName, InterfaceIndex: raw.InterfaceIndex, InputFile: "radius.pcapng", ObservationTime: at, ObservationTimeKnown: true}
	return &source.PacketBatch{SourceID: sourceID, HistoricalReplay: true, RADIUSSourceTrusted: true, MediaSourceTrusted: true, Envelopes: []*pipeline.PacketEnvelope{e}}
}

func TestNativeRADIUSFinalPacketProjectionRejectsRequestTimeAlias(t *testing.T) {
	for _, eventsEnabled := range []bool{false, true} {
		for _, wide := range []bool{false, true} {
			t.Run(map[bool]string{false: "packets only", true: "packets and events"}[eventsEnabled]+"/"+map[bool]string{false: "in range", true: "request below wire minimum"}[wide], func(t *testing.T) {
				p, err := newTestProcessor(t, Config{ProcessorID: "radius-output-clock", ListenAddr: "127.0.0.1:0", EventQueueSize: 16})
				require.NoError(t, err)
				sink := &collectingSink{}
				if eventsEnabled {
					require.NoError(t, p.RegisterEventSink(sink, events.KindRADIUS))
					require.NoError(t, p.eventDispatcher.Start(context.Background()))
				}
				output := p.subscriberManager.Add("packet-monitor")
				packets := radiusOutputFixtures(t)
				requestAt := time.Unix(1700000000, 0)
				if wide {
					requestAt = time.Unix(0, math.MinInt64).Add(-time.Nanosecond)
				}
				request := radiusClockNative(t, p, packets[0], requestAt, "shared-source")
				responseAt := requestAt.Add(2 * time.Nanosecond)
				batch := radiusClockNativeBatch(t, packets[1], responseAt, "shared-source")
				// Initial packet projection succeeds: the incompatible timestamp appears
				// only when native fallback association resolves during processBatch.
				_, err = batch.ToProtoBatchE()
				require.NoError(t, err)
				p.processBatch(batch)
				observation := batch.Envelopes[0].RADIUS
				require.NotNil(t, observation)
				require.Equal(t, radius.AssociationUnique, observation.Association.Status)
				require.Equal(t, request.Association.RequestInstanceID, observation.Association.RequestInstanceID)
				require.True(t, requestAt.Equal(observation.Association.RequestFirstSeen))
				require.True(t, responseAt.Equal(batch.Envelopes[0].CaptureTime))
				select {
				case delivered := <-output:
					require.False(t, wide, "an aliased request time must not escape onto packet outputs")
					require.Len(t, delivered.Packets, 1)
					require.Equal(t, "unique", delivered.Packets[0].Radius.AssociationStatus)
				default:
					require.True(t, wide, "in-range packet output must remain available")
				}
				if eventsEnabled {
					require.NoError(t, p.eventDispatcher.Close(context.Background()))
					sink.mu.Lock()
					defer sink.mu.Unlock()
					require.Len(t, sink.events, 1)
					require.Equal(t, events.KindRADIUS, sink.events[0].Kind())
					require.True(t, responseAt.Equal(sink.events[0].Envelope().Timestamp))
				}
			})
		}
	}
}

func TestPacketOnlyRADIUSNativeReplayAndRemoteLiveStaySeparate(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "radius-packet-only", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	require.Nil(t, p.eventRuntime)
	output := p.subscriberManager.Add("packet-monitor")
	packets := radiusOutputFixtures(t)
	received := func() *data.CapturedPacket {
		t.Helper()
		select {
		case batch := <-output:
			require.Len(t, batch.Packets, 1)
			return batch.Packets[0]
		default:
			t.Fatal("packet-only output missing")
			return nil
		}
	}
	p.processBatch(radiusClockNativeBatch(t, packets[0], time.Unix(100, 0), "same-peer"))
	request := received()
	require.Equal(t, "request", request.Radius.AssociationStatus)
	remote := proto.Clone(packets[0]).(*data.CapturedPacket)
	remote.TimestampNs = time.Unix(1700000000, 0).UnixNano()
	p.processBatch(source.FromProtoBatch(&data.PacketBatch{HunterId: "same-peer", Packets: []*data.CapturedPacket{remote}}))
	liveRequest := received()
	require.Equal(t, "request", liveRequest.Radius.AssociationStatus)
	p.processBatch(radiusClockNativeBatch(t, packets[1], time.Unix(101, 0), "same-peer"))
	response := received()
	require.Equal(t, "unique", response.Radius.AssociationStatus)
	require.True(t, proto.Equal(request.Radius.RequestInstanceId, response.Radius.RequestInstanceId))
	remoteReply := proto.Clone(packets[1]).(*data.CapturedPacket)
	remoteReply.TimestampNs = time.Unix(1700000001, 0).UnixNano()
	p.processBatch(source.FromProtoBatch(&data.PacketBatch{HunterId: "same-peer", Packets: []*data.CapturedPacket{remoteReply}}))
	liveResponse := received()
	require.Equal(t, "unique", liveResponse.Radius.AssociationStatus)
	require.True(t, proto.Equal(liveRequest.Radius.RequestInstanceId, liveResponse.Radius.RequestInstanceId))
}

//go:build processor || tap || all

package processor

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestPreparedFragmentedUDPCountsContributorsAndOneDNSMessage(t *testing.T) {
	name := strings.Repeat("x", 50) + ".example"
	dns := &layers.DNS{ID: 91, Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, dns))
	payload := buffer.Bytes()
	for _, tc := range []struct {
		name, owner        string
		vxlan, missingTime bool
	}{
		{"fixed IPv4 replay", "", false, false},
		{"owned IPv6 VXLAN replay", bestEffortPreparedOwnerPrefix + "udp", true, false},
		{"pcapng with a Simple Packet Block", bestEffortPreparedOwnerPrefix + "untimed", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, sink := preparedEventProcessor(t)
			t.Cleanup(func() { p.eventRuntime.Close(); require.NoError(t, p.eventDispatcher.Close(context.Background())) })
			var version uint32
			frames := eventfixture.UDPFragmentFrames(t, false, 33, 53, payload)
			ipBytes := 2*20 + 8 + len(payload)
			if tc.vxlan {
				version = 1
				inner, err := eventfixture.NetworkDatagram("192.0.2.3", "192.0.2.4", 40000, 53, payload, time.Unix(99, 37))
				require.NoError(t, err)
				vxlan := append([]byte{0x08, 0, 0, 0, 0, 0, 17, 0}, inner.Packet.Data()...)
				frames = eventfixture.UDPFragmentFrames(t, true, 33, 4789, vxlan)
				ipBytes = 2*(40+8) + 8 + len(vxlan)
			}
			open := &data.PacketBatch{HunterId: "file-edge", ProducerSessionId: "sender", CaptureEpoch: "transport"}
			wire := fragmentReplayWire(t, open, version, layers.LinkTypeEthernet, [][]byte{frames[1], frames[0]})
			if tc.missingTime {
				packet := wire.Packets[0]
				packet.OfflineProvenance.Context.Format = uint32(offline.CaptureFormatPCAPNG)
				packet.OfflineFragmentOriginals.Records[0].Capture.Timestamp = nil
			}
			batch, err := source.FromProtoBatchWithOfflineFragmentViewsE(wire, version)
			require.NoError(t, err)
			batch.CallAnalysisOwner = tc.owner
			projection, err := batch.ToProcessingProtoBatchE()
			require.NoError(t, err)
			env := batch.Envelopes[0]
			group := env.FragmentOriginals
			env.FragmentOriginals = nil
			require.ErrorContains(t, p.emitPreparedProtocolEvents(batch, projection.Packets), "verified file group")
			env.FragmentOriginals = group
			require.ErrorContains(t, p.eventRuntime.ObserveReceivedUDPFragments(eventanalysis.Source{}, projection.Packets[0], env.ReceivedUDPFragments), "verified live group")
			if !tc.missingTime {
				progress := env.Source.ObservationTime
				env.Source.ObservationTime = env.CaptureTime
				projectedTime := projection.Packets[0].OfflineProvenance.ObservationTime
				projectedTime.Seconds = env.CaptureTime.Unix()
				require.ErrorContains(t, p.emitPreparedProtocolEvents(batch, projection.Packets), "high-water")
				require.Zero(t, p.eventRuntime.Stats().Observed)
				require.Zero(t, p.packetDuplicates.Stats().Attempts)
				env.Source.ObservationTime = progress
				projectedTime.Seconds = progress.Unix()
			}
			require.NoError(t, p.emitPreparedProtocolEvents(batch, projection.Packets))
			require.EqualValues(t, 1, p.eventRuntime.Stats().Observed)
			require.EqualValues(t, 1, p.packetDuplicates.Stats().Attempts)
			if tc.owner != "" {
				require.NoError(t, p.eventRuntime.FinishPreparedCaptureForOwner(tc.owner))
			} else {
				require.NoError(t, p.eventRuntime.FinishPreparedCapture(env.Source.ObservationScope))
			}
			require.NoError(t, p.eventDispatcher.Flush(t.Context()))
			sink.mu.Lock()
			defer sink.mu.Unlock()
			require.Len(t, sink.events, 2)
			var sawDNS, sawConn bool
			for _, event := range sink.events {
				e := event.Envelope()
				require.Equal(t, env.Source.InputFile, e.Provenance.InputFile)
				require.Equal(t, env.Source.ObservationScope, e.Provenance.ObservationScope)
				switch ev := event.(type) {
				case events.DNSEvent:
					sawDNS = true
					require.Equal(t, name, ev.Query)
					require.EqualValues(t, 91, ev.TransactionID)
					require.True(t, env.CaptureTime.Equal(e.Timestamp))
				case events.ConnEvent:
					sawConn = true
					require.EqualValues(t, 2, ev.OriginPackets)
					require.EqualValues(t, ipBytes, ev.OriginIPBytes)
					require.EqualValues(t, len(payload), ev.OriginBytes)
					if tc.missingTime {
						require.True(t, e.Partial)
						require.Zero(t, ev.Duration)
					} else {
						require.Equal(t, time.Second, ev.Duration)
					}
					require.True(t, time.Unix(99, 37).Equal(e.Timestamp))
				}
			}
			require.True(t, sawDNS && sawConn)
		})
	}
}

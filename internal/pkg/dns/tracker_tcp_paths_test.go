//go:build all

package dns

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/google/gopacket"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

type nativeDNSPathRecorder struct{ packets []gopacket.Packet }

func (r *nativeDNSPathRecorder) Forward(info capture.PacketInfo) error {
	r.packets = append(r.packets, info.Packet)
	return nil
}
func (r *nativeDNSPathRecorder) HandlePacket(_ context.Context, e *pipeline.PacketEnvelope) pipeline.Result {
	r.packets = append(r.packets, e.Packet())
	return pipeline.Result{}
}
func (r *nativeDNSPathRecorder) Close(context.Context) error { return nil }

func TestNativeDNSProcessorAndSniffPathsFeedBeforeFiltering(t *testing.T) {
	for _, path := range []string{"processor", "sniff"} {
		t.Run(path, func(t *testing.T) {
			at := time.Unix(1000, 0)
			scope := trackerScope(t, "edge", "eth0")
			recorder := &nativeDNSPathRecorder{}
			var q *QueryTracker
			var feed func(gopacket.Packet)
			if path == "processor" {
				p, err := NewProcessor(recorder, ProcessorConfig{TrackQueries: true, DomainPatterns: []string{"never.matches"}})
				require.NoError(t, err)
				t.Cleanup(p.Stop)
				q = p.tracker
				feed = func(packet gopacket.Packet) {
					p.ProcessPacket(capture.PacketInfo{Packet: packet, Interface: "eth0", ObservationScope: scope})
				}
			} else {
				oldParser, oldTracker, oldPatterns, oldSink, oldAggregator, oldTunnel := dnsParser, dnsTracker, dnsDomainPatterns, dnsPacketSink, dnsAggregator, dnsTunneling
				oldViper := viper.GetViper()
				viper.Reset()
				viper.Set("sniff.quiet", true)
				t.Cleanup(func() {
					dnsParser, dnsTracker, dnsDomainPatterns, dnsPacketSink, dnsAggregator, dnsTunneling = oldParser, oldTracker, oldPatterns, oldSink, oldAggregator, oldTunnel
					viper.Reset()
					for key, value := range oldViper.AllSettings() {
						viper.Set(key, value)
					}
				})
				q = trackerFixture(t, TrackerConfig{})
				dnsTracker = q
				dnsParser = NewParser()
				dnsPacketSink = recorder
				dnsDomainPatterns = []string{"never.matches"}
				dnsAggregator = NewQueryAggregator(100)
				dnsTunneling = nil
				feed = func(packet gopacket.Packet) {
					processDNSEnvelope(captureadapter.FromPacketInfo(capture.PacketInfo{Packet: packet, Interface: "eth0", ObservationScope: scope}))
				}
			}
			feed(nativeDNSPacket(t, false, 100, true, nil, at))
			feed(nativeDNSPacket(t, true, 900, true, nil, at))
			query := nativeDNSFrame(t, false, 42)
			feed(nativeDNSPacket(t, false, 101, false, query[:1], at))
			feed(nativeDNSPacket(t, false, 102, false, query[1:], at))
			response := nativeDNSFrame(t, true, 42)
			feed(nativeDNSPacket(t, true, 901, false, response, at.Add(time.Millisecond)))
			require.Equal(t, uint64(2), q.Stats().TCP.Completed)
			require.Equal(t, uint64(1), q.Stats().Correlation.Correlated)
			require.Empty(t, recorder.packets, "excluded packet-local output must not disable framed correlation")
			// Disable positive filtering and deliver a single physical coalesced record.
			// Native analysis sees two messages while output retains one original record.
			if path == "sniff" {
				dnsDomainPatterns = nil
			} // processor constructed below to avoid exposing setters
			joined := append(nativeDNSFrame(t, false, 43), nativeDNSFrame(t, false, 44)...)
			packet := nativeDNSPacket(t, false, 101+uint32(len(query)), false, joined, at.Add(2*time.Millisecond))
			if path == "processor" {
				// Same capture owner; changing only the existing in-package pattern list.
				// The production API keeps this immutable for its configured capture.
				// q is retained by the processor closure.
				recorder2 := &nativeDNSPathRecorder{}
				p := &Processor{parser: NewParser(), tracker: q, forwarder: recorder2}
				p.ProcessPacket(capture.PacketInfo{Packet: packet, Interface: "eth0", ObservationScope: scope})
				require.Len(t, recorder2.packets, 1)
				require.Same(t, packet, recorder2.packets[0])
			} else {
				feed(packet)
				require.Len(t, recorder.packets, 1)
				require.Same(t, packet, recorder.packets[0])
			}
			require.Equal(t, uint64(4), q.Stats().TCP.Completed)
			q.Stop()
			require.Zero(t, q.Stats().RetainedBytes)
		})
	}
}

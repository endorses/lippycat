//go:build all

package hunt

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHuntVoIPFileReplayNegotiatedMediaAtProcessor(t *testing.T) {
	const hunterID = "negotiation-edge"
	const identity = "origin-rule"
	for _, setup := range []string{"reliable provisional offer", "delayed final offer"} {
		t.Run(setup, func(t *testing.T) {
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			expected := eventfixture.WriteNegotiatedVoIP(t, input, setup == "reliable provisional offer")
			cert, key := voipReplayCertificate(t, dir, hunterID)
			receiver := newVoIPReplayReceiver(t, dir, output, cert, key, &management.Filter{Id: identity, Type: management.FilterType_FILTER_SIP_USER, Pattern: "origin", Enabled: true}, &management.Filter{Id: "successor-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "successor", Enabled: true})
			batches := observeVoIPReplay(t, receiver)
			runVoIPFileReplay(t, hunterID, receiver.ListenAddr(), input, cert, key, 1)
			require.EqualValues(t, len(expected), receiver.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
			f, err := os.Open(output)
			require.NoError(t, err)
			defer func() { require.NoError(t, f.Close()) }()
			reader, err := pcapgo.NewReader(f)
			require.NoError(t, err)
			require.Equal(t, layers.LinkTypeEthernet, reader.LinkType())
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			for len(expected) > 0 {
				select {
				case batch := <-batches:
					for _, pkt := range batch.Packets {
						rec, ok := expected[string(pkt.Data)]
						require.True(t, ok, "unexpected or duplicated packet: %v", pkt.Metadata)
						delete(expected, string(pkt.Data))
						require.Equal(t, rec.CallID, pkt.Metadata.GetSip().GetCallId())
						require.Equal(t, []string{rec.RuleID}, pkt.MatchedFilterIds)
						if rec.Media {
							require.NotNil(t, pkt.Metadata.GetRtp())
							require.Empty(t, pkt.DirectMatchedFilterIds)
							require.Equal(t, []string{rec.RuleID}, pkt.InheritedMatchedFilterIds)
						} else {
							require.Equal(t, []string{rec.RuleID}, pkt.DirectMatchedFilterIds)
						}
						captured, err := packetwire.PacketOriginalCaptureTime(pkt)
						require.NoError(t, err)
						require.True(t, rec.Timestamp.Equal(captured))
						raw, ci, err := reader.ReadPacketData()
						require.NoError(t, err)
						require.Equal(t, pkt.Data, raw)
						require.Equal(t, len(raw), ci.CaptureLength)
						require.Equal(t, len(raw), ci.Length)
						require.True(t, captured.Equal(ci.Timestamp))
					}
				case <-ctx.Done():
					t.Fatalf("missing %d selected records at processor", len(expected))
				}
			}
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}

type voipConnectionSink struct {
	connections chan events.ConnEvent
	join        func()
}

func (s voipConnectionSink) HandleEvent(ctx context.Context, event events.Event) error {
	select {
	case s.connections <- event.(events.ConnEvent):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s voipConnectionSink) Flush(context.Context) error { return nil }
func (s voipConnectionSink) Close(context.Context) error { return nil }

func newVoIPConnectionReceiver(t *testing.T, dir, cert, key string, filters ...*management.Filter) (*processor.Processor, voipConnectionSink) {
	t.Helper()
	p, err := processor.New(processor.Config{ProcessorID: "receiver", ListenAddr: "127.0.0.1:0",
		FilterFile: filepath.Join(dir, "filters", "filters.yaml"), TLSEnabled: true, TLSClientAuth: true,
		TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key, EventIngressProfile: "memory_only", EventQueueSize: 128})
	require.NoError(t, err)
	sink := voipConnectionSink{connections: make(chan events.ConnEvent, 64)}
	require.NoError(t, p.RegisterEventSink(sink, events.KindConn))
	sink.join = startVoIPReplayProcessor(t, p, filters...)
	return p, sink
}

func TestHuntVoIPFileReplayNegotiatedConnectionsAtProcessor(t *testing.T) {
	const hunterID = "voip-events-edge"
	for _, setup := range []string{"provisional", "late"} {
		t.Run(setup, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "negotiation.pcap")
			expected := eventfixture.NegotiatedConnections(t, eventfixture.WriteNegotiatedVoIP(t, input, setup == "provisional"))
			cert, key := voipReplayCertificate(t, dir, hunterID)
			p, sink := newVoIPConnectionReceiver(t, dir, cert, key, &management.Filter{Id: "origin-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "origin", Enabled: true}, &management.Filter{Id: "successor-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "successor", Enabled: true})
			runVoIPFileReplay(t, hunterID, p.ListenAddr(), input, cert, key, 1, "--udp-only", "--forward-mode=events", "--event-delivery-profile=memory_only", "--event-spool-dir="+t.TempDir())
			sink.join()
			require.Zero(t, p.GetStats().TotalPacketsReceived)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			seen := map[string]bool{}
			for len(expected) > 0 {
				select {
				case ev := <-sink.connections:
					e := ev.Envelope()
					require.True(t, events.HasValidDeliveryIdentity(e))
					require.Equal(t, hunterID, e.NodeID)
					require.Equal(t, input, e.Provenance.InputFile)
					require.True(t, e.Partial)
					require.Equal(t, events.CaptureScopeFiltered, e.CaptureScope)
					require.EqualValues(t, 17, e.Flow.Protocol)
					require.Equal(t, "192.0.2.1", e.Flow.SourceAddress.String())
					require.Equal(t, "192.0.2.2", e.Flow.DestinationAddress.String())
					require.NotEmpty(t, e.UID)
					require.NotEmpty(t, e.CommunityID)
					require.False(t, seen[e.UID])
					seen[e.UID] = true
					idx := slices.IndexFunc(expected, func(c eventfixture.NegotiatedConnection) bool {
						return e.Flow.SourcePort == c.SourcePort && e.Flow.DestinationPort == c.DestinationPort && e.Timestamp.Equal(c.First)
					})
					require.NotEqual(t, -1, idx, "unexpected event %+v", e)
					c := expected[idx]
					require.Equal(t, c.Last.Sub(c.First), ev.Duration)
					require.Equal(t, c.OriginPackets, ev.OriginPackets)
					require.Equal(t, c.ResponsePackets, ev.ResponsePackets)
					require.Equal(t, c.OriginIPBytes, ev.OriginIPBytes)
					require.Equal(t, c.ResponseIPBytes, ev.ResponseIPBytes)
					expected = slices.Delete(expected, idx, idx+1)
				case <-ctx.Done():
					t.Fatalf("missing %d negotiated flow summaries: %v", len(expected), expected)
				}
			}
			require.Empty(t, sink.connections)
		})
	}
}

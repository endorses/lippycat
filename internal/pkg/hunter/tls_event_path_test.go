//go:build hunter || all

package hunter

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type tlsCompletedEventSink struct {
	mu     sync.Mutex
	hellos []events.TLSEvent
}

func (s *tlsCompletedEventSink) HandleEvent(_ context.Context, event events.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch e := event.(type) {
	case events.TLSEvent:
		s.hellos = append(s.hellos, e)
	case *events.TLSEvent:
		s.hellos = append(s.hellos, *e)
	}
	return nil
}
func (*tlsCompletedEventSink) Flush(context.Context) error { return nil }
func (*tlsCompletedEventSink) Close(context.Context) error { return nil }
func TestTLSEventHunterReconstructsBeforeSelectionOnConfiguredPorts(t *testing.T) {
	for _, mode := range []string{"split", "coalesced", "wrongport", "physically truncated"} {
		t.Run(mode, func(t *testing.T) {
			h, probe := eventCaptureAdmissionHunter(t)
			h.config.ForwardMode = "events"
			h.config.TLSEvents = &TLSEventConfig{Ports: []uint16{18443}}
			h.tlsEventSelector = &tlsEventSelector{hunter: h}
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			h.applicationFilter = af
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("SNI", management.FilterType_FILTER_TLS_SNI, "selected.test")}))
			sink := &tlsCompletedEventSink{}
			d, err := events.NewDispatcher(events.Config{QueueSize: 32})
			require.NoError(t, err)
			require.NoError(t, d.Register(sink))
			require.NoError(t, d.Start(h.ctx))
			runtime, err := eventanalysis.New(eventanalysis.Config{Policy: h.config.EventAnalysis, Dispatcher: d, TLS: h.config.TLSEvents.parserConfig(h.tlsEventSelector)})
			require.NoError(t, err)
			h.eventRuntime = runtime
			t.Cleanup(func() { runtime.Close(); require.NoError(t, d.Close(context.Background())) })
			seq := uint32(100)
			port := layers.TCPPort(18443)
			if mode == "wrongport" {
				port = 443
			}
			feed := func(syn bool, payload []byte) {
				info, err := eventfixture.SSHSegment(true, layers.TCP{SrcPort: 42000, DstPort: port, Seq: seq, SYN: syn, ACK: !syn}, payload, time.Unix(100, 0))
				require.NoError(t, err)
				if mode == "physically truncated" && !syn {
					info.Packet.Metadata().CaptureInfo.Length++
				}
				h.analyzeEventPacket(eventFixtureInActiveCapture(t, h, info))
				seq += uint32(len(payload))
				if syn {
					seq++
				}
			}
			feed(true, nil)
			hello := selectorECHHello("selected.test")
			if mode == "split" {
				feed(false, hello[:7])
				feed(false, hello[7:])
			} else {
				feed(false, append(append([]byte(nil), hello...), selectorECHHello("blocked.test")...))
			}
			runtime.EOF()
			require.NoError(t, d.Flush(context.Background()))
			sink.mu.Lock()
			defer sink.mu.Unlock()
			if mode == "wrongport" || mode == "physically truncated" {
				require.Empty(t, sink.hellos)
			} else {
				require.Len(t, sink.hellos, 1)
				require.Equal(t, "selected.test", sink.hellos[0].ServerName)
				require.EqualValues(t, 1, sink.hellos[0].ClientHelloCount)
			}
			require.Zero(t, probe.calls.Load(), "native completion must bypass packet-local processor admission")
		})
	}
}

func TestTLSEventRetentionRefusalReportsAnalysisWithoutPacketLoss(t *testing.T) {
	h, _ := eventCaptureAdmissionHunter(t)
	h.config.ForwardMode = "events"
	h.config.TLSEvents = &TLSEventConfig{Ports: []uint16{18443}}
	h.tlsEventSelector = &tlsEventSelector{hunter: h}
	policy := h.config.EventAnalysis.Clone()
	retention := policy.EffectiveReassembly()
	retention.MaxRetainedBytes = 1
	policy.Reassembly = &retention
	d, err := events.NewDispatcher(events.Config{QueueSize: 16})
	require.NoError(t, err)
	require.NoError(t, d.Start(h.ctx))
	runtime, err := eventanalysis.New(eventanalysis.Config{Policy: &policy, Dispatcher: d, TLS: h.config.TLSEvents.parserConfig(h.tlsEventSelector)})
	require.NoError(t, err)
	h.eventRuntime = runtime
	t.Cleanup(func() { runtime.Close(); require.NoError(t, d.Close(context.Background())) })
	info, err := eventfixture.SSHSegment(true, layers.TCP{SrcPort: 42000, DstPort: 18443, Seq: 100, SYN: true}, nil, time.Unix(100, 0))
	require.NoError(t, err)
	h.analyzeEventPacket(eventFixtureInActiveCapture(t, h, info))
	stats := runtime.ReassemblyRetentionStats()
	require.Positive(t, stats.Rejected)
	require.LessOrEqual(t, stats.Used, stats.Limit)
	require.Equal(t, stats.Rejected, h.statsCollector.ToProto(0).AnalysisLosses)
	require.Zero(t, h.statsCollector.GetDropped())
	runtime.Close()
	require.Zero(t, runtime.ReassemblyRetentionStats().Used)
}

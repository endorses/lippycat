//go:build hunter || all

package hunter

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/stretchr/testify/require"
)

type nativeTLSHarness struct {
	h         *Hunter
	filter    *ApplicationFilter
	processor *tlscapture.PacketProcessor
	batches   []*pipeline.PacketBatch
	buffer    *capture.PacketBuffer
	processed chan struct{}
	t         *testing.T
}

type nativeTLSPathProcessor struct {
	processor *tlscapture.PacketProcessor
	processed chan<- struct{}
}

func (p nativeTLSPathProcessor) ProcessPacket(info capture.PacketInfo) bool {
	result := p.processor.ProcessPacket(info)
	p.processed <- struct{}{}
	return result
}

func nativeTLSPath(t *testing.T, rules ...*management.Filter) *nativeTLSHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	require.NoError(t, af.UpdateFiltersChecked(rules))
	f := &nativeTLSHarness{filter: af, t: t, buffer: capture.NewPacketBuffer(ctx, 64), processed: make(chan struct{}, 64)}
	collector := stats.New()
	manager := forwarding.New(forwarding.Config{HunterID: "tls-native", BatchSize: 100, BatchTimeout: time.Hour, RequireCaptureProvenance: true, CaptureAllowed: func(time.Time) bool { return true }, ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true }, InitialCapturePolicy: []byte("tls-native-authority"), BatchSink: func(b *pipeline.PacketBatch) error { f.batches = append(f.batches, b); return nil }}, collector, mailForwardingBufferProvider{f.buffer}, ctx, nil)
	f.h = &Hunter{config: Config{HunterID: "tls-native"}, applicationFilter: af, packetProducer: manager, statsCollector: collector}
	f.processor, err = tlscapture.NewPacketProcessor(ctx, f.h, tlscapture.PacketProcessorConfig{MaxBytes: 64 << 20, MaxSessions: 100000, MaxApplicationBytes: 1 << 20, Ports: []uint16{18443}, MaxAge: 5 * time.Minute, ObservationClock: observationclock.NewReplay()})
	require.NoError(t, err)
	f.h.SetPacketProcessor(f.processor)
	manager.SetApplicationFilter(af)
	manager.SetPacketProcessor(nativeTLSPathProcessor{f.processor, f.processed})
	var workers sync.WaitGroup
	workers.Add(1)
	go manager.ForwardPackets(&workers)
	t.Cleanup(func() {
		cancel()
		workers.Wait()
		f.buffer.Close()
		f.processor.Close()
		require.NoError(t, manager.Close())
		require.Zero(t, f.processor.Stats().RetainedBytes)
		af.Close()
	})
	return f
}
func nativeTLSRule(id, name string) *management.Filter {
	return &management.Filter{Id: id, Type: management.FilterType_FILTER_TLS_SNI, Pattern: name, Enabled: true}
}
func nativeTLSOriginals(t *testing.T, chunks ...[]byte) []capture.PacketInfo {
	parts := []pop3NativePart{{syn: true}}
	for _, chunk := range chunks {
		parts = append(parts, pop3NativePart{text: string(chunk)})
	}
	return nativeTLSParts(t, parts)
}
func nativeTLSParts(t *testing.T, parts []pop3NativePart) []capture.PacketInfo {
	originals := pop3NativeOriginals(t, parts, 18443)
	for i := range originals {
		originals[i].ObservationTime = originals[i].Packet.Metadata().Timestamp
		originals[i].ObservationTimeKnown = true
	}
	return originals
}
func (f *nativeTLSHarness) feed(originals []capture.PacketInfo) {
	for _, info := range originals {
		require.True(f.t, f.buffer.Send(info))
	}
	for range originals {
		select {
		case <-f.processed:
		case <-time.After(time.Second):
			f.t.Fatal("native TLS capture queue did not drain")
		}
	}
}
func (f *nativeTLSHarness) output(originals []capture.PacketInfo) map[uint64]*pipeline.PacketEnvelope {
	require.NoError(f.t, f.processor.FinishCapture(context.Background()))
	f.h.packetProducer.SendBatch()
	var packets []*pipeline.PacketEnvelope
	for _, batch := range f.batches {
		require.Equal(f.t, []byte("tls-native-authority"), batch.SignedCapturePolicy)
		packets = append(packets, batch.Packets...)
	}
	return assertNativeSharedOriginalFacts(f.t, originals, packets)
}
func nativeTLSRecord(payload []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{22, 3, 3}, uint16(len(payload))), payload...)
}

func TestTLSNativeProducerEveryRecordSplitPreservesContributors(t *testing.T) {
	hello := selectorECHHello("selected.test")
	for split := 1; split < len(hello); split++ {
		t.Run(fmt.Sprint(split), func(t *testing.T) {
			f := nativeTLSPath(t, nativeTLSRule("sni", "selected.test"))
			originals := nativeTLSOriginals(t, hello[:split], hello[split:])
			f.feed(originals)
			seen := f.output(originals)
			require.Len(t, seen, 2)
			for _, sequence := range []uint64{1, 2} {
				e := seen[sequence]
				require.NotNil(t, e)
				require.Equal(t, []string{"sni"}, e.InheritedMatchedFilterIDs)
				require.Empty(t, e.DirectMatchedFilterIDs)
				require.NotNil(t, e.LocalSelection)
				require.Empty(t, e.CaptureSelectionProof)
			}
		})
	}
}

func TestTLSNativeProducerSharedHeaderWaitsForEveryHelloOwner(t *testing.T) {
	for _, mode := range []string{"matching", "disjoint", "unmatched", "incomplete"} {
		t.Run(mode, func(t *testing.T) {
			first := selectorECHHello("a.test")[5:]
			name := "a.test"
			if mode == "disjoint" {
				name = "b.test"
			}
			if mode == "unmatched" {
				name = "blocked.invalid"
			}
			second := selectorECHHello(name)[5:]
			record := nativeTLSRecord(append(append([]byte(nil), first...), second[:10]...))
			originals := nativeTLSOriginals(t, record, nativeTLSRecord(second[10:]))
			f := nativeTLSPath(t, nativeTLSRule("a", "a.test"), nativeTLSRule("b", "b.test"))
			f.feed(originals[:2])
			f.h.packetProducer.SendBatch()
			require.Empty(t, f.batches, "completed predecessor cannot authorize an indivisible original with a pending successor")
			if mode != "incomplete" {
				f.feed(originals[2:])
			}
			seen := f.output(originals)
			switch mode {
			case "unmatched", "incomplete":
				require.Empty(t, seen)
			case "matching":
				require.Len(t, seen, 2)
				require.Equal(t, []string{"a"}, seen[1].InheritedMatchedFilterIDs)
			case "disjoint":
				require.Len(t, seen, 2)
				require.Empty(t, seen[1].InheritedMatchedFilterIDs)
				require.Len(t, seen[1].LocalSelection.Owners, 2)
				require.Equal(t, []string{"b"}, seen[2].InheritedMatchedFilterIDs)
			}
		})
	}
}

func TestTLSNativeProducerOpaqueSuffixNeedsIndependentOriginalSelection(t *testing.T) {
	for _, direct := range []bool{false, true} {
		t.Run(fmt.Sprint(direct), func(t *testing.T) {
			raw := append(append([]byte(nil), selectorECHHello("selected.test")...), 23, 3, 3, 0, 1, 0xff)
			originals := nativeTLSOriginals(t, raw)
			rules := []*management.Filter{nativeTLSRule("sni", "selected.test")}
			if direct {
				rules = append(rules, &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: originals[1].Packet.NetworkLayer().NetworkFlow().Src().String(), Enabled: true})
			}
			f := nativeTLSPath(t, rules...)
			f.feed(originals)
			seen := f.output(originals)
			if direct {
				require.NotNil(t, seen[1])
				require.Equal(t, []string{"ip"}, seen[1].DirectMatchedFilterIDs)
			} else {
				require.Empty(t, seen)
			}
		})
	}
}

func TestTLSNativeProducerPolicyCannotReviveHistoricalPrefix(t *testing.T) {
	for _, mode := range []string{"predicate replaced", "capture replaced", "equivalent selection", "revoked before seal"} {
		t.Run(mode, func(t *testing.T) {
			rule := nativeTLSRule("sni", "selected.test")
			f := nativeTLSPath(t, rule)
			hello := selectorECHHello("selected.test")
			originals := nativeTLSOriginals(t, hello[:7], hello[7:])
			if mode == "revoked before seal" {
				f.feed(originals)
			} else {
				f.feed(originals[:2])
			}
			require.Empty(t, f.batches)
			switch mode {
			case "predicate replaced", "revoked before seal":
				require.NoError(t, f.filter.UpdateFiltersChecked(nil))
				if mode == "predicate replaced" {
					require.NoError(t, f.filter.UpdateFiltersChecked([]*management.Filter{rule}))
				}
			case "capture replaced":
				require.NoError(t, f.h.packetProducer.ApplyCapturePolicy([]byte("replacement"), func() error { return nil }))
			case "equivalent selection":
				require.NoError(t, f.h.packetProducer.ApplySelectionPolicy(func() error { return nil }))
			}
			if mode != "revoked before seal" {
				f.feed(originals[2:])
			}
			seen := f.output(originals)
			if mode == "equivalent selection" {
				require.Len(t, seen, 2)
			} else {
				require.Empty(t, seen)
			}
		})
	}
}

func TestTLSNativeProducerReverseCompletionCannotOvertakePendingOriginal(t *testing.T) {
	request := selectorECHHello("selected.test")
	body := make([]byte, 38)
	body[0], body[1], body[35], body[36] = 3, 3, 0x13, 1
	response := selectorHelloRecord(2, body)
	parsed := tlscapture.NewParser().ParsePayload(response)
	require.NotNil(t, parsed)
	require.NotEmpty(t, parsed.JA3SFingerprint)
	originals := nativeTLSParts(t, []pop3NativePart{{syn: true}, {server: true, syn: true}, {text: string(request[:9])}, {server: true, text: string(response)}, {text: string(request[9:])}})
	f := nativeTLSPath(t, nativeTLSRule("sni", "selected.test"), &management.Filter{Id: "server", Type: management.FilterType_FILTER_TLS_JA3S, Pattern: parsed.JA3SFingerprint, Enabled: true})
	f.feed(originals[:4])
	f.h.packetProducer.SendBatch()
	require.Empty(t, f.batches, "completed reverse hello cannot overtake an earlier unresolved original")
	f.feed(originals[4:])
	seen := f.output(originals)
	require.Len(t, seen, 3)
	require.Equal(t, []string{"sni"}, seen[2].InheritedMatchedFilterIDs)
	require.Equal(t, []string{"server"}, seen[3].InheritedMatchedFilterIDs)
	require.Equal(t, []string{"sni"}, seen[4].InheritedMatchedFilterIDs)
}

func TestTLSNativeProducerSharedHeaderConflictFencesPendingSuccessor(t *testing.T) {
	for _, direct := range []bool{false, true} {
		t.Run(fmt.Sprint(direct), func(t *testing.T) {
			first := selectorECHHello("selected.test")[5:]
			second := selectorECHHello("selected.test")[5:]
			record := nativeTLSRecord(append(append([]byte(nil), first...), second[:10]...))
			originals := nativeTLSOriginals(t, record, nativeTLSRecord(second[10:]))
			retrans := nativeMailRetransmission(t, originals[1], 0, 5, true)
			originals = nativeMailInsertRetransmission(originals, 2, retrans)
			for i := range originals {
				originals[i].ObservationTime = originals[i].Packet.Metadata().Timestamp
				originals[i].ObservationTimeKnown = true
			}
			rules := []*management.Filter{nativeTLSRule("sni", "selected.test")}
			if direct {
				rules = append(rules, &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: originals[1].Packet.NetworkLayer().NetworkFlow().Src().String(), Enabled: true})
			}
			f := nativeTLSPath(t, rules...)
			f.feed(originals[:2])
			f.h.packetProducer.SendBatch()
			if direct {
				require.NotEmpty(t, f.batches, "independent original admission precedes conflicting retransmission")
			} else {
				require.Empty(t, f.batches)
			}
			f.feed(originals[2:])
			seen := f.output(originals)
			if direct {
				require.NotNil(t, seen[3])
				require.Equal(t, []string{"ip"}, seen[3].DirectMatchedFilterIDs)
				require.Empty(t, seen[3].InheritedMatchedFilterIDs, "retired predecessor must not detach the successor's shared-header conflict evidence")
			} else {
				require.Empty(t, seen)
			}
		})
	}
}

func TestTLSNativeProducerECHSelectsOnlyCapturedOuterName(t *testing.T) {
	for _, tc := range []struct {
		name, outer, pattern string
		want                 bool
	}{
		{"outer", "cover.public.test", "cover.public.test", true},
		{"inner unavailable", "cover.public.test", "hidden.private.test", false},
		{"missing outer unavailable", "", "*", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hello := selectorECHHello(tc.outer)
			originals := nativeTLSOriginals(t, hello[:7], hello[7:])
			f := nativeTLSPath(t, nativeTLSRule("sni", tc.pattern))
			f.feed(originals)
			seen := f.output(originals)
			if tc.want {
				require.Len(t, seen, 2)
			} else {
				require.Empty(t, seen)
			}
		})
	}
}

func TestTLSNativeProducerOpaqueRecordCannotBridgePendingHello(t *testing.T) {
	for _, kind := range []byte{21, 23, 24} {
		t.Run(fmt.Sprint(kind), func(t *testing.T) {
			hello := selectorECHHello("selected.test")[5:]
			originals := nativeTLSOriginals(t, nativeTLSRecord(hello[:10]), []byte{kind, 3, 3, 0, 1, 0}, nativeTLSRecord(hello[10:]))
			f := nativeTLSPath(t, nativeTLSRule("sni", "selected.test"))
			f.feed(originals)
			require.Empty(t, f.output(originals), "a record interruption cannot turn separated plaintext fragments into a selected hello")
		})
	}
}

func TestTLSPacketAnalysisOriginalLossAvailabilityAndSaturation(t *testing.T) {
	f := nativeTLSPath(t)
	other := &Hunter{statsCollector: stats.New()}
	other.SetPacketProcessor(f.processor)
	require.Nil(t, other.statsCollector.ToProto(0).PacketAnalysisLostOriginalRecords)

	initial := f.h.statsCollector.ToProto(0)
	require.NotNil(t, initial.PacketAnalysisLostOriginalRecords)
	require.Zero(t, initial.GetPacketAnalysisLostOriginalRecords())
	f.h.RecordTLSLoss("retention", math.MaxUint64)
	f.h.SetPacketProcessor(nil)
	f.h.SetPacketProcessor(f.processor)
	f.h.RecordTLSLoss("retention", 1)
	current := f.h.statsCollector.ToProto(0)
	require.Equal(t, initial.CounterEpoch, current.CounterEpoch)
	require.Equal(t, uint64(math.MaxUint64), current.GetPacketAnalysisLostOriginalRecords())
	require.True(t, current.GetCountersSaturated())
	require.EqualValues(t, 2, current.AnalysisLosses)
	require.Zero(t, current.QueueLosses)
	require.Zero(t, current.PacketsDropped)
	require.Nil(t, current.DnsAnalysisLostOriginalRecords)
	require.Zero(t, initial.GetPacketAnalysisLostOriginalRecords())
}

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
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	hunterfilter "github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type nativeDNSHarness struct {
	h         *Hunter
	filter    *ApplicationFilter
	processor *dnscapture.PacketProcessor
	batches   []*pipeline.PacketBatch
	cancel    context.CancelFunc
	t         *testing.T
	buffer    *capture.PacketBuffer
	processed chan struct{}
}

func nativeDNSPath(t *testing.T, rules ...*management.Filter) *nativeDNSHarness {
	t.Helper()
	return nativeDNSPathWithConsumer(t, nil, rules...)
}

func nativeDNSPathWithConsumer(t *testing.T, beforePacket func(), rules ...*management.Filter) *nativeDNSHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	source := huntercapture.New(huntercapture.Config{HunterID: "dns-native", BufferSize: 64, SIPBufferSize: 32}, ctx)
	filters := hunterfilter.New("dns-native", source, nil)
	filters.SetApplicationFilterUpdater(af)
	require.NoError(t, filters.SetInitialFilters(rules))
	require.NoError(t, source.PrepareBuffer())
	f := &nativeDNSHarness{filter: af, cancel: cancel, t: t, buffer: source.GetPacketBuffer(), processed: make(chan struct{}, 64)}
	collector := stats.New()
	manager := forwarding.New(forwarding.Config{HunterID: "dns-native", BatchSize: 100, BatchTimeout: time.Hour, RequireCaptureProvenance: true, CaptureAllowed: filters.CaptureAllowed, ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true }, InitialCapturePolicy: []byte("dns-native-authority"), BatchSink: func(b *pipeline.PacketBatch) error { f.batches = append(f.batches, b); return nil }}, collector, source, ctx, nil)
	f.h = &Hunter{config: Config{HunterID: "dns-native"}, ctx: ctx, applicationFilter: af, captureManager: source, filterManager: filters, packetProducer: manager, statsCollector: collector}
	f.processor, err = dnscapture.NewPacketProcessor(ctx, f.h, dnscapture.PacketProcessorConfig{MaxBytes: 64 << 20, MaxSessions: 100000, Ports: []uint16{53}, MaxAge: 30 * time.Second, ObservationClock: observationclock.NewReplay()})
	require.NoError(t, err)
	processor := nativeDNSPathProcessor{PacketProcessor: f.processor, processed: f.processed, beforePacket: beforePacket}
	f.h.SetPacketProcessor(processor)
	filters.SetPolicyChangeCoordinator(f.h)
	manager.SetApplicationFilter(af)
	manager.SetPacketProcessor(processor)
	var workers sync.WaitGroup
	workers.Add(1)
	go manager.ForwardPackets(&workers)
	t.Cleanup(func() {
		cancel()
		workers.Wait()
		source.Stop()
		f.processor.Close()
		require.NoError(t, manager.Close())
		require.Zero(t, f.processor.Stats().RetainedBytes)
		af.Close()
	})
	return f
}
func nativeDNSFrame(t *testing.T, name string) []byte {
	t.Helper()
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, (&layers.DNS{ID: 71, Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}).SerializeTo(b, gopacket.SerializeOptions{FixLengths: true}))
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b.Bytes()))), b.Bytes()...)
}
func nativeDNSOriginals(t *testing.T, chunks ...[]byte) []capture.PacketInfo {
	parts := []pop3NativePart{{syn: true}}
	for _, chunk := range chunks {
		parts = append(parts, pop3NativePart{text: string(chunk)})
	}
	originals := pop3NativeOriginals(t, parts, 53)
	for i := range originals {
		originals[i].ObservationTime = originals[i].Packet.Metadata().Timestamp
		originals[i].ObservationTimeKnown = true
	}
	return originals
}
func (f *nativeDNSHarness) feed(originals []capture.PacketInfo) {
	for _, info := range originals {
		require.True(f.t, f.buffer.Send(info))
	}
	for range originals {
		select {
		case <-f.processed:
		case <-time.After(time.Second):
			f.t.Fatal("native DNS capture queue did not drain")
		}
	}
}
func (f *nativeDNSHarness) output(t *testing.T, originals []capture.PacketInfo) map[uint64]*pipeline.PacketEnvelope {
	t.Helper()
	require.NoError(t, f.processor.FinishCapture(context.Background()))
	f.h.packetProducer.SendBatch()
	var packets []*pipeline.PacketEnvelope
	for _, batch := range f.batches {
		require.Equal(t, []byte("dns-native-authority"), batch.SignedCapturePolicy)
		packets = append(packets, batch.Packets...)
	}
	return assertNativeSharedOriginalFacts(t, originals, packets)
}
func dnsNativeRule(id, name string) *management.Filter {
	return &management.Filter{Id: id, Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: name, Enabled: true}
}

func TestDNSNativeProducerEveryTCPFrameSplitPreservesContributors(t *testing.T) {
	frame := nativeDNSFrame(t, "selected.test")
	for split := 1; split < len(frame); split++ {
		t.Run(fmt.Sprint(split), func(t *testing.T) {
			f := nativeDNSPath(t, dnsNativeRule("dns", "selected.test"))
			originals := nativeDNSOriginals(t, frame[:split], frame[split:])
			f.feed(originals)
			seen := f.output(t, originals)
			require.Len(t, seen, 2)
			for _, sequence := range []uint64{1, 2} {
				e := seen[sequence]
				require.NotNil(t, e)
				require.Equal(t, []string{"dns"}, e.InheritedMatchedFilterIDs)
				require.Empty(t, e.DirectMatchedFilterIDs)
				require.NotNil(t, e.LocalSelection)
				require.Empty(t, e.CaptureSelectionProof, "ordinary DNS lifetimes never become signed wire authority")
				require.Len(t, e.LocalSelection.Owners, 1)
			}
			require.Zero(t, f.processor.Stats().RetainedBytes)
		})
	}
}
func TestDNSNativeProducerCoalescedOwnersAndIncompleteTail(t *testing.T) {
	for _, mode := range []string{"disjoint", "unmatched", "truncated", "truncated direct IP"} {
		t.Run(mode, func(t *testing.T) {
			first := nativeDNSFrame(t, "a.test")
			second := nativeDNSFrame(t, "b.test")
			rules := []*management.Filter{dnsNativeRule("a", "a.test"), dnsNativeRule("b", "b.test")}
			if mode == "unmatched" {
				second = nativeDNSFrame(t, "unselected.invalid")
			}
			if mode == "truncated" || mode == "truncated direct IP" {
				second = second[:len(second)-1]
			}
			original := nativeDNSOriginals(t, append(first, second...))
			if mode == "truncated direct IP" {
				rules = append(rules, &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: original[1].Packet.NetworkLayer().NetworkFlow().Src().String(), Enabled: true})
			}
			f := nativeDNSPath(t, rules...)
			f.feed(original)
			seen := f.output(t, original)
			status := f.h.statsCollector.ToProto(0)
			wantLost := uint64(0)
			if mode == "truncated" {
				wantLost = 1
			}
			require.Equal(t, wantLost, status.GetDnsAnalysisLostOriginalRecords())
			require.Zero(t, status.QueueLosses)
			if mode == "unmatched" || mode == "truncated" {
				require.Empty(t, seen)
				return
			}
			e := seen[1]
			require.NotNil(t, e)
			if mode == "disjoint" {
				require.Len(t, seen, 1)
				require.Empty(t, e.MatchedFilterIDs)
				require.Len(t, e.LocalSelection.Owners, 2)
			} else {
				require.Equal(t, []string{"ip"}, e.DirectMatchedFilterIDs)
			}
		})
	}
}
func TestDNSNativeProducerPolicyCannotReviveOrSealRevokedProof(t *testing.T) {
	for _, mode := range []string{"between fragments", "before batch seal"} {
		t.Run(mode, func(t *testing.T) {
			rule := dnsNativeRule("dns", "selected.test")
			f := nativeDNSPath(t, rule)
			frame := nativeDNSFrame(t, "selected.test")
			split := len(frame) / 2
			originals := nativeDNSOriginals(t, frame[:split], frame[split:])
			if mode == "between fragments" {
				f.feed(originals[:2])
			} else {
				f.feed(originals)
			}
			require.Empty(t, f.batches, "completed contributors still await batch sealing")
			if mode == "before batch seal" {
				// Exercise the deferred current-proof guard itself. Normal policy
				// publication deliberately seals already admitted output first.
				require.NoError(t, f.filter.UpdateFiltersChecked(nil))
			} else {
				require.NoError(t, f.h.packetProducer.ApplySelectionPolicy(func() error { return f.filter.UpdateFiltersChecked(nil) }))
			}
			if mode == "between fragments" {
				require.NoError(t, f.h.packetProducer.ApplySelectionPolicy(func() error { return f.filter.UpdateFiltersChecked([]*management.Filter{rule}) }))
				f.feed(originals[2:])
			}
			require.Empty(t, f.output(t, originals))
			require.Zero(t, f.processor.Stats().RetainedBytes)
		})
	}
}

func TestDNSNativePolicyPublicationProtectsBufferedAndSplitOriginals(t *testing.T) {
	for _, tc := range []struct {
		name     string
		selector string
		selected bool
	}{
		{name: "new predicate cannot select older contribution", selector: "added.test"},
		{name: "unchanged predicate retains selecting lifetime", selector: "stable.test", selected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			open := sync.OnceFunc(func() { close(release) })
			before := sync.OnceFunc(func() {
				close(started)
				<-release
			})
			stable := dnsNativeRule("stable", "stable.test")
			f := nativeDNSPathWithConsumer(t, before, stable)
			t.Cleanup(open)
			newFrame := nativeDNSFrame(t, "added.test")
			pending := nativeDNSFrame(t, tc.selector)
			split := len(pending) / 2
			// Queue one complete new-only frame and a partial message before
			// publication while the actual native processor holds the consumer.
			originals := nativeDNSOriginals(t, newFrame, pending[:split], pending[split:], newFrame)
			require.True(t, f.buffer.Send(originals[0]))
			<-started
			for _, packet := range originals[1:3] {
				require.True(t, f.buffer.Send(packet))
			}
			added := dnsNativeRule("added", "added.test")
			require.NoError(t, f.h.filterManager.SetInitialFilters([]*management.Filter{stable, added}))
			publication := make(chan error, 1)
			go func() { publication <- f.h.filterManager.ApplyPendingInitialE() }()
			shutdownPolicyWaitBlocked(t, "(*PacketBuffer).waitDrain", "(*Hunter).ApplyApplicationPolicyChange")
			open()
			require.NoError(t, <-publication)
			for range 3 {
				<-f.processed
			}
			f.feed(originals[3:])
			seen := f.output(t, originals)
			require.NotNil(t, seen[4])
			require.Equal(t, []string{"added"}, seen[4].InheritedMatchedFilterIDs)
			if tc.selected {
				require.Len(t, seen, 3)
				for _, sequence := range []uint64{2, 3} {
					require.NotNil(t, seen[sequence])
					require.Equal(t, []string{"stable"}, seen[sequence].InheritedMatchedFilterIDs)
				}
			} else {
				require.Len(t, seen, 1)
			}
		})
	}
}

func TestDNSNativeProducerCancellationReleasesAcceptedOutputAndPartialState(t *testing.T) {
	f := nativeDNSPath(t, dnsNativeRule("dns", "selected.test"))
	frame := nativeDNSFrame(t, "selected.test")
	originals := nativeDNSOriginals(t, frame, frame[:3])
	f.feed(originals)
	require.Positive(t, f.processor.Stats().RetainedBytes)
	f.cancel()
	f.processor.Close()
	require.NoError(t, f.h.packetProducer.Close())
	require.Zero(t, f.processor.Stats().RetainedBytes)
	require.Zero(t, f.processor.Stats().RetainedPackets)
}

type nativeDNSPathProcessor struct {
	*dnscapture.PacketProcessor
	processed    chan struct{}
	beforePacket func()
}

func (p nativeDNSPathProcessor) ProcessPacket(info capture.PacketInfo) bool {
	if p.beforePacket != nil {
		p.beforePacket()
	}
	p.PacketProcessor.ProcessPacket(info)
	p.processed <- struct{}{}
	return false
}

func TestDNSNativeProducerResponseCannotOvertakePendingRequest(t *testing.T) {
	request := nativeDNSFrame(t, "selected.test")
	response := append([]byte(nil), request...)
	response[4] |= 0x80 // DNS QR; the TCP length prefix remains physical framing.
	split := len(request) / 2
	originals := pop3NativeOriginals(t, []pop3NativePart{{syn: true}, {text: string(request[:split])}, {server: true, text: string(response)}, {text: string(request[split:])}}, 53)
	for i := range originals {
		originals[i].ObservationTime = originals[i].Packet.Metadata().Timestamp
		originals[i].ObservationTimeKnown = true
	}
	f := nativeDNSPath(t, dnsNativeRule("dns", "selected.test"))
	f.feed(originals[:3])
	f.h.packetProducer.SendBatch()
	require.Empty(t, f.batches, "completed reverse message must wait behind unresolved earlier original")
	f.feed(originals[3:])
	seen := f.output(t, originals)
	require.Len(t, seen, 3)
	for _, sequence := range []uint64{1, 2, 3} {
		require.NotNil(t, seen[sequence])
		require.Equal(t, []string{"dns"}, seen[sequence].InheritedMatchedFilterIDs)
	}
}

func TestDNSNativeProducerIndependentIPCannotOvertakeEarlierPendingStream(t *testing.T) {
	frame := nativeDNSFrame(t, "selected.test")
	split := len(frame) / 2
	originals := nativeDNSOriginals(t, frame[:split], frame[split:])
	other := nativeDNSOriginals(t)[0]
	sourceIP := []byte{198, 51, 100, 99}
	ip := *other.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	ip.SrcIP = sourceIP
	tcp := *other.Packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
	eth := *other.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = other.Packet.Metadata().CaptureInfo
	packet.Metadata().CaptureLength = len(buffer.Bytes())
	packet.Metadata().Length = len(buffer.Bytes())
	other.Packet = packet
	originals = nativeMailInsertRetransmission(originals, 2, other)
	for i := range originals {
		originals[i].ObservationTime = originals[i].Packet.Metadata().Timestamp
		originals[i].ObservationTimeKnown = true
	}
	f := nativeDNSPath(t, dnsNativeRule("dns", "selected.test"), &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "198.51.100.99", Enabled: true})
	f.feed(originals[:3])
	f.h.packetProducer.SendBatch()
	require.Empty(t, f.batches, "independent IP authority does not change capture order")
	f.feed(originals[3:])
	seen := f.output(t, originals)
	require.Len(t, seen, 3)
	require.Equal(t, []string{"ip"}, seen[2].DirectMatchedFilterIDs)
	require.Equal(t, []string{"dns"}, seen[1].InheritedMatchedFilterIDs)
	require.Equal(t, []string{"dns"}, seen[3].InheritedMatchedFilterIDs)
}

func TestDNSNativeProducerCaptureBoundaryCannotBorrowEarlierPrefix(t *testing.T) {
	for _, captureChange := range []bool{false, true} {
		t.Run(map[bool]string{false: "unchanged selection lifetime", true: "capture generation replacement"}[captureChange], func(t *testing.T) {
			f := nativeDNSPath(t, dnsNativeRule("dns", "selected.test"))
			frame := nativeDNSFrame(t, "selected.test")
			split := len(frame) / 2
			originals := nativeDNSOriginals(t, frame[:split], frame[split:])
			f.feed(originals[:2])
			token := f.filter.selectionFingerprints["dns"]
			if captureChange {
				require.NoError(t, f.h.packetProducer.ApplyCapturePolicy([]byte("dns-native-replacement"), func() error { return nil }))
			} else {
				require.NoError(t, f.h.packetProducer.ApplySelectionPolicy(func() error { return nil }))
			}
			require.Equal(t, token, f.filter.selectionFingerprints["dns"], "capture boundary test must keep ordinary predicate unchanged")
			f.feed(originals[2:])
			seen := f.output(t, originals)
			if captureChange {
				require.Empty(t, seen, "new capture authority cannot borrow a previous generation's prefix")
			} else {
				require.Len(t, seen, 2, "selection publication with unchanged predicate preserves native owner")
			}
			require.Zero(t, f.processor.Stats().RetainedBytes)
		})
	}
}

func TestDNSPacketHunterExpirySeparatesOriginalsFromEventQueue(t *testing.T) {
	frame := nativeDNSFrame(t, "selected.test")
	originals := nativeDNSOriginals(t, frame, frame[:8])
	f := nativeDNSPath(t, dnsNativeRule("dns", "selected.test"))
	start := f.h.statsCollector.ToProto(0)
	require.NotNil(t, start.DnsAnalysisLostOriginalRecords)
	require.Zero(t, start.GetDnsAnalysisLostOriginalRecords())
	f.feed(originals)
	require.NoError(t, f.processor.AdvanceReplayObservation(originals[2].ObservationTime.Add(time.Minute)))
	seen := f.output(t, originals)
	require.Len(t, seen, 1)
	require.NotNil(t, seen[1])
	require.EqualValues(t, 1, f.processor.Stats().LostPackets)
	status := f.h.statsCollector.ToProto(0)
	require.EqualValues(t, 1, status.GetDnsAnalysisLostOriginalRecords())
	require.Positive(t, status.AnalysisLosses)
	require.Zero(t, status.QueueLosses)
	require.Zero(t, status.PacketsDropped)
	require.Len(t, f.batches, 1)
	batch := f.batches[0].Stats
	require.True(t, batch.DnsAnalysisLostOriginalRecordsKnown)
	require.Equal(t, status.CounterEpoch, batch.CounterEpoch)
	require.Equal(t, status.GetDnsAnalysisLostOriginalRecords(), batch.DnsAnalysisLostOriginalRecords)
	require.Zero(t, start.GetDnsAnalysisLostOriginalRecords())
}

func TestDNSPacketHunterLossAvailabilityFollowsReportingOwner(t *testing.T) {
	h := &Hunter{statsCollector: stats.New()}
	other := &Hunter{statsCollector: stats.New()}
	owner, err := dnscapture.NewPacketProcessor(t.Context(), h, dnscapture.PacketProcessorConfig{
		MaxBytes: 64 << 20, MaxSessions: 4, Ports: []uint16{53}, MaxAge: time.Second,
	})
	require.NoError(t, err)
	t.Cleanup(owner.Close)
	require.Nil(t, h.statsCollector.ToProto(0).DnsAnalysisLostOriginalRecords)
	other.SetPacketProcessor(owner)
	require.Nil(t, other.statsCollector.ToProto(0).DnsAnalysisLostOriginalRecords)
	h.SetPacketProcessor(owner)
	first := h.statsCollector.ToProto(0)
	require.NotNil(t, first.DnsAnalysisLostOriginalRecords)
	require.Zero(t, first.GetDnsAnalysisLostOriginalRecords())

	h.RecordDNSLoss("retention", math.MaxUint64)
	h.SetPacketProcessor(nil)
	h.SetPacketProcessor(owner)
	h.RecordDNSLoss("retention", 1)
	current := h.statsCollector.ToProto(0)
	require.Equal(t, first.CounterEpoch, current.CounterEpoch)
	require.Equal(t, uint64(math.MaxUint64), current.GetDnsAnalysisLostOriginalRecords())
	require.True(t, current.GetCountersSaturated())
	require.EqualValues(t, 2, current.AnalysisLosses)
	require.Zero(t, current.QueueLosses)
	require.Zero(t, current.PacketsDropped)
	require.Zero(t, first.GetDnsAnalysisLostOriginalRecords())
}

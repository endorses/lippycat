//go:build hunter || all

package hunter

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

// mailPublicationProbe observes the existing selecting boundary, without
// pausing parser workers or introducing a production test hook. Each generation
// drains originals synchronously. When its third completed-owner selection is
// reached, earlier selected originals have already crossed its forwarding path.
// A processor-wide publisher must have parked those earlier publications if an
// older original in a different generation is still unresolved.
type mailPublicationProbe struct {
	*Hunter
	subject string
	calls   atomic.Uint32
	ready   chan struct{}
}

func (p *mailPublicationProbe) SelectMailOriginalOwners(snapshot email.MailSelectionSnapshot, owners []email.MailOwnerSelection, limit int) (email.MailSelectedContribution, error) {
	selected, err := p.Hunter.SelectMailOriginalOwners(snapshot, owners, limit)
	if err != nil || selected.ForwardRetained == nil {
		return selected, err
	}
	for _, owner := range owners {
		if owner.Metadata != nil && owner.Metadata.Subject == p.subject {
			if p.calls.Add(1) == 3 {
				close(p.ready)
			}
			break
		}
	}
	return selected, nil
}

func newMailPublicationHarness(t *testing.T, filters []*management.Filter, subject string, limits email.MailBufferConfig, local ...*email.ContentFilter) (*nativeSharedMailHarness, *mailPublicationProbe) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	collector := stats.New()
	buffer := capture.NewPacketBuffer(ctx, 64)
	batches := make(chan *pipeline.PacketBatch, 64)
	manager := forwarding.New(forwarding.Config{HunterID: "native-shared", BatchSize: 1, BatchTimeout: time.Hour, RequireCaptureProvenance: true,
		CaptureAllowed: func(time.Time) bool { return true }, ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true }, InitialCapturePolicy: []byte("native-shared-lifetime"),
		BatchSink: func(batch *pipeline.PacketBatch) error { batches <- batch; return nil }}, collector, mailForwardingBufferProvider{buffer}, ctx, nil)
	filter, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	require.NoError(t, filter.UpdateFiltersChecked(filters))
	probe := &mailPublicationProbe{Hunter: &Hunter{config: Config{HunterID: "native-shared"}, packetProducer: manager, applicationFilter: filter, statsCollector: collector}, subject: subject, ready: make(chan struct{})}
	var content *email.ContentFilter
	if len(local) > 0 {
		content = local[0]
	}
	processor, err := email.NewNativeMailPacketProcessorChecked(ctx, probe, content, email.SMTPStreamFactoryConfig{CaptureBody: true, HunterBuffer: limits}, email.NativeMailProtocols{SMTP: []uint16{25, 587}, POP3: []uint16{110}, IMAP: []uint16{143}})
	require.NoError(t, err)
	processed := make(chan struct{}, 64)
	manager.SetPacketProcessor(selectedMailPathProcessor{processor, processed})
	var workers sync.WaitGroup
	workers.Add(1)
	go manager.ForwardPackets(&workers)
	t.Cleanup(func() {
		cancel()
		workers.Wait()
		processor.Close()
		buffer.Close()
		require.NoError(t, manager.Close())
		filter.Close()
	})
	return &nativeSharedMailHarness{buffer, processor, manager, batches, processed, filter}, probe
}

type mailPublicationFixture struct {
	originals []capture.PacketInfo
	pause     int
	selected  []int
	subject   string
}

// Start with the existing protocol fixtures. Only the incomplete variants omit
// terminal message bytes; rebuilding sequence numbers prevents a synthetic TCP
// gap from substituting for an honestly unfinished parser transaction.
func mailPublicationFixtureFor(t *testing.T, protocol, outcome, label string) mailPublicationFixture {
	t.Helper()
	var fixture mailPublicationFixture
	switch protocol {
	case "smtp":
		fixture.subject = "selected-" + label
		fixture.originals, _ = nativeSharedMailOriginals(t, []string{fixture.subject})
		fixture.pause, fixture.selected = 5, []int{3, 4, 5, 6}
	case "pop3":
		fixture.originals = pop3NativeExchange(t)
		fixture.pause, fixture.selected, fixture.subject = 7, []int{5, 6, 7}, "selected subject"
	case "imap":
		fixture.originals = imapNativeFetch(t, "OK")
		fixture.pause, fixture.selected, fixture.subject = 7, []int{5, 6, 7}, "selected folded"
	default:
		t.Fatalf("unsupported publication fixture %q", protocol)
	}
	if outcome == "selected" {
		return fixture
	}
	var rewritten []capture.PacketInfo
	sequences := [2]uint32{1000, 9000}
	for i, original := range fixture.originals {
		tcp := *original.Packet.TransportLayer().(*layers.TCP)
		payload := string(tcp.Payload)
		if outcome == "nonmatch" {
			payload = strings.ReplaceAll(payload, "selected", "rejected")
		} else if outcome == "incomplete" {
			if protocol == "smtp" && i == 6 || protocol == "imap" && i == 7 {
				continue // No SMTP final reply or IMAP tagged completion was captured.
			}
			if protocol == "smtp" && i == 5 || protocol == "pop3" && i == 7 {
				payload = strings.TrimSuffix(payload, ".\r\n")
			}
		}
		direction := 0
		if tcp.SrcPort == 25 || tcp.SrcPort == 110 || tcp.SrcPort == 143 {
			direction = 1
		}
		tcp.Seq, tcp.Ack = sequences[direction], sequences[1-direction]
		eth := *original.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
		ip := *original.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
		wire := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(payload)))
		packet := gopacket.NewPacket(wire.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
		packet.Metadata().CaptureInfo = original.Packet.Metadata().CaptureInfo
		packet.Metadata().CaptureLength, packet.Metadata().Length = len(wire.Bytes()), len(wire.Bytes())
		original.Packet = packet
		rewritten = append(rewritten, original)
		sequences[direction] += uint32(len(payload))
		if tcp.SYN || tcp.FIN {
			sequences[direction]++
		}
	}
	fixture.originals, fixture.selected = rewritten, nil
	return fixture
}

func interleaveMailPublicationFixtures(first, later mailPublicationFixture) ([]capture.PacketInfo, []uint64) {
	result := append([]capture.PacketInfo(nil), first.originals[:first.pause]...)
	result = append(result, later.originals...)
	result = append(result, first.originals[first.pause:]...)
	var selected []uint64
	for _, index := range first.selected {
		position := index
		if index >= first.pause {
			position += len(later.originals)
		}
		selected = append(selected, uint64(position))
	}
	for _, index := range later.selected {
		selected = append(selected, uint64(first.pause+index))
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i] < selected[j] })
	at := time.Now()
	for i := range result {
		result[i].SourceSequence = uint64(i)
		result[i].Packet.Metadata().Timestamp = at.Add(time.Duration(i) * time.Millisecond)
	}
	return result, selected
}

func awaitMailPublicationProbe(t *testing.T, probe *mailPublicationProbe) {
	t.Helper()
	select {
	case <-probe.ready:
	case <-time.After(3 * time.Second):
		t.Fatal("later completed generation did not reach its third original-selection callback")
	}
}

func finishMailPublication(t *testing.T, h *nativeSharedMailHarness) []*pipeline.PacketEnvelope {
	t.Helper()
	require.Eventually(t, func() bool { return h.processor.GetBufferStats().ActiveBuffers == 0 }, 3*time.Second, time.Millisecond, "all parser generations and queued publications must retire")
	h.manager.SendBatch()
	var packets []*pipeline.PacketEnvelope
	for len(h.batches) > 0 {
		batch := <-h.batches
		require.Equal(t, []byte("native-shared-lifetime"), batch.SignedCapturePolicy)
		packets = append(packets, batch.Packets...)
	}
	state := h.processor.GetBufferStats()
	require.Zero(t, state.RetainedBytes)
	require.Zero(t, state.TotalPackets)
	require.Zero(t, state.InFlightPackets)
	require.Zero(t, state.RetainedMetadataBytes)
	require.Zero(t, state.RetainedSelectionBytes)
	require.Zero(t, state.InFlightContentBytes)
	require.Zero(t, state.GraphOriginals)
	require.Zero(t, state.GraphOwners)
	require.Zero(t, state.GraphLeases)
	require.Zero(t, state.InFlightAdmissionPackets)
	return packets
}

func TestNativeMailPublicationOrdersAcrossProtocolGenerations(t *testing.T) {
	for _, firstProtocol := range []string{"smtp", "pop3", "imap"} {
		for _, laterProtocol := range []string{"smtp", "pop3", "imap"} {
			if firstProtocol == laterProtocol {
				continue
			}
			for _, outcome := range []string{"selected", "nonmatch", "incomplete"} {
				t.Run(firstProtocol+" before "+laterProtocol+"/"+outcome, func(t *testing.T) {
					first := mailPublicationFixtureFor(t, firstProtocol, outcome, "first")
					later := mailPublicationFixtureFor(t, laterProtocol, "selected", "later")
					originals, expected := interleaveMailPublicationFixtures(first, later)
					h, probe := newMailPublicationHarness(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected*")}, later.subject, email.MailBufferConfig{})
					prefix := first.pause + len(later.originals)
					h.feed(t, originals[:prefix])
					awaitMailPublicationProbe(t, probe)
					require.Empty(t, h.batches, "a completed later generation cannot overtake an earlier unresolved physical original")
					h.feed(t, originals[prefix:])
					packets := finishMailPublication(t, h)
					seen := assertNativeSharedOriginalFacts(t, originals, packets)
					var actual []uint64
					for _, packet := range packets {
						actual = append(actual, packet.Source.LogicalSequence)
					}
					require.Equal(t, expected, actual)
					require.Len(t, seen, len(expected))
				})
			}
		}
	}
}

func TestNativeMailPublicationRechecksQueuedPredicateLifetime(t *testing.T) {
	for _, readd := range []bool{false, true} {
		t.Run(fmt.Sprintf("readd=%t", readd), func(t *testing.T) {
			first := mailPublicationFixtureFor(t, "smtp", "selected", "first")
			later := mailPublicationFixtureFor(t, "imap", "selected", "later")
			originals, _ := interleaveMailPublicationFixtures(first, later)
			rule := nativeSharedSubjectRule("subject", "selected*")
			h, probe := newMailPublicationHarness(t, []*management.Filter{rule}, later.subject, email.MailBufferConfig{})
			prefix := first.pause + len(later.originals)
			h.feed(t, originals[:prefix])
			awaitMailPublicationProbe(t, probe)
			require.Empty(t, h.batches)
			require.NoError(t, h.filter.UpdateFiltersChecked(nil))
			if readd {
				require.NoError(t, h.filter.UpdateFiltersChecked([]*management.Filter{rule}))
			}
			h.feed(t, originals[prefix:])
			require.Empty(t, finishMailPublication(t, h), "parked completed proofs cannot retain withdrawn or replacement authority")
		})
	}
}

func TestNativeMailPublicationKeepsIndependentOriginalAuthority(t *testing.T) {
	first := mailPublicationFixtureFor(t, "smtp", "incomplete", "first")
	later := mailPublicationFixtureFor(t, "imap", "selected", "later")
	originals, _ := interleaveMailPublicationFixtures(first, later)
	ip := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: originals[0].Packet.NetworkLayer().NetworkFlow().Src().String(), Enabled: true}
	h := newNativeSharedMailHarnessBatch(t, []*management.Filter{ip}, nil, 1, "all")
	h.feed(t, originals)
	packets := finishMailPublication(t, h)
	seen := assertNativeSharedOriginalFacts(t, originals, packets)
	require.Len(t, seen, len(originals), "unavailable application facts cannot revoke independently selected complete physical originals")
	for _, packet := range packets {
		require.Equal(t, []string{"ip"}, packet.DirectMatchedFilterIDs)
	}
}

func TestNativeMailPublicationPreservesIndependentOriginalsAfterParserFailure(t *testing.T) {
	for _, mode := range []string{"current IP", "withdrawn IP", "mandatory local subject"} {
		t.Run(mode, func(t *testing.T) {
			first := mailPublicationFixtureFor(t, "smtp", "selected", "first")
			// This marker overflows the actual native IMAP literal parser. Its
			// complete physical TCP record still has independently captured IP
			// authority; no reconstructed or completed-message bytes are invented.
			malformed := mailPublicationFixture{originals: pop3NativeOriginals(t, []pop3NativePart{
				{syn: true}, {server: true, syn: true}, {server: true, text: "* OK ready\r\n"},
				{text: "a1 FETCH 1 BODY[]\r\n"}, {server: true, text: "* 1 FETCH (BODY[] {18446744073709551616}\r\n"},
			}, 143)}
			originals, completed := interleaveMailPublicationFixtures(first, malformed)
			rule := nativeSharedSubjectRule("subject", "selected*")
			var local *email.ContentFilter
			if mode == "mandatory local subject" {
				local = email.NewContentFilter(email.ContentFilterConfig{SubjectPatterns: []string{"selected-first"}})
			}
			h, _ := newMailPublicationHarness(t, []*management.Filter{rule}, "", email.MailBufferConfig{}, local)
			h.feed(t, originals[:first.pause])
			ip := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: malformed.originals[0].Packet.NetworkLayer().NetworkFlow().Src().String(), Enabled: true}
			require.NoError(t, h.filter.UpdateFiltersChecked([]*management.Filter{rule, ip}))
			frontier := first.pause + len(malformed.originals)
			h.feed(t, originals[first.pause:frontier])
			require.Eventually(t, func() bool { return h.processor.GetBufferStats().AbortedSessions == 1 }, 3*time.Second, time.Millisecond, "the actual malformed native parser must report its failure")
			require.Empty(t, h.batches, "later independent originals stay behind the unresolved earlier physical original")
			if mode == "withdrawn IP" {
				require.NoError(t, h.filter.UpdateFiltersChecked([]*management.Filter{rule}))
			}
			h.feed(t, originals[frontier:])
			// Reader EOF retires the failed generation's barrier without
			// introducing uncaptured teardown originals into the fixture.
			require.NoError(t, h.processor.FinishCapture(t.Context()))
			packets := finishMailPublication(t, h)
			assertNativeSharedOriginalFacts(t, originals, packets)
			expected := completed
			if mode == "current IP" {
				// Only the historical prefix keeps its original subject-only
				// proof. Every later physical record captured the IP alternative.
				expected = []uint64{3, 4}
				for i := first.pause; i < len(originals); i++ {
					expected = append(expected, uint64(i))
				}
			}
			var actual []uint64
			for _, packet := range packets {
				actual = append(actual, packet.Source.LogicalSequence)
				if mode == "current IP" && packet.Source.LogicalSequence >= uint64(first.pause) {
					require.Equal(t, []string{"ip"}, packet.DirectMatchedFilterIDs)
				}
			}
			require.Equal(t, expected, actual)
			require.EqualValues(t, 1, h.processor.GetBufferStats().AbortedSessions)
		})
	}
}

func TestNativeMailPublicationBoundedRefusalReleasesOrderCustody(t *testing.T) {
	first := mailPublicationFixtureFor(t, "smtp", "selected", "first")
	later := mailPublicationFixtureFor(t, "pop3", "selected", "later")
	originals, _ := interleaveMailPublicationFixtures(first, later)
	h, _ := newMailPublicationHarness(t, []*management.Filter{nativeSharedSubjectRule("subject", "selected*")}, later.subject, email.MailBufferConfig{MaxPackets: 3, MaxSessionPackets: 3})
	h.feed(t, originals)
	packets := finishMailPublication(t, h)
	assertNativeSharedOriginalFacts(t, originals, packets)
	state := h.processor.GetBufferStats()
	require.Positive(t, state.RejectedPackets)
	require.Positive(t, state.LostPackets)
}

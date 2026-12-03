//go:build hunter || all

package hunter

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// Every DATA body has an earlier, captured approval. The shared client original
// terminates one body and starts the next transaction; the next approval belongs
// to a later server original, rather than being synthesized by the parser.
func nativeSharedMailOriginals(t *testing.T, subjects []string) ([]capture.PacketInfo, map[uint64]bool) {
	t.Helper()
	start := time.Now()
	templates, err := eventfixture.SMTPExchange("354 continue\r\n", start)
	require.NoError(t, err)
	type part struct {
		server, syn, fin bool
		text             string
		shared           bool
	}
	command := func(i int) string {
		return fmt.Sprintf("MAIL FROM:<sender%d@example.test>\r\nRCPT TO:<recipient%d@example.test>\r\nDATA\r\n", i, i)
	}
	parts := []part{{syn: true}, {server: true, syn: true}, {server: true, text: "220 ready\r\n"}, {text: command(0)}, {server: true, text: "250 sender\r\n250 recipient\r\n354 continue\r\n"}}
	for i, subject := range subjects {
		text := "Subject: " + subject + "\r\n\r\nbody\r\n.\r\n"
		shared := i+1 < len(subjects)
		if shared {
			text += command(i + 1)
		}
		parts = append(parts, part{text: text, shared: shared})
		reply := "250 accepted\r\n"
		if shared {
			reply += "250 sender\r\n250 recipient\r\n354 continue\r\n"
		}
		parts = append(parts, part{server: true, text: reply, shared: shared})
	}
	parts = append(parts, part{fin: true}, part{server: true, fin: true})
	scope, err := observationscope.New(observationscope.Facts{NodeID: "native-shared", ProducerSessionID: "producer", CaptureEpoch: "shared-originals", InterfaceName: "smtp-shared", InputFile: "native-shared.pcapng", FileArgumentIndex: 2, FileArgumentIndexKnown: true, IPVersion: observationscope.IPv4, EncapsulationKnown: true})
	require.NoError(t, err)
	seq := [2]uint32{1000, 9000}
	originals := make([]capture.PacketInfo, 0, len(parts))
	shared := make(map[uint64]bool)
	for i, p := range parts {
		dir := 0
		if p.server {
			dir = 1
		}
		template := templates[dir].Packet
		eth := *template.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
		ip := *template.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		tcp := *template.Layer(layers.LayerTypeTCP).(*layers.TCP)
		tcp.Seq, tcp.Ack = seq[dir], seq[1-dir]
		tcp.SYN, tcp.FIN, tcp.ACK = p.syn, p.fin, !p.syn || p.server
		require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
		wire := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(p.text)))
		packet := gopacket.NewPacket(wire.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: start.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(wire.Bytes()), Length: len(wire.Bytes()), InterfaceIndex: 9}
		originals = append(originals, capture.PacketInfo{Packet: packet, Interface: "smtp-shared", LinkType: layers.LinkTypeEthernet, ObservationScope: scope, SourcePath: "native-shared.pcapng", SourceIndex: 2, SourceSequence: uint64(i), SourceInterfaceID: 9})
		if p.shared {
			shared[uint64(i)] = true
		}
		seq[dir] += uint32(len(p.text))
		if p.syn || p.fin {
			seq[dir]++
		}
	}
	return originals, shared
}

type nativeSharedMailHarness struct {
	buffer    *capture.PacketBuffer
	processor *email.EmailPacketProcessor
	manager   *forwarding.Manager
	batches   chan *pipeline.PacketBatch
	processed chan struct{}
	filter    *ApplicationFilter
}

func newNativeSharedMailHarness(t *testing.T, filters []*management.Filter, local *email.ContentFilter) *nativeSharedMailHarness {
	t.Helper()
	return newNativeSharedMailHarnessBatch(t, filters, local, 1)
}

func newNativeSharedMailHarnessBatch(t *testing.T, filters []*management.Filter, local *email.ContentFilter, batchSize int, protocols ...string) *nativeSharedMailHarness {
	return newNativeSharedMailHarnessConfigured(t, filters, local, batchSize, email.SMTPStreamFactoryConfig{}, protocols...)
}

func newNativeSharedMailHarnessConfigured(t *testing.T, filters []*management.Filter, local *email.ContentFilter, batchSize int, parserConfig email.SMTPStreamFactoryConfig, protocols ...string) *nativeSharedMailHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	collector := stats.New()
	buffer := capture.NewPacketBuffer(ctx, 64)
	batches := make(chan *pipeline.PacketBatch, 64)
	manager := forwarding.New(forwarding.Config{HunterID: "native-shared", BatchSize: batchSize, BatchTimeout: time.Hour, RequireCaptureProvenance: true, CaptureAllowed: func(time.Time) bool { return true }, ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true }, InitialCapturePolicy: []byte("native-shared-lifetime"), BatchSink: func(batch *pipeline.PacketBatch) error { batches <- batch; return nil }}, collector, mailForwardingBufferProvider{buffer}, ctx, nil)
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	require.NoError(t, af.UpdateFiltersChecked(filters))
	h := &Hunter{config: Config{HunterID: "native-shared"}, packetProducer: manager, applicationFilter: af, statsCollector: collector}
	constructor := email.NewEmailPacketProcessorChecked
	if len(protocols) != 0 && protocols[0] == "pop3" {
		constructor = email.NewPOP3PacketProcessorChecked
		parserConfig.CaptureBody = true
	}
	if len(protocols) != 0 && protocols[0] == "imap" {
		constructor = email.NewIMAPPacketProcessorChecked
		parserConfig.CaptureBody = true
	}
	if len(protocols) != 0 && protocols[0] == "all" {
		constructor = func(ctx context.Context, forwarder email.EmailPacketForwarder, filter *email.ContentFilter, config email.SMTPStreamFactoryConfig) (*email.EmailPacketProcessor, error) {
			return email.NewNativeMailPacketProcessorChecked(ctx, forwarder, filter, config, email.NativeMailProtocols{SMTP: []uint16{25, 587}, POP3: []uint16{110}, IMAP: []uint16{143}})
		}
		parserConfig.CaptureBody = true
	}
	processor, err := constructor(ctx, h, local, parserConfig)
	require.NoError(t, err)
	processed := make(chan struct{}, 64)
	h.SetPacketProcessor(processor)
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
		af.Close()
	})
	return &nativeSharedMailHarness{buffer, processor, manager, batches, processed, af}
}

func (h *nativeSharedMailHarness) feed(t *testing.T, originals []capture.PacketInfo) {
	t.Helper()
	for _, info := range originals {
		require.True(t, h.buffer.Send(info))
	}
	for range originals {
		select {
		case <-h.processed:
		case <-time.After(time.Second):
			t.Fatal("native shared capture queue did not drain")
		}
	}
}
func (h *nativeSharedMailHarness) finish(t *testing.T) []*pipeline.PacketEnvelope {
	t.Helper()
	require.Eventually(t, func() bool { return h.processor.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
	h.manager.SendBatch()
	var packets []*pipeline.PacketEnvelope
	for len(h.batches) > 0 {
		batch := <-h.batches
		require.Equal(t, []byte("native-shared-lifetime"), batch.SignedCapturePolicy)
		packets = append(packets, batch.Packets...)
	}
	require.Zero(t, h.processor.GetBufferStats().AbortedSessions)
	require.Zero(t, h.processor.GetBufferStats().RetainedMetadataBytes)
	return packets
}

func assertNativeSharedOriginalFacts(t *testing.T, originals []capture.PacketInfo, packets []*pipeline.PacketEnvelope) map[uint64]*pipeline.PacketEnvelope {
	t.Helper()
	seen := make(map[uint64]*pipeline.PacketEnvelope)
	var last uint64
	for i, env := range packets {
		sequence := env.Source.LogicalSequence
		require.Less(t, sequence, uint64(len(originals)))
		original := originals[sequence]
		require.NotContains(t, seen, sequence, "each captured original may be emitted once")
		if i > 0 {
			require.Greater(t, sequence, last, "resolved originals preserve capture order")
		}
		last = sequence
		seen[sequence] = env
		require.Equal(t, original.Packet.Data(), env.Data, "publication must preserve the complete captured original")
		require.Equal(t, original.Packet.Metadata().Timestamp, env.CaptureTime)
		require.EqualValues(t, original.Packet.Metadata().CaptureLength, env.CaptureLength)
		require.EqualValues(t, original.Packet.Metadata().Length, env.OriginalLength)
		require.Equal(t, original.LinkType, env.LinkType)
		require.Equal(t, original.ObservationScope, env.Source.ObservationScope)
		require.Equal(t, original.Interface, env.Source.InterfaceName)
		require.Equal(t, original.SourcePath, env.Source.InputFile)
		require.Equal(t, original.SourceIndex, env.Source.ArgumentIndex)
		require.Equal(t, original.SourceInterfaceID, env.Source.InterfaceIndex)
		require.NotZero(t, env.Source.CapturePolicyGeneration)
		require.Equal(t, pipeline.SourcePCAPReplay, env.Source.Kind)
		m := &data.PacketMetadata{}
		require.NoError(t, proto.Unmarshal(env.Metadata.Payload, m))
		tcp := original.Packet.TransportLayer().(*layers.TCP)
		require.Equal(t, original.Packet.NetworkLayer().NetworkFlow().Src().String(), m.SrcIp)
		require.Equal(t, original.Packet.NetworkLayer().NetworkFlow().Dst().String(), m.DstIp)
		require.Equal(t, uint32(tcp.SrcPort), m.SrcPort)
		require.Equal(t, uint32(tcp.DstPort), m.DstPort)
	}
	return seen
}

func TestMailNativeSharedTransactionsThroughActualProducer(t *testing.T) {
	for _, count := range []int{2, 3} {
		for _, disjoint := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d owners/disjoint rules=%t", count, disjoint), func(t *testing.T) {
				subjects := make([]string, count)
				filters := []*management.Filter{}
				if !disjoint {
					filters = append(filters, &management.Filter{Id: "all-subjects", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected-*", Enabled: true})
				}
				for i := range subjects {
					subjects[i] = fmt.Sprintf("selected-%d", i)
					if disjoint {
						filters = append(filters, &management.Filter{Id: fmt.Sprintf("subject-%d", i), Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: subjects[i], Enabled: true})
					}
				}
				originals, shared := nativeSharedMailOriginals(t, subjects)
				h := newNativeSharedMailHarness(t, filters, nil)
				h.feed(t, originals)
				seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
				require.NotEmpty(t, seen)
				singular := seen[3]
				require.NotNil(t, singular, "first transaction command original remains selected")
				singularMetadata := &data.PacketMetadata{}
				require.NoError(t, proto.Unmarshal(singular.Metadata.Payload, singularMetadata))
				require.NotNil(t, singularMetadata.Email)
				require.Equal(t, subjects[0], singularMetadata.Email.Subject)
				if disjoint {
					require.Equal(t, []string{"subject-0"}, singular.InheritedMatchedFilterIDs)
				} else {
					require.Equal(t, []string{"all-subjects"}, singular.InheritedMatchedFilterIDs)
				}
				for seq := range shared {
					env := seen[seq]
					require.NotNil(t, env, "selected owners must release indivisible shared original %d", seq)
					m := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(env.Metadata.Payload, m))
					require.Nil(t, m.Email, "shared raw cannot be labeled as one completed message")
					require.Empty(t, m.Info)
					require.Empty(t, env.DirectMatchedFilterIDs)
					if disjoint {
						require.Empty(t, env.MatchedFilterIDs, "per-owner OR evidence must not be flattened into an authority union")
						require.Empty(t, env.InheritedMatchedFilterIDs)
					} else {
						require.Equal(t, []string{"all-subjects"}, env.InheritedMatchedFilterIDs)
						require.Equal(t, []string{"all-subjects"}, env.MatchedFilterIDs)
					}
				}
			})
		}
	}
}

func TestMailNativeSharedNonmatchingOwnerCannotBorrowSelection(t *testing.T) {
	for _, ip := range []bool{false, true} {
		for _, localPositive := range []bool{false, true} {
			t.Run(fmt.Sprintf("IP=%t/local=%t", ip, localPositive), func(t *testing.T) {
				filters := []*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected", Enabled: true}}
				if ip {
					filters = append(filters, &management.Filter{Id: "packet-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true})
				}
				var local *email.ContentFilter
				if localPositive {
					local = email.NewContentFilter(email.ContentFilterConfig{SubjectPatterns: []string{"selected"}})
				}
				originals, shared := nativeSharedMailOriginals(t, []string{"selected", "unmatched"})
				h := newNativeSharedMailHarness(t, filters, local)
				h.feed(t, originals)
				seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
				require.Contains(t, seen, uint64(3), "selected owner's singular original remains independently eligible")
				for seq := range shared {
					if ip && !localPositive {
						env := seen[seq]
						require.NotNil(t, env, "packet IP is an independent selection branch")
						require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
						require.Empty(t, env.InheritedMatchedFilterIDs)
						m := &data.PacketMetadata{}
						require.NoError(t, proto.Unmarshal(env.Metadata.Payload, m))
						require.Nil(t, m.Email)
					} else {
						require.NotContains(t, seen, seq, "every owner must satisfy message selection and mandatory local guards")
					}
				}
			})
		}
	}
}

func TestMailNativeSharedPendingOwnerDefersOriginal(t *testing.T) {
	for _, independentIP := range []bool{false, true} {
		t.Run(fmt.Sprintf("independent IP with mandatory local=%t", independentIP), func(t *testing.T) {
			originals, shared := nativeSharedMailOriginals(t, []string{"selected", "selected"})
			filters := []*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected", Enabled: true}}
			if independentIP {
				filters = append(filters, &management.Filter{Id: "packet-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true})
			}
			var local *email.ContentFilter
			if independentIP {
				local = email.NewContentFilter(email.ContentFilterConfig{SubjectPatterns: []string{"selected"}})
			}
			h := newNativeSharedMailHarness(t, filters, local)
			// Original 5 has A's completed body followed by B's MAIL/RCPT/DATA. B has
			// neither its captured DATA approval nor its completed content at this point.
			h.feed(t, originals[:6])
			var packets []*pipeline.PacketEnvelope
			resolvedA := false
			for !resolvedA {
				select {
				case batch := <-h.batches:
					packets = append(packets, batch.Packets...)
					for _, env := range batch.Packets {
						require.False(t, shared[env.Source.LogicalSequence], "unresolved owner must defer the shared raw original")
						resolvedA = resolvedA || env.Source.LogicalSequence == 3
					}
				case <-time.After(time.Second):
					t.Fatal("completed A singular original did not establish native completion barrier")
				}
			}
			for len(h.batches) > 0 {
				batch := <-h.batches
				for _, env := range batch.Packets {
					require.False(t, shared[env.Source.LogicalSequence])
				}
				packets = append(packets, batch.Packets...)
			}
			pending := h.processor.GetBufferStats()
			require.Positive(t, pending.PendingSharedOriginals, "diagnostics expose the original held for B's completion")
			require.GreaterOrEqual(t, pending.GraphOwners, 2)
			require.Positive(t, pending.GraphUnresolvedOwners)
			require.GreaterOrEqual(t, pending.GraphOwnerLinks, 2)
			h.feed(t, originals[6:])
			packets = append(packets, h.finish(t)...)
			final := h.processor.GetBufferStats()
			require.Zero(t, final.GraphOriginals)
			require.Zero(t, final.PendingSharedOriginals)
			require.Zero(t, final.GraphOwners)
			require.Zero(t, final.GraphOwnerLinks)
			require.Zero(t, final.GraphRanges)
			require.Zero(t, final.GraphLeases)
			seen := assertNativeSharedOriginalFacts(t, originals, packets)
			for seq := range shared {
				require.Contains(t, seen, seq, "completion of all owners releases deferred original")
			}
		})
	}
}

func nativeSharedSubjectRule(id, subject string) *management.Filter {
	return &management.Filter{Id: id, Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: subject, Enabled: true}
}

func TestMailNativeSharedOwnerPolicyLifetimes(t *testing.T) {
	a, b := nativeSharedSubjectRule("A", "selected-a"), nativeSharedSubjectRule("B", "selected-b")
	ip := &management.Filter{Id: "packet-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true}
	for _, tc := range []struct {
		name                    string
		initial                 []*management.Filter
		updates                 [][]*management.Filter
		local, replaceLocal, ip bool
	}{
		{name: "withdraw A keeping B", initial: []*management.Filter{a, b}, updates: [][]*management.Filter{{b}}},
		{name: "withdraw and readd A", initial: []*management.Filter{a, b}, updates: [][]*management.Filter{{b}, {a, b}}},
		{name: "new matching A cannot authorize historical bytes", initial: []*management.Filter{nativeSharedSubjectRule("other", "unmatched"), b}, updates: [][]*management.Filter{{a, b}}},
		{name: "independent IP survives A withdrawal", initial: []*management.Filter{a, b, ip}, updates: [][]*management.Filter{{b, ip}}, ip: true},
		{name: "independent IP obeys matching local owners", initial: []*management.Filter{a, b, ip}, updates: [][]*management.Filter{{b, ip}}, ip: true, local: true},
		{name: "local lifetime change fences pending original", initial: []*management.Filter{a, b}, local: true, replaceLocal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			originals, shared := nativeSharedMailOriginals(t, []string{"selected-a", "selected-b"})
			var local *email.ContentFilter
			if tc.local {
				local = email.NewContentFilter(email.ContentFilterConfig{SubjectPatterns: []string{"selected-*"}})
			}
			earlyIP := tc.ip && !tc.local
			batchSize := 1
			if earlyIP {
				batchSize = 100
			}
			h := newNativeSharedMailHarnessBatch(t, tc.initial, local, batchSize)
			h.feed(t, originals[:6])
			// Only A/B's shared original remains in the store once A's standalone
			// originals have been selected or discarded. This also proves A completion
			// when A did not match and therefore cannot furnish a publication barrier.
			require.Eventually(t, func() bool {
				state := h.processor.GetBufferStats()
				if earlyIP {
					return state.TotalPackets == 0 && state.RetainedSelectionBytes == 0 && state.RetainedMetadataBytes > state.RetainedSessionBytes
				}
				return state.TotalPackets == 1
			}, time.Second, time.Millisecond)
			var packets []*pipeline.PacketEnvelope
			for len(h.batches) > 0 {
				packets = append(packets, (<-h.batches).Packets...)
			}
			for _, env := range packets {
				require.False(t, shared[env.Source.LogicalSequence])
			}
			for _, update := range tc.updates {
				require.NoError(t, h.filter.UpdateFiltersChecked(update))
			}
			if tc.replaceLocal {
				h.processor.UpdateContentFilter(email.NewContentFilter(email.ContentFilterConfig{SubjectPatterns: []string{"selected-*"}}))
			}
			h.feed(t, originals[6:])
			if earlyIP {
				require.Eventually(t, func() bool {
					state := h.processor.GetBufferStats()
					return state.TotalPackets == 0 && state.InFlightContentBytes == 0 && state.RetainedSelectionBytes == 0
				}, time.Second, time.Millisecond)
				h.manager.SendBatch()
			}
			packets = append(packets, h.finish(t)...)
			seen := assertNativeSharedOriginalFacts(t, originals, packets)
			for seq := range shared {
				if tc.ip {
					env := seen[seq]
					require.NotNil(t, env, "current independent captured IP survives remote owner withdrawal")
					require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
					require.Empty(t, env.InheritedMatchedFilterIDs)
					m := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(env.Metadata.Payload, m))
					require.Nil(t, m.Email)
				} else {
					require.NotContains(t, seen, seq, "withdrawn, readded, new and replaced local lifetimes cannot complete historical owner authority")
				}
			}
			if !tc.replaceLocal {
				require.Contains(t, seen, uint64(7), "B's separate completed body retains its own current authority")
			}
		})
	}
}

func TestMailNativeSharedQueuedProofRechecksOwnerAtSealing(t *testing.T) {
	a, b := nativeSharedSubjectRule("A", "selected-a"), nativeSharedSubjectRule("B", "selected-b")
	for _, readd := range []bool{false, true} {
		t.Run(fmt.Sprintf("readd=%t", readd), func(t *testing.T) {
			originals, shared := nativeSharedMailOriginals(t, []string{"selected-a", "selected-b"})
			h := newNativeSharedMailHarnessBatch(t, []*management.Filter{a, b}, nil, 100)
			h.feed(t, originals)
			require.Eventually(t, func() bool {
				s := h.processor.GetBufferStats()
				return s.TotalPackets == 0 && s.RetainedSelectionBytes == 0 && s.InFlightContentBytes == 0 && s.RetainedMetadataBytes > s.RetainedSessionBytes
			}, time.Second, time.Millisecond)
			require.Empty(t, h.batches, "selected proofs are admitted but remain queued before batch sealing")
			require.NoError(t, h.filter.UpdateFiltersChecked([]*management.Filter{b}))
			if readd {
				require.NoError(t, h.filter.UpdateFiltersChecked([]*management.Filter{a, b}))
			}
			h.manager.SendBatch()
			seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
			for seq := range shared {
				require.NotContains(t, seen, seq, "producer must recheck all owner lifetimes at sealing")
			}
			require.Contains(t, seen, uint64(7), "B's independent proof survives A withdrawal")
		})
	}
}

func TestMailNativeSharedIndependentIPPublishesBeforePendingOwnerCompletes(t *testing.T) {
	for _, newBRule := range []bool{false, true} {
		t.Run(fmt.Sprintf("new B rule=%t", newBRule), func(t *testing.T) {
			a := nativeSharedSubjectRule("A", "selected-a")
			b := nativeSharedSubjectRule("B", "selected-b")
			initialB := b
			if newBRule {
				initialB = nativeSharedSubjectRule("other", "unmatched")
			}
			ip := &management.Filter{Id: "packet-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true}
			originals, shared := nativeSharedMailOriginals(t, []string{"selected-a", "selected-b"})
			h := newNativeSharedMailHarness(t, []*management.Filter{a, initialB, ip}, nil)
			// B's approval and content have not entered capture. Entire original 5 is
			// nevertheless natively classified, and its own IP authority is sufficient.
			h.feed(t, originals[:6])
			var packets []*pipeline.PacketEnvelope
			emittedShared := false
			for !emittedShared {
				select {
				case batch := <-h.batches:
					packets = append(packets, batch.Packets...)
					for _, env := range batch.Packets {
						if env.Source.LogicalSequence == 5 {
							emittedShared = true
							require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
							require.Empty(t, env.InheritedMatchedFilterIDs)
							m := &data.PacketMetadata{}
							require.NoError(t, proto.Unmarshal(env.Metadata.Payload, m))
							require.Nil(t, m.Email)
							require.Empty(t, m.Info)
						}
					}
				case <-time.After(time.Second):
					t.Fatal("fully classified shared original did not publish via its own IP before B completion")
				}
			}
			require.Eventually(t, func() bool { return h.processor.GetBufferStats().TotalPackets == 0 }, time.Second, time.Millisecond)
			retained := h.processor.GetBufferStats()
			require.Greater(t, retained.RetainedMetadataBytes, retained.RetainedSessionBytes, "pending owners retain bounded historical common evidence after raw publication")
			// Removing IP forces later originals to rely on B's historical common
			// predicate evidence, including the already published shared contribution.
			require.NoError(t, h.filter.UpdateFiltersChecked([]*management.Filter{a, b}))
			h.feed(t, originals[6:])
			packets = append(packets, h.finish(t)...)
			seen := assertNativeSharedOriginalFacts(t, originals, packets)
			require.Contains(t, seen, uint64(5))
			require.True(t, shared[5])
			if newBRule {
				require.NotContains(t, seen, uint64(7), "later matching rule cannot replace missing authority on B's already emitted shared contribution")
			} else {
				env := seen[7]
				require.NotNil(t, env, "captured common B evidence survives early raw release")
				require.Equal(t, []string{"B"}, env.InheritedMatchedFilterIDs)
				m := &data.PacketMetadata{}
				require.NoError(t, proto.Unmarshal(env.Metadata.Payload, m))
				require.NotNil(t, m.Email)
				require.Equal(t, "selected-b", m.Email.Subject)
			}
		})
	}
}

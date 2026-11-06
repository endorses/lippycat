//go:build hunter || all

package hunter

import (
	"context"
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

func nativeControlMailOriginals(t *testing.T, coalesced bool) []capture.PacketInfo {
	return nativeControlMailOriginalsWithTail(t, coalesced, "")
}

func nativeControlMailOriginalsWithTail(t *testing.T, coalesced bool, tail string) []capture.PacketInfo {
	t.Helper()
	start := time.Now()
	templates, err := eventfixture.SMTPExchange("354 continue\r\n", start)
	require.NoError(t, err)
	type part struct {
		server, syn, fin bool
		text             string
	}
	parts := []part{{syn: true}, {server: true, syn: true}, {server: true, text: "220 unrelated greeting\r\n"}}
	commands := []string{"MAIL FROM:<sender@example.test>\r\n", "NOOP private-control\r\n", "RCPT TO:<recipient@example.test>\r\nDATA\r\n"}
	if coalesced {
		commands = []string{commands[0] + commands[1] + commands[2]}
	}
	for _, text := range commands {
		parts = append(parts, part{text: text})
		// Interleave a pure ACK while message publication is still pending.
		parts = append(parts, part{server: true})
	}
	for _, text := range []string{"250 sender\r\n", "250 private-control\r\n", "250 recipient\r\n354 continue\r\n"} {
		parts = append(parts, part{server: true, text: text})
	}
	parts = append(parts, part{text: "Subject: captured approval\r\n\r\nbody\r\n.\r\n"}, part{server: true, text: "250 accepted\r\n"})
	if tail != "" {
		parts = append(parts, part{text: tail})
	}
	parts = append(parts, part{fin: true}, part{server: true, fin: true})
	scope, err := observationscope.New(observationscope.Facts{NodeID: "native-capture", ProducerSessionID: "producer", CaptureEpoch: "control-exclusion", InterfaceName: "smtp-capture", InputFile: "native-control.pcapng", FileArgumentIndex: 3, FileArgumentIndexKnown: true, IPVersion: observationscope.IPv4, EncapsulationKnown: true})
	require.NoError(t, err)
	seq := [2]uint32{1000, 9000}
	originals := make([]capture.PacketInfo, 0, len(parts))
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
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: start.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(wire.Bytes()), Length: len(wire.Bytes()), InterfaceIndex: 7}
		originals = append(originals, capture.PacketInfo{Packet: packet, Interface: "smtp-capture", LinkType: layers.LinkTypeEthernet, ObservationScope: scope, SourcePath: "native-control.pcapng", SourceIndex: 3, SourceSequence: uint64(i), SourceInterfaceID: 7})
		seq[dir] += uint32(len(p.text))
		if p.syn || p.fin {
			seq[dir]++
		}
	}
	return originals
}

func TestMailNativeControlOwnershipThroughActualHunterProducer(t *testing.T) {
	for _, coalesced := range []bool{false, true} {
		t.Run(map[bool]string{false: "separate control originals", true: "coalesced transaction and control original"}[coalesced], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			collector := stats.New()
			buffer := capture.NewPacketBuffer(ctx, 32)
			batches := make(chan *pipeline.PacketBatch, 32)
			manager := forwarding.New(forwarding.Config{HunterID: "native-mail-owner", BatchSize: 1, BatchTimeout: time.Hour, RequireCaptureProvenance: true, CaptureAllowed: func(time.Time) bool { return true }, ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true }, InitialCapturePolicy: []byte("native-capture-lifetime"), BatchSink: func(batch *pipeline.PacketBatch) error { batches <- batch; return nil }}, collector, mailForwardingBufferProvider{buffer}, ctx, nil)
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "selected-subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "captured approval", Enabled: true}}))
			h := &Hunter{config: Config{HunterID: "native-mail-owner"}, packetProducer: manager, applicationFilter: af, statsCollector: collector}
			processor, err := email.NewEmailPacketProcessorChecked(ctx, h, nil, email.SMTPStreamFactoryConfig{})
			require.NoError(t, err)
			processed := make(chan struct{}, 32)
			manager.SetPacketProcessor(selectedMailPathProcessor{processor, processed})
			var workers sync.WaitGroup
			workers.Add(1)
			go manager.ForwardPackets(&workers)
			defer func() {
				cancel()
				workers.Wait()
				processor.Close()
				buffer.Close()
				require.NoError(t, manager.Close())
				af.Close()
			}()
			originals := nativeControlMailOriginals(t, coalesced)
			byRaw := make(map[string]capture.PacketInfo, len(originals))
			for _, info := range originals {
				byRaw[string(info.Packet.Data())] = info
				require.True(t, buffer.Send(info))
			}
			for range originals {
				select {
				case <-processed:
				case <-time.After(time.Second):
					t.Fatal("capture queue did not drain")
				}
			}
			require.Eventually(t, func() bool { return processor.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
			manager.SendBatch()
			want := map[string]bool{
				"MAIL FROM:<sender@example.test>\r\n":          false,
				"RCPT TO:<recipient@example.test>\r\nDATA\r\n": false,
				"250 sender\r\n":                                  false,
				"250 recipient\r\n354 continue\r\n":               false,
				"Subject: captured approval\r\n\r\nbody\r\n.\r\n": false,
				"250 accepted\r\n":                                false,
			}
			if coalesced {
				delete(want, "MAIL FROM:<sender@example.test>\r\n")
				delete(want, "RCPT TO:<recipient@example.test>\r\nDATA\r\n")
			}
			for len(batches) > 0 {
				batch := <-batches
				require.Equal(t, []byte("native-capture-lifetime"), batch.SignedCapturePolicy)
				for _, env := range batch.Packets {
					original, ok := byRaw[string(env.Data)]
					require.True(t, ok, "forwarded bytes must be an unmodified captured original")
					require.Equal(t, original.Packet.Metadata().Timestamp, env.CaptureTime)
					require.EqualValues(t, original.Packet.Metadata().CaptureLength, env.CaptureLength)
					require.EqualValues(t, original.Packet.Metadata().Length, env.OriginalLength)
					require.Equal(t, original.LinkType, env.LinkType)
					require.Equal(t, "native-mail-owner", env.Source.NodeID)
					require.Equal(t, pipeline.SourcePCAPReplay, env.Source.Kind)
					require.Equal(t, original.Interface, env.Source.InterfaceName)
					require.Equal(t, original.SourcePath, env.Source.InputFile)
					require.Equal(t, original.SourceIndex, env.Source.ArgumentIndex)
					require.Equal(t, original.SourceSequence, env.Source.LogicalSequence)
					require.Equal(t, original.SourceInterfaceID, env.Source.InterfaceIndex)
					require.Equal(t, original.ObservationScope, env.Source.ObservationScope)
					require.NotZero(t, env.Source.CapturePolicyGeneration)
					require.Equal(t, []string{"selected-subject"}, env.MatchedFilterIDs)
					require.Empty(t, env.DirectMatchedFilterIDs)
					require.Equal(t, []string{"selected-subject"}, env.InheritedMatchedFilterIDs)
					decoded := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(env.Metadata.Payload, decoded))
					require.NotNil(t, decoded.Email)
					require.Equal(t, "captured approval", decoded.Email.Subject)
					require.Equal(t, original.Packet.NetworkLayer().NetworkFlow().Src().String(), decoded.SrcIp)
					require.Equal(t, original.Packet.NetworkLayer().NetworkFlow().Dst().String(), decoded.DstIp)
					tcp := original.Packet.TransportLayer().(*layers.TCP)
					require.Equal(t, uint32(tcp.SrcPort), decoded.SrcPort)
					require.Equal(t, uint32(tcp.DstPort), decoded.DstPort)
					text := string(tcp.Payload)
					require.NotContains(t, text, "private-control")
					require.NotContains(t, text, "unrelated greeting")
					if len(tcp.Payload) > 0 {
						seen, expected := want[text]
						require.True(t, expected, "unexpected original inherited completed email selection: %q", text)
						require.False(t, seen, "original must be forwarded once")
						want[text] = true
					}
				}
			}
			for text, seen := range want {
				require.True(t, seen, "selected original missing: %q", text)
			}
			require.Zero(t, processor.GetBufferStats().AbortedSessions)
		})
	}
}

func TestMailNativeControlOriginalsUseIndependentPacketSelection(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		ip, localPositive, coalesced bool
	}{
		{name: "packet IP without local content selector", ip: true},
		{name: "packet IP still obeys local positive content selector", ip: true, localPositive: true},
		{name: "explicit empty policy allow"},
		{name: "coalesced control and transaction use packet IP", ip: true, coalesced: true},
		{name: "coalesced control and transaction obey local positive", ip: true, localPositive: true, coalesced: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			collector := stats.New()
			buffer := capture.NewPacketBuffer(ctx, 32)
			batches := make(chan *pipeline.PacketBatch, 32)
			manager := forwarding.New(forwarding.Config{HunterID: "native-independent-owner", BatchSize: 1, BatchTimeout: time.Hour, RequireCaptureProvenance: true, CaptureAllowed: func(time.Time) bool { return true }, ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true }, InitialCapturePolicy: []byte("native-independent-lifetime"), BatchSink: func(batch *pipeline.PacketBatch) error { batches <- batch; return nil }}, collector, mailForwardingBufferProvider{buffer}, ctx, nil)
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			if tc.ip {
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "packet-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true}}))
			} else {
				af.SetNoFilterPolicy(NoFilterPolicyAllow)
				initializeEmptyPolicyFixture(t, af)
			}
			h := &Hunter{config: Config{HunterID: "native-independent-owner"}, packetProducer: manager, applicationFilter: af, statsCollector: collector}
			var local *email.ContentFilter
			if tc.localPositive {
				local = email.NewContentFilter(email.ContentFilterConfig{SubjectPatterns: []string{"captured approval"}})
			}
			processor, err := email.NewEmailPacketProcessorChecked(ctx, h, local, email.SMTPStreamFactoryConfig{})
			require.NoError(t, err)
			processed := make(chan struct{}, 32)
			manager.SetPacketProcessor(selectedMailPathProcessor{processor, processed})
			var workers sync.WaitGroup
			workers.Add(1)
			go manager.ForwardPackets(&workers)
			defer func() {
				cancel()
				workers.Wait()
				processor.Close()
				buffer.Close()
				require.NoError(t, manager.Close())
				af.Close()
			}()
			originals := nativeControlMailOriginals(t, tc.coalesced)
			byRaw := make(map[string]capture.PacketInfo, len(originals))
			for _, info := range originals {
				byRaw[string(info.Packet.Data())] = info
				require.True(t, buffer.Send(info))
			}
			for range originals {
				select {
				case <-processed:
				case <-time.After(time.Second):
					t.Fatal("capture queue did not drain")
				}
			}
			require.Eventually(t, func() bool { return processor.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
			manager.SendBatch()
			message := map[string]bool{
				"MAIL FROM:<sender@example.test>\r\n":          true,
				"RCPT TO:<recipient@example.test>\r\nDATA\r\n": true,
				"250 sender\r\n":                                  true,
				"250 recipient\r\n354 continue\r\n":               true,
				"Subject: captured approval\r\n\r\nbody\r\n.\r\n": true,
				"250 accepted\r\n":                                true,
			}
			controls := map[string]int{"220 unrelated greeting\r\n": 0, "NOOP private-control\r\n": 0, "250 private-control\r\n": 0}
			expectedMessages := 6
			if tc.coalesced {
				commands := "MAIL FROM:<sender@example.test>\r\nNOOP private-control\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n"
				controls[commands] = 0
				delete(controls, "NOOP private-control\r\n")
				delete(message, "MAIL FROM:<sender@example.test>\r\n")
				delete(message, "RCPT TO:<recipient@example.test>\r\nDATA\r\n")
				expectedMessages = 4
			}
			seen := make(map[string]bool)
			selectedMessages := 0
			var lastSequence uint64
			hadSequence := false
			for len(batches) > 0 {
				batch := <-batches
				require.Equal(t, []byte("native-independent-lifetime"), batch.SignedCapturePolicy)
				for _, env := range batch.Packets {
					if hadSequence {
						require.Greater(t, env.Source.LogicalSequence, lastSequence, "emitted originals must preserve capture order across message/control ownership")
					}
					lastSequence = env.Source.LogicalSequence
					hadSequence = true
					key := string(env.Data)
					original, ok := byRaw[key]
					require.True(t, ok)
					require.False(t, seen[key], "each original must be forwarded once")
					seen[key] = true
					require.Equal(t, original.Packet.Metadata().Timestamp, env.CaptureTime)
					require.Equal(t, original.ObservationScope, env.Source.ObservationScope)
					require.Equal(t, original.SourceSequence, env.Source.LogicalSequence)
					require.NotZero(t, env.Source.CapturePolicyGeneration)
					require.Empty(t, env.InheritedMatchedFilterIDs, "independent IP/empty-policy selection cannot acquire email attribution")
					if tc.ip {
						require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
						require.Equal(t, []string{"packet-ip"}, env.MatchedFilterIDs)
					} else {
						require.Empty(t, env.DirectMatchedFilterIDs)
						require.Empty(t, env.MatchedFilterIDs)
					}
					metadata := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
					text := string(original.Packet.TransportLayer().(*layers.TCP).Payload)
					if message[text] {
						selectedMessages++
						if metadata.Email == nil {
							require.False(t, tc.localPositive, "positive local content requires completed owner metadata")
							require.Empty(t, metadata.Info)
							require.Equal(t, "SMTP", metadata.Protocol)
						} else {
							require.Equal(t, "captured approval", metadata.Email.Subject)
						}
					} else if _, control := controls[text]; control {
						require.Nil(t, metadata.Email, "control-only originals must carry flow metadata only: %q", text)
						require.Empty(t, metadata.Info)
						require.Equal(t, "SMTP", metadata.Protocol)
						controls[text]++
					} else {
						require.Empty(t, text, "unexpected original payload")
					}
				}
			}
			require.Equal(t, expectedMessages, selectedMessages)
			if tc.localPositive {
				require.Len(t, seen, expectedMessages, "headers and controls cannot inherit local message selection")
			} else {
				require.Len(t, seen, len(originals), "all independently selected originals, including interleaved ACKs, must publish")
			}
			for text, count := range controls {
				if tc.localPositive {
					require.Zero(t, count, "local positive content must suppress unavailable control content: %q", text)
				} else {
					require.Equal(t, 1, count, "independently selected control original missing: %q", text)
				}
			}
			require.Zero(t, processor.GetBufferStats().AbortedSessions)
		})
	}
}

func TestMailNativeLateEOFControlOriginalsThroughActualProducer(t *testing.T) {
	for _, policy := range []string{"IP", "empty allow"} {
		for _, unknown := range []bool{false, true} {
			t.Run(policy+"/"+map[bool]string{false: "late FIN", true: "unknown line then late FIN"}[unknown], func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				collector := stats.New()
				buffer := capture.NewPacketBuffer(ctx, 32)
				batches := make(chan *pipeline.PacketBatch, 32)
				manager := forwarding.New(forwarding.Config{HunterID: "late-EOF-owner", BatchSize: 1, BatchTimeout: time.Hour, RequireCaptureProvenance: true, CaptureAllowed: func(time.Time) bool { return true }, ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true }, InitialCapturePolicy: []byte("late-EOF-lifetime"), BatchSink: func(batch *pipeline.PacketBatch) error { batches <- batch; return nil }}, collector, mailForwardingBufferProvider{buffer}, ctx, nil)
				af, err := NewApplicationFilter(nil)
				require.NoError(t, err)
				if policy == "IP" {
					require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "packet-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true}}))
				} else {
					af.SetNoFilterPolicy(NoFilterPolicyAllow)
					initializeEmptyPolicyFixture(t, af)
				}
				h := &Hunter{config: Config{HunterID: "late-EOF-owner"}, packetProducer: manager, applicationFilter: af, statsCollector: collector}
				processor, err := email.NewEmailPacketProcessorChecked(ctx, h, nil, email.SMTPStreamFactoryConfig{})
				require.NoError(t, err)
				processed := make(chan struct{}, 32)
				manager.SetPacketProcessor(selectedMailPathProcessor{processor, processed})
				var workers sync.WaitGroup
				workers.Add(1)
				go manager.ForwardPackets(&workers)
				defer func() {
					cancel()
					workers.Wait()
					processor.Close()
					buffer.Close()
					require.NoError(t, manager.Close())
					af.Close()
				}()
				tail := ""
				if unknown {
					tail = "X-UNKNOWN private tail\r\n"
				}
				originals := nativeControlMailOriginalsWithTail(t, false, tail)
				byRaw := make(map[string]capture.PacketInfo, len(originals))
				acceptance := -1
				for i, info := range originals {
					byRaw[string(info.Packet.Data())] = info
					if string(info.Packet.TransportLayer().(*layers.TCP).Payload) == "250 accepted\r\n" {
						acceptance = i
					}
				}
				require.GreaterOrEqual(t, acceptance, 0)
				seen := make(map[string]bool)
				var last uint64
				hadLast := false
				consume := func(batch *pipeline.PacketBatch) bool {
					final := false
					for _, env := range batch.Packets {
						key := string(env.Data)
						info, ok := byRaw[key]
						require.True(t, ok)
						require.False(t, seen[key], "original forwarded more than once")
						seen[key] = true
						if hadLast {
							require.Greater(t, env.Source.LogicalSequence, last, "late EOF drain must preserve capture order")
						}
						last = env.Source.LogicalSequence
						hadLast = true
						require.Equal(t, info.SourceSequence, env.Source.LogicalSequence)
						require.Equal(t, info.ObservationScope, env.Source.ObservationScope)
						require.Equal(t, info.Packet.Metadata().Timestamp, env.CaptureTime)
						require.Empty(t, env.InheritedMatchedFilterIDs)
						if policy == "IP" {
							require.Equal(t, []string{"packet-ip"}, env.DirectMatchedFilterIDs)
							require.Equal(t, []string{"packet-ip"}, env.MatchedFilterIDs)
						} else {
							require.Empty(t, env.DirectMatchedFilterIDs)
							require.Empty(t, env.MatchedFilterIDs)
						}
						tcp := info.Packet.TransportLayer().(*layers.TCP)
						text := string(tcp.Payload)
						if text == "250 accepted\r\n" {
							metadata := &data.PacketMetadata{}
							require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
							if metadata.Email != nil {
								require.Equal(t, "captured approval", metadata.Email.Subject)
							} else {
								require.Empty(t, metadata.Info)
								require.Equal(t, "SMTP", metadata.Protocol)
							}
						}
						if tcp.FIN || unknown && text == tail {
							metadata := &data.PacketMetadata{}
							require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
							require.Nil(t, metadata.Email, "post-message originals must remain flow-only")
							require.Empty(t, metadata.Info)
							require.Equal(t, "SMTP", metadata.Protocol)
						}
						final = final || text == "250 accepted\r\n"
					}
					return final
				}
				// Wait on actual producer output before admitting the trailing originals;
				// the final server diagnostic callback cannot accidentally flush them.
				for _, info := range originals[:acceptance+1] {
					require.True(t, buffer.Send(info))
				}
				for range originals[:acceptance+1] {
					select {
					case <-processed:
					case <-time.After(time.Second):
						t.Fatal("pre-EOF capture queue did not drain")
					}
				}
				accepted := false
				for !accepted {
					select {
					case batch := <-batches:
						accepted = consume(batch)
					case <-time.After(time.Second):
						t.Fatal("final acceptance original was not emitted before EOF")
					}
				}
				for _, info := range originals[acceptance+1:] {
					require.True(t, buffer.Send(info))
				}
				for range originals[acceptance+1:] {
					select {
					case <-processed:
					case <-time.After(time.Second):
						t.Fatal("late capture queue did not drain")
					}
				}
				require.Eventually(t, func() bool { return processor.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
				manager.SendBatch()
				for len(batches) > 0 {
					consume(<-batches)
				}
				for _, info := range originals[acceptance+1:] {
					require.True(t, seen[string(info.Packet.Data())], "eligible late original must be emitted at EOF")
				}
				require.Zero(t, processor.GetBufferStats().AbortedSessions)
				require.Zero(t, processor.GetBufferStats().RetainedMetadataBytes)
				require.Zero(t, processor.GetBufferStats().RetainedSelectionBytes)
				require.Zero(t, processor.GetBufferStats().InFlightContentBytes)
				require.Zero(t, processor.GetBufferStats().RetainedBytes)
				require.Zero(t, processor.GetBufferStats().TotalPackets)
			})
		}
	}
}

func TestMailNativeQueuedProofRemainsChargedThroughEOFClose(t *testing.T) {
	for _, terminal := range []string{"seal", "withdraw before seal", "producer close"} {
		t.Run(terminal, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			collector := stats.New()
			buffer := capture.NewPacketBuffer(ctx, 32)
			batches := make(chan *pipeline.PacketBatch, 32)
			manager := forwarding.New(forwarding.Config{HunterID: "queued-proof", BatchSize: 100, BatchTimeout: time.Hour, RequireCaptureProvenance: true, CaptureAllowed: func(time.Time) bool { return true }, ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true }, InitialCapturePolicy: []byte("queued-proof"), BatchSink: func(batch *pipeline.PacketBatch) error { batches <- batch; return nil }}, collector, mailForwardingBufferProvider{buffer}, ctx, nil)
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "captured approval", Enabled: true}}))
			h := &Hunter{config: Config{HunterID: "queued-proof"}, packetProducer: manager, applicationFilter: af, statsCollector: collector}
			processor, err := email.NewEmailPacketProcessorChecked(ctx, h, nil, email.SMTPStreamFactoryConfig{})
			require.NoError(t, err)
			processed := make(chan struct{}, 32)
			manager.SetPacketProcessor(selectedMailPathProcessor{processor, processed})
			var workers sync.WaitGroup
			workers.Add(1)
			go manager.ForwardPackets(&workers)
			defer func() {
				cancel()
				workers.Wait()
				processor.Close()
				buffer.Close()
				require.NoError(t, manager.Close())
				af.Close()
			}()
			originals := nativeControlMailOriginals(t, false)
			for _, info := range originals {
				require.True(t, buffer.Send(info))
			}
			for range originals {
				select {
				case <-processed:
				case <-time.After(time.Second):
					t.Fatal("capture queue did not drain")
				}
			}
			require.Eventually(t, func() bool {
				snapshot := processor.GetBufferStats()
				return snapshot.TotalPackets == 0 && snapshot.InFlightContentBytes == 0 && snapshot.RetainedSelectionBytes == 0 && snapshot.RetainedMetadataBytes > snapshot.RetainedSessionBytes
			}, time.Second, time.Millisecond, "only producer-owned proof reservations should remain after native EOF")
			require.Empty(t, batches, "proof is still queued before sealing")
			processor.Close()
			retained := processor.GetBufferStats()
			require.Greater(t, retained.RetainedMetadataBytes, retained.RetainedSessionBytes, "closing the raw owner cannot free a queued producer guard")
			require.Equal(t, 1, retained.ActiveBuffers)
			if terminal == "withdraw before seal" {
				require.NoError(t, af.UpdateFiltersChecked(nil))
			}
			if terminal == "producer close" {
				require.NoError(t, manager.Close())
			} else {
				manager.SendBatch()
			}
			final := processor.GetBufferStats()
			require.Zero(t, final.ActiveBuffers)
			require.Zero(t, final.RetainedMetadataBytes)
			require.Zero(t, final.RetainedBytes)
			if terminal == "seal" {
				require.Len(t, batches, 1)
				require.Len(t, (<-batches).Packets, 6)
			} else {
				require.Empty(t, batches)
			}
		})
	}
}

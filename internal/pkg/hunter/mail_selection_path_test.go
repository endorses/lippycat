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
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type selectedMailPathProcessor struct {
	processor *email.EmailPacketProcessor
	processed chan struct{}
}

func (p selectedMailPathProcessor) ProcessPacket(info capture.PacketInfo) bool {
	p.processor.ProcessPacket(info)
	p.processed <- struct{}{}
	return false
}

func TestMailSelectionActualCaptureToSealedBatch(t *testing.T) {
	rule := func(id string, kind management.FilterType, pattern string) *management.Filter {
		return &management.Filter{Id: id, Type: kind, Pattern: pattern, Enabled: true}
	}
	for _, tt := range []struct {
		name                   string
		filters                []*management.Filter
		allow                  bool
		local                  *email.ContentFilter
		ids, direct, inherited []string
		selected               bool
	}{
		{name: "unfolded_subject", filters: []*management.Filter{rule("subject", management.FilterType_FILTER_EMAIL_SUBJECT, "captured approval")}, ids: []string{"subject"}, inherited: []string{"subject"}, selected: true},
		{name: "envelope_recipient", filters: []*management.Filter{rule("recipient", management.FilterType_FILTER_EMAIL_ADDRESS, "recipient@example.test")}, ids: []string{"recipient"}, inherited: []string{"recipient"}, selected: true},
		{name: "email_and_ip", filters: []*management.Filter{rule("subject", management.FilterType_FILTER_EMAIL_SUBJECT, "*approval"), rule("ip", management.FilterType_FILTER_IP_ADDRESS, "192.0.2.10")}, ids: []string{"ip", "subject"}, direct: []string{"ip"}, inherited: []string{"subject"}, selected: true},
		{name: "local_and_remote", filters: []*management.Filter{rule("subject", management.FilterType_FILTER_EMAIL_SUBJECT, "*")}, local: email.NewContentFilter(email.ContentFilterConfig{SenderPatterns: []string{"unmatched@example.test"}})},
		{name: "default_deny"},
		{name: "explicit_empty_allow", allow: true, selected: true},
		{name: "other_protocol_is_not_empty", allow: true, filters: []*management.Filter{rule("dns", management.FilterType_FILTER_DNS_DOMAIN, "*")}},
		{name: "subject_does_not_match_body", filters: []*management.Filter{rule("subject", management.FilterType_FILTER_EMAIL_SUBJECT, "*hello*")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			collector := stats.New()
			buffer := capture.NewPacketBuffer(ctx, 32)
			batches := make(chan *pipeline.PacketBatch, 32)
			manager := forwarding.New(forwarding.Config{HunterID: "mail-selection-owner", BatchSize: 1, BatchTimeout: time.Hour, RequireCaptureProvenance: true, CaptureAllowed: func(time.Time) bool { return true }, ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true }, InitialCapturePolicy: []byte("capture-lifetime"), BatchSink: func(batch *pipeline.PacketBatch) error { batches <- batch; return nil }}, collector, mailForwardingBufferProvider{buffer}, ctx, nil)
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			if tt.allow {
				af.SetNoFilterPolicy(NoFilterPolicyAllow)
				initializeEmptyPolicyFixture(t, af)
			}
			require.NoError(t, af.UpdateFiltersChecked(tt.filters))
			h := &Hunter{config: Config{HunterID: "mail-selection-owner"}, packetProducer: manager, applicationFilter: af, statsCollector: collector}
			processor, err := email.NewEmailPacketProcessorChecked(ctx, h, tt.local, email.SMTPStreamFactoryConfig{})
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
			}()
			originals, err := eventfixture.SMTPExchange("354 continue\r\n", time.Now())
			require.NoError(t, err)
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
			// Both native halves ended: all parser callbacks and detached leases must
			// finish before absence is asserted, without a timing-only negative check.
			require.Eventually(t, func() bool { return processor.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
			manager.SendBatch()
			heartbeat := collector.ToProto(0)
			require.EqualValues(t, len(batches), heartbeat.PacketsMatched)
			require.Zero(t, heartbeat.GetBestEffortHandedOffPacketProducts())
			if !tt.selected {
				require.Empty(t, batches)
				return
			}
			require.GreaterOrEqual(t, len(batches), 6)
			var bodyOriginals int
			var matched uint64
			for len(batches) > 0 {
				batch := <-batches
				matched++
				require.Len(t, batch.Packets, 1)
				require.Equal(t, matched, batch.Stats.FilteredMatched)
				require.Equal(t, matched, batch.Stats.SelectedPacketProducts)
				require.Equal(t, []byte("capture-lifetime"), batch.SignedCapturePolicy)
				for _, env := range batch.Packets {
					original, ok := byRaw[string(env.Data)]
					require.True(t, ok)
					require.True(t, original.Packet.Metadata().Timestamp.Equal(env.CaptureTime))
					require.NotZero(t, env.Source.CapturePolicyGeneration)
					metadata := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(env.Metadata.Payload, metadata))
					tcp := original.Packet.TransportLayer().(*layers.TCP)
					require.Equal(t, uint32(tcp.SrcPort), metadata.SrcPort)
					require.Equal(t, uint32(tcp.DstPort), metadata.DstPort)
					require.Equal(t, original.Packet.NetworkLayer().NetworkFlow().Src().String(), metadata.SrcIp)
					text := string(tcp.Payload)
					control := text == "220 ready\r\n"
					if metadata.Email == nil {
						require.True(t, tt.allow || len(tt.direct) > 0, "flow-only original needs independent captured policy evidence")
						if len(tcp.Payload) > 0 && !control {
							bodyOriginals++ // captured IP/empty allow may publish pending owners early
						}
						require.Equal(t, "SMTP", metadata.Protocol)
						require.Equal(t, tt.direct, env.MatchedFilterIDs)
						require.Equal(t, tt.direct, env.DirectMatchedFilterIDs)
						require.Empty(t, env.InheritedMatchedFilterIDs)
						require.Empty(t, metadata.Info)
						continue
					}
					require.False(t, control, "control-only original cannot carry completed email metadata")
					require.Equal(t, tt.ids, env.MatchedFilterIDs)
					require.Equal(t, tt.direct, env.DirectMatchedFilterIDs)
					require.Equal(t, tt.inherited, env.InheritedMatchedFilterIDs)
					require.Equal(t, "captured approval", metadata.Email.Subject)
					require.Equal(t, "sender@example.test", metadata.Email.MailFrom)
					require.Equal(t, []string{"recipient@example.test"}, metadata.Email.RcptTo)
					if len(tcp.Payload) > 0 {
						bodyOriginals++
					}
				}
			}
			require.Equal(t, 6, bodyOriginals)
		})
	}
}

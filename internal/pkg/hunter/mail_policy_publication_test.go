//go:build all

package hunter

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

type publicationMailProcessor struct {
	processor  *email.EmailPacketProcessor
	processed  chan capture.PacketInfo
	continuity bool
}

func (p publicationMailProcessor) SupportedCaptureFilterTypes() []string {
	return p.processor.SupportedCaptureFilterTypes()
}

func (p publicationMailProcessor) PreservesSelectionLifetimes() bool {
	return p.continuity && p.processor.PreservesSelectionLifetimes()
}

func (p publicationMailProcessor) ProcessPacket(info capture.PacketInfo) bool {
	p.processor.ProcessPacket(info)
	p.processed <- info
	return false
}

func TestReliableMailSelectionSurvivesOrdinaryPolicyPublication(t *testing.T) {
	rule := func(id string) *management.Filter {
		return &management.Filter{Id: id, Enabled: true, Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "captured approval"}
	}
	bpf := func(id, pattern string) *management.Filter {
		return &management.Filter{Id: id, Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: pattern}
	}
	for _, tt := range []struct {
		name           string
		initial        []*management.Filter
		updates        [][]*management.Filter
		ids            []string
		captureChanges bool
		unqualified    bool
	}{
		{name: "independent_survivor", initial: []*management.Filter{rule("removed"), rule("surviving")}, updates: [][]*management.Filter{{rule("surviving")}}, ids: []string{"surviving"}},
		{name: "withdrawn", initial: []*management.Filter{rule("removed")}, updates: [][]*management.Filter{nil}},
		{name: "withdrawn_and_readded", initial: []*management.Filter{rule("removed")}, updates: [][]*management.Filter{nil, {rule("removed")}}},
		{name: "new_matching_rule_is_not_historical_authority", initial: []*management.Filter{{Id: "other", Enabled: true, Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "unmatched"}}, updates: [][]*management.Filter{{rule("new")}}},
		{name: "equivalent_bpf_keeps_scope", initial: []*management.Filter{bpf("bpf", "tcp"), rule("removed"), rule("surviving")}, updates: [][]*management.Filter{{bpf("renamed", "tcp"), rule("surviving")}}, ids: []string{"surviving"}},
		{name: "unqualified_analyzer_keeps_strict_boundary", initial: []*management.Filter{rule("removed"), rule("surviving")}, updates: [][]*management.Filter{{rule("surviving")}}, captureChanges: true, unqualified: true},
		{name: "changed_capture_scope_fences_pending_message", initial: []*management.Filter{bpf("bpf", "tcp"), rule("surviving")}, updates: [][]*management.Filter{{bpf("bpf", "tcp port 25"), rule("surviving")}}, captureChanges: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, cert, key, _ := rawIntegrationCertificate(t)
			delivery := packetforwarding.Config{DeliveryProfile: "reliable", AckScope: "receiver", DestinationID: "receiver", TrustedCert: cert, Spool: packetforwarding.SpoolConfig{Directory: filepath.Join(t.TempDir(), "origin"), Protection: "private", MaxBytes: 4 << 20, MaxRecords: 32}}
			spool, err := delivery.SpoolConfig("edge")
			require.NoError(t, err)
			require.NoError(t, packetspool.Initialize(spool))
			// New installs the real reliable-packet policy coordinator. Capture ingress,
			// SMTP parsing and private durable ownership use production paths;
			// this test starts neither a network sender nor physical interface capture.
			h, err := New(Config{HunterID: "edge", Processors: []failover.Endpoint{{Address: "127.0.0.1:55555"}}, BufferSize: 32, BatchSize: 1, BatchTimeout: time.Hour, TLSEnabled: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key, NoFilterPolicy: "deny", SupportedFilterTypes: protocolcatalog.MustLookup("email").SupportedFilterTypes, Packets: delivery})
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(context.Background())
			h.ctx, h.cancel = ctx, cancel
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			af.SetSourceID("edge")
			h.applicationFilter = af
			h.filterManager.SetApplicationFilterUpdater(af)
			require.NoError(t, h.filterManager.SetInitialFilters(tt.initial))
			require.NoError(t, h.captureManager.PrepareBuffer())
			processor, err := email.NewEmailPacketProcessorChecked(ctx, h, nil, email.SMTPStreamFactoryConfig{})
			require.NoError(t, err)
			observed := make(chan capture.PacketInfo, 32)
			h.SetPacketProcessor(publicationMailProcessor{processor: processor, processed: observed, continuity: !tt.unqualified})
			radiusIngress, catalogErr := h.finalizeFilterCapabilities()
			require.NoError(t, catalogErr)
			require.False(t, radiusIngress)
			require.Equal(t, []string{"bpf", "ip_address", "email_address", "email_subject"}, h.config.SupportedFilterTypes)
			require.NoError(t, h.startReliablePacketProducer())
			defer func() {
				cancel()
				h.wg.Wait()
				processor.Close()
				h.captureManager.Stop()
				require.NoError(t, h.Close())
			}()
			originals, err := eventfixture.SMTPExchange("354 continue\r\n", time.Now())
			require.NoError(t, err)
			feed := func(packets []capture.PacketInfo) uint64 {
				for _, info := range packets {
					require.True(t, h.captureManager.GetPacketBuffer().Send(info))
				}
				var generation uint64
				for range packets {
					select {
					case info := <-observed:
						generation = capture.CapturePolicyGeneration(info.Packet)
					case <-time.After(time.Second):
						t.Fatal("capture did not reach SMTP owner")
					}
				}
				return generation
			}
			generation := feed(originals[:7])
			require.NotZero(t, generation)
			require.Zero(t, h.packetSpool.Status().PendingRecords, "incomplete message cannot be retained as selected")
			for _, next := range tt.updates {
				require.NoError(t, h.filterManager.SetInitialFilters(next))
				require.NoError(t, h.filterManager.ApplyPendingInitialE())
			}
			current := feed(originals[7:])
			if tt.captureChanges {
				require.NotEqual(t, generation, current)
				processor.Close() // both incomplete scoped generations must drain without completion
			} else {
				require.Equal(t, generation, current)
				require.Eventually(t, func() bool { return processor.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
			}
			h.packetProducer.SendBatch()
			batches, err := h.packetSpool.BatchesAfter(0, 32)
			require.NoError(t, err)
			if len(tt.ids) == 0 {
				require.Empty(t, batches)
				return
			}
			require.GreaterOrEqual(t, len(batches), 5)
			originalsByRaw := map[string]capture.PacketInfo{}
			for _, info := range originals {
				originalsByRaw[string(info.Packet.Data())] = info
			}
			for _, batch := range batches {
				for _, packet := range batch.Packets {
					original, ok := originalsByRaw[string(packet.Data)]
					require.True(t, ok)
					require.Equal(t, original.Packet.Metadata().Timestamp.UnixNano(), packet.TimestampNs)
					require.Equal(t, tt.ids, packet.MatchedFilterIds)
					require.Equal(t, tt.ids, packet.InheritedMatchedFilterIds)
					require.Empty(t, packet.DirectMatchedFilterIds)
					require.Equal(t, "captured approval", packet.Metadata.Email.Subject)
				}
			}
		})
	}
}

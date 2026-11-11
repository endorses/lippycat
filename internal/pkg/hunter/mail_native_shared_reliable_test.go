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
	"github.com/stretchr/testify/require"
)

func TestReliableNativeSharedMailPolicyPublication(t *testing.T) {
	a, b := nativeSharedSubjectRule("A", "selected-a"), nativeSharedSubjectRule("B", "selected-b")
	common := nativeSharedSubjectRule("common", "selected-*")
	for _, tc := range []struct {
		name           string
		initial        []*management.Filter
		updates        [][]*management.Filter
		sharedIDs      []string
		selectedShared bool
	}{
		{name: "disjoint owner rules preserve grouped eligibility", initial: []*management.Filter{a, b}, selectedShared: true},
		{name: "common rule retains whole original attribution", initial: []*management.Filter{a, b, common}, updates: [][]*management.Filter{{a, b, common}}, selectedShared: true, sharedIDs: []string{"common"}},
		{name: "withdraw A keeping B", initial: []*management.Filter{a, b}, updates: [][]*management.Filter{{b}}},
		{name: "withdraw and readd A", initial: []*management.Filter{a, b}, updates: [][]*management.Filter{{b}, {a, b}}},
		{name: "new matching rule is not historical authority", initial: []*management.Filter{nativeSharedSubjectRule("other", "unmatched"), b}, updates: [][]*management.Filter{{a, b}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, cert, key, _ := rawIntegrationCertificate(t)
			delivery := packetforwarding.Config{DeliveryProfile: "reliable", AckScope: "receiver", DestinationID: "receiver", TrustedCert: cert, Spool: packetforwarding.SpoolConfig{Directory: filepath.Join(t.TempDir(), "origin"), Protection: "private", MaxBytes: 4 << 20, MaxRecords: 32}}
			spool, err := delivery.SpoolConfig("edge")
			require.NoError(t, err)
			require.NoError(t, packetspool.Initialize(spool))
			h, err := New(Config{HunterID: "edge", Processors: []failover.Endpoint{{Address: "127.0.0.1:55555"}}, BufferSize: 32, BatchSize: 1, BatchTimeout: time.Hour, TLSEnabled: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key, NoFilterPolicy: "deny", SupportedFilterTypes: protocolcatalog.MustLookup("email").SupportedFilterTypes, Packets: delivery})
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(context.Background())
			h.ctx, h.cancel = ctx, cancel
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			af.SetSourceID("edge")
			h.applicationFilter = af
			h.filterManager.SetApplicationFilterUpdater(af)
			require.NoError(t, h.filterManager.SetInitialFilters(tc.initial))
			require.NoError(t, h.captureManager.PrepareBuffer())
			processor, err := email.NewEmailPacketProcessorChecked(ctx, h, nil, email.SMTPStreamFactoryConfig{})
			require.NoError(t, err)
			observed := make(chan capture.PacketInfo, 32)
			h.SetPacketProcessor(publicationMailProcessor{processor: processor, processed: observed, continuity: true})
			radiusIngress, err := h.finalizeFilterCapabilities()
			require.NoError(t, err)
			require.False(t, radiusIngress)
			require.Equal(t, []string{"bpf", "ip_address", "email_address", "email_subject"}, h.config.SupportedFilterTypes)
			require.NoError(t, h.startReliablePacketProducer())
			t.Cleanup(func() {
				cancel()
				h.wg.Wait()
				processor.Close()
				h.captureManager.Stop()
				require.NoError(t, h.Close())
			})
			originals, shared := nativeSharedMailOriginals(t, []string{"selected-a", "selected-b"})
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
						t.Fatal("capture did not reach native SMTP owner")
					}
				}
				return generation
			}
			generation := feed(originals[:6])
			require.NotZero(t, generation)
			require.Eventually(t, func() bool { return processor.GetBufferStats().TotalPackets == 1 }, time.Second, time.Millisecond, "A's separate originals resolved while shared original waits for B")
			prefix, err := h.packetSpool.BatchesAfter(0, 32)
			require.NoError(t, err)
			for _, batch := range prefix {
				for _, packet := range batch.Packets {
					for seq := range shared {
						require.NotEqual(t, string(originals[seq].Packet.Data()), string(packet.Data), "pending owner cannot enter private reliable spool")
					}
				}
			}
			for _, update := range tc.updates {
				require.NoError(t, h.filterManager.SetInitialFilters(update))
				require.NoError(t, h.filterManager.ApplyPendingInitialE())
			}
			require.Equal(t, generation, feed(originals[6:]), "ordinary email predicate publication preserves qualified capture scope")
			require.Eventually(t, func() bool { return processor.GetBufferStats().ActiveBuffers == 0 }, time.Second, time.Millisecond)
			h.packetProducer.SendBatch()
			batches, err := h.packetSpool.BatchesAfter(0, 32)
			require.NoError(t, err)
			byRaw := make(map[string]uint64, len(originals))
			for _, info := range originals {
				byRaw[string(info.Packet.Data())] = info.SourceSequence
			}
			seen := make(map[uint64]bool)
			var last uint64
			haveLast := false
			for _, batch := range batches {
				for _, packet := range batch.Packets {
					seq, ok := byRaw[string(packet.Data)]
					require.True(t, ok, "durable publication preserves captured original bytes")
					require.False(t, seen[seq])
					seen[seq] = true
					if haveLast {
						require.Greater(t, seq, last)
					}
					last, haveLast = seq, true
					original := originals[seq]
					require.Equal(t, original.Packet.Metadata().Timestamp.UnixNano(), packet.TimestampNs)
					require.EqualValues(t, original.Packet.Metadata().CaptureLength, packet.CaptureLength)
					require.EqualValues(t, original.Packet.Metadata().Length, packet.OriginalLength)
					require.Equal(t, original.Interface, packet.InterfaceName)
					require.EqualValues(t, original.LinkType, packet.LinkType)
					require.NotNil(t, packet.Metadata)
					if shared[seq] {
						require.True(t, tc.selectedShared)
						require.Nil(t, packet.Metadata.Email)
						require.Empty(t, packet.Metadata.Info)
						require.Equal(t, tc.sharedIDs, packet.MatchedFilterIds)
						require.Equal(t, tc.sharedIDs, packet.InheritedMatchedFilterIds)
						require.Empty(t, packet.DirectMatchedFilterIds)
					}
				}
			}
			for seq := range shared {
				require.Equal(t, tc.selectedShared, seen[seq], "native shared original eligibility at durable admission")
			}
			require.True(t, seen[7], "B's standalone selected original survives A withdrawal")
			require.Zero(t, processor.GetBufferStats().RetainedMetadataBytes)
			require.Zero(t, processor.GetBufferStats().AbortedSessions)
		})
	}
}

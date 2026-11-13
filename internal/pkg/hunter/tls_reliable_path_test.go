//go:build all

package hunter

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/stretchr/testify/require"
)

type reliableTLSCaptureProcessor struct {
	*tlscapture.PacketProcessor
	observed chan capture.PacketInfo
}

func (p reliableTLSCaptureProcessor) ProcessPacket(info capture.PacketInfo) bool {
	p.PacketProcessor.ProcessPacket(info)
	p.observed <- info
	return false
}

func TestTLSNativeReliableCustodyPreservesCapturedPredicateLifetimes(t *testing.T) {
	for _, readd := range []bool{false, true} {
		t.Run(map[bool]string{false: "equivalent publication", true: "withdraw and readd"}[readd], func(t *testing.T) {
			_, cert, key, _ := rawIntegrationCertificate(t)
			delivery := packetforwarding.Config{DeliveryProfile: "reliable", AckScope: "receiver", DestinationID: "receiver", TrustedCert: cert, Spool: packetforwarding.SpoolConfig{Directory: filepath.Join(t.TempDir(), "origin"), Protection: "private", MaxBytes: 4 << 20, MaxRecords: 32}}
			spool, err := delivery.SpoolConfig("edge")
			require.NoError(t, err)
			require.NoError(t, packetspool.Initialize(spool))
			h, err := New(Config{HunterID: "edge", Processors: []failover.Endpoint{{Address: "127.0.0.1:55555"}}, BufferSize: 32, BatchSize: 1, BatchTimeout: time.Hour, TLSEnabled: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key, NoFilterPolicy: "deny", SupportedFilterTypes: protocolcatalog.MustLookup("tls").SupportedFilterTypes, Packets: delivery})
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(context.Background())
			h.ctx, h.cancel = ctx, cancel
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			require.NoError(t, af.SetSourceID("edge"))
			h.applicationFilter = af
			h.filterManager.SetApplicationFilterUpdater(af)
			rule := nativeTLSRule("sni", "selected.test")
			require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{rule}))
			require.NoError(t, h.captureManager.PrepareBuffer())
			native, err := tlscapture.NewPacketProcessor(ctx, h, tlscapture.PacketProcessorConfig{Ports: []uint16{18443}, MaxBytes: 64 << 20, MaxSessions: 4, MaxApplicationBytes: 1 << 20, MaxAge: 30 * time.Second, ObservationClock: observationclock.NewReplay()})
			require.NoError(t, err)
			observed := make(chan capture.PacketInfo, 8)
			h.SetPacketProcessor(reliableTLSCaptureProcessor{native, observed})
			_, err = h.finalizeFilterCapabilities()
			require.NoError(t, err)
			require.NoError(t, h.startReliablePacketProducer())
			t.Cleanup(func() {
				cancel()
				h.wg.Wait()
				native.Close()
				h.captureManager.Stop()
				require.NoError(t, h.Close())
				require.Zero(t, native.Stats().RetainedBytes)
			})
			frame := selectorECHHello("selected.test")
			split := len(frame) / 2
			originals := nativeTLSOriginals(t, frame[:split], frame[split:])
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
						t.Fatal("native TLS input did not drain")
					}
				}
				return generation
			}
			generation := feed(originals[:2])
			require.NotZero(t, generation)
			require.Zero(t, h.packetSpool.Status().PendingRecords)
			if readd {
				require.NoError(t, h.filterManager.SetInitialFilters(nil))
				require.NoError(t, h.filterManager.ApplyPendingInitialE())
			}
			require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{rule}))
			require.NoError(t, h.filterManager.ApplyPendingInitialE())
			require.Equal(t, generation, feed(originals[2:]), "ordinary predicate publication preserves the native capture generation")
			require.NoError(t, native.FinishCapture(context.Background()))
			h.packetProducer.SendBatch()
			batches, err := h.packetSpool.BatchesAfter(0, 32)
			require.NoError(t, err)
			if readd {
				require.Empty(t, batches)
				return
			}
			var index int
			for _, batch := range batches {
				for _, packet := range batch.Packets {
					index++
					require.Less(t, index, len(originals))
					require.Equal(t, originals[index].Packet.Data(), packet.Data)
					require.Equal(t, originals[index].Packet.Metadata().Timestamp.UnixNano(), packet.TimestampNs)
					require.EqualValues(t, originals[index].Packet.Metadata().CaptureLength, packet.CaptureLength)
					require.EqualValues(t, originals[index].Packet.Metadata().Length, packet.OriginalLength)
					require.Equal(t, originals[index].Interface, packet.InterfaceName)
					require.Equal(t, []string{"sni"}, packet.InheritedMatchedFilterIds)
					require.Empty(t, packet.DirectMatchedFilterIds)
					require.NotNil(t, packet.Metadata)
					require.Nil(t, packet.Metadata.Tls, "partial original cannot claim a completed TLS packet projection")
				}
			}
			require.Equal(t, 2, index)
		})
	}
}

//go:build processor || tap || all

package processor

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

func TestProcessorEventAnalysisPreservesExplicitProducerSession(t *testing.T) {
	packets, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	for _, path := range []string{"ordinary", "duplicate_ledger", "native", "prepared"} {
		for _, sameSession := range []bool{true, false} {
			name := "changed"
			if sameSession {
				name = "same"
			}
			t.Run(path+"/"+name, func(t *testing.T) {
				p := duplicateTestProcessor(t, path == "duplicate_ledger")
				sink := &collectingSink{}
				require.NoError(t, p.RegisterEventSink(sink, events.KindNTP))
				require.NoError(t, p.eventDispatcher.Start(context.Background()))
				t.Cleanup(func() {
					p.eventRuntime.Close()
					require.NoError(t, p.eventDispatcher.Close(context.Background()))
				})
				for i, info := range packets[3:] {
					session := "first"
					if i == 1 && !sameSession {
						session = "second"
					}
					ci := info.Packet.Metadata().CaptureInfo
					packet := &data.CapturedPacket{Data: info.Packet.Data(), TimestampNs: ci.Timestamp.UnixNano(), LinkType: uint32(info.LinkType), CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length), InterfaceName: info.Interface, Metadata: protocolmeta.Enrich(info.Packet, nil, false)}
					batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: "same-node", ProducerSessionId: session, CaptureEpoch: "same-epoch", Sequence: uint64(i + 1), Packets: []*data.CapturedPacket{packet}})
					require.NoError(t, err)
					switch path {
					case "ordinary", "duplicate_ledger":
						p.emitConsumerProtocolEvents(batch, []*data.CapturedPacket{packet})
					case "native":
						batch.Envelopes[0].Source.Kind = pipeline.SourceLiveCapture
						p.emitConsumerNativeProtocolEvents(batch)
					case "prepared":
						// The prepared entrypoint also handles ordinary members of
						// mixed batches; no file identity is invented here.
						batch.OfflineProvenanceVersion = packetwire.OfflineProvenanceVersion
						require.NoError(t, p.emitPreparedProtocolEvents(batch, []*data.CapturedPacket{packet}))
					}
				}
				require.NoError(t, p.eventDispatcher.Flush(context.Background()))
				sink.mu.Lock()
				defer sink.mu.Unlock()
				replies := 0
				for _, event := range sink.events {
					if reply, ok := event.(events.NTPEvent); ok && reply.Mode == 4 {
						replies++
						if sameSession {
							require.Equal(t, events.AssociationUnique, reply.Association)
						} else {
							require.NotEqual(t, events.AssociationUnique, reply.Association)
							require.Empty(t, reply.AssociationID)
						}
					}
				}
				require.Equal(t, 1, replies)
			})
		}
	}
}

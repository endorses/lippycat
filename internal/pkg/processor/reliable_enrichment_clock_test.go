//go:build processor || tap || all

package processor

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestReliableEnrichmentClockIncludesOpaqueAcceptedRecords(t *testing.T) {
	pki := newRelayTestPKI(t)
	_, certificate, key := pki.identity(t, "central")
	config := reliableMediaConfiguration(t, pki, certificate, key)
	config.MediaRules = MediaRulesConfig{}
	config.EnableDetection = true
	p, err := newTestProcessor(t, config)
	require.NoError(t, err)
	out := p.subscriberManager.Add("clock-observer")
	id := &data.RawPacketIdentity{SourceId: "hunter-a", ProducerSessionId: "session", CaptureEpoch: "epoch", DestinationId: "central", AckScope: "central"}
	negative := time.Unix(-1000, 0)
	makeBatch := func(sequence uint64, payload []byte, at time.Time) *data.PacketBatch {
		batch := enrichmentScopeBatch(t, payload, at, at, "epoch")
		batch.SourceID, batch.ProducerSessionID, batch.CaptureEpoch, batch.Sequence = id.SourceId, id.ProducerSessionId, id.CaptureEpoch, sequence
		wire, err := batch.ToProtoBatchE()
		require.NoError(t, err)
		return wire
	}
	batches := []*data.PacketBatch{
		makeBatch(1, enrichmentScopeTLS, negative),
		makeBatch(2, []byte("unrecognized"), negative.Add(time.Second)),
		{HunterId: id.SourceId, ProducerSessionId: id.ProducerSessionId, CaptureEpoch: id.CaptureEpoch, Sequence: 3,
			Packets: []*data.CapturedPacket{{Data: make([]byte, 14), CaptureLength: 14, OriginalLength: 14, LinkType: uint32(layers.LinkTypeEthernet), TimestampNs: 0}}},
		makeBatch(4, []byte("unrecognized"), negative),
	}
	for _, batch := range batches {
		_, duplicate, err := p.packetCustody.store.Accept(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, Batch: batch})
		require.NoError(t, err)
		require.False(t, duplicate)
	}
	ctx, cancel := context.WithCancel(t.Context())
	p.startPacketCustody(ctx)
	for index := range batches {
		select {
		case observed := <-out:
			require.EqualValues(t, index+1, observed.Sequence)
			require.Len(t, observed.Packets, 1)
			metadata := observed.Packets[0].Metadata
			if index < 2 {
				require.NotNil(t, metadata)
				require.Equal(t, "TLS", metadata.Protocol)
			} else {
				require.True(t, metadata == nil || metadata.Protocol != "TLS", "opaque accepted timestamp must expire earlier cache before a backward packet")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("accepted record was not processed")
		}
	}
	require.Eventually(t, func() bool { return p.packetCustody.replayed.Load() == 4 }, time.Second, time.Millisecond)
	cancel()
	p.packetCustody.wg.Wait()
	require.Equal(t, time.Unix(0, 0), p.packetCustody.watermarks[id.SourceId+"\x00"+id.ProducerSessionId+"\x00"+id.CaptureEpoch])
	require.EqualValues(t, 1, p.packetCustody.late.Load())
}

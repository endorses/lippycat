//go:build processor || tap || all

package processor

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func receiverStatusClient(t *testing.T, pki relayTestPKI, address string) *statusclient.StatusClient {
	t.Helper()
	_, cert, key := pki.identity(t, "observer")
	client, err := statusclient.NewStatusClient(statusclient.ClientConfig{
		Address: address, TLSEnabled: true, TLSCAFile: pki.caFile,
		TLSCertFile: cert, TLSKeyFile: key, Timeout: 5 * time.Second,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	return client
}

func TestRawReceiverStatusReportsCommittedReplayAcrossReconnect(t *testing.T) {
	pki := newRelayTestPKI(t)
	server, cert, key := pki.identity(t, "central")
	config := reliableMediaConfiguration(t, pki, cert, key)
	config.MediaRules = MediaRulesConfig{}
	p, err := newTestProcessor(t, config)
	require.NoError(t, err)
	address := serveRelayTestProcessor(t, p, server, pki.pool)
	observer := receiverStatusClient(t, pki, address)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	verifier, err := packetreceipt.LoadVerifier("central", cert)
	require.NoError(t, err)

	read := func() *management.StatusResponse {
		t.Helper()
		response, err := observer.GetStatus()
		require.NoError(t, err)
		require.NotNil(t, response.GetProcessorStats().GetRawPackets().GetReceiver())
		return response
	}
	epoch := read().ProcessorStats.RawPackets.Receiver.CounterEpoch
	require.NotEmpty(t, epoch)
	check := func(queued, committed, checkpointed, duplicates, late uint64) *management.StatusResponse {
		t.Helper()
		response := read()
		raw := response.ProcessorStats.RawPackets
		require.Equal(t, "reliable", raw.Profile)
		require.Equal(t, queued, raw.QueuedRecords)
		require.True(t, proto.Equal(raw.Receiver, &management.RawPacketReceiverCounters{
			Version: 1, CounterEpoch: epoch, CheckpointedPacketProducts: checkpointed,
			DuplicatePacketProducts: duplicates, LatePacketObservations: late,
			CommittedPacketProducts: proto.Uint64(committed), CommittedSaturated: proto.Bool(false),
		}), "receiver counters: %v", raw.Receiver)
		require.Equal(t, raw.Receiver.CheckpointedPacketProducts, raw.Replayed)
		require.Equal(t, raw.Receiver.DuplicatePacketProducts, raw.Duplicates)
		require.Equal(t, raw.Receiver.LatePacketObservations, raw.Late)
		topology, err := observer.GetTopology()
		require.NoError(t, err)
		require.True(t, proto.Equal(raw.Receiver, topology.GetProcessor().GetRawPacketReceiver()))
		return response
	}
	check(0, 0, 0, 0, 0)
	id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "session", CaptureEpoch: "capture", DestinationId: "central", AckScope: "central"}
	batch := func(sequence uint64, timestamps ...int64) *data.PacketBatch {
		t.Helper()
		b := &data.PacketBatch{HunterId: id.SourceId, ProducerSessionId: id.ProducerSessionId, CaptureEpoch: id.CaptureEpoch, Sequence: sequence}
		for _, at := range timestamps {
			b.Packets = append(b.Packets, &data.CapturedPacket{Data: make([]byte, 64), CaptureLength: 64, OriginalLength: 64, LinkType: 1, TimestampNs: at})
		}
		return b
	}
	first := batch(1, 101, 100, 101)
	stream := openReliableMediaStream(t, ctx, address, pki, id)
	sendReliableMediaBatch(t, stream, verifier, id, first, false)
	check(1, 3, 0, 0, 0) // One durable batch holds three products awaiting local processing.
	require.NoError(t, stream.CloseSend())

	// The retry re-registers the hunter on a new mTLS connection. The store
	// already owns its identical input, including the backward timestamp.
	stream = openReliableMediaStream(t, ctx, address, pki, id)
	sendReliableMediaBatch(t, stream, verifier, id, first, false)
	check(1, 3, 0, 3, 0)
	sendReliableMediaBatch(t, stream, verifier, id, batch(2, 99), false)
	check(2, 4, 0, 3, 0)
	require.NoError(t, stream.CloseSend())

	p.startPacketCustody(ctx)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		got, err := observer.GetStatus()
		require.NoError(c, err)
		require.EqualValues(c, 4, got.GetProcessorStats().GetRawPackets().GetReceiver().GetCheckpointedPacketProducts())
	}, 5*time.Second, 5*time.Millisecond)
	response := check(0, 4, 4, 3, 2) // Both 100 and 99 precede this session's watermark of 101.
	encoded, err := statusclient.StatusResponseToJSON(response, false)
	require.NoError(t, err)
	var output struct {
		Raw struct {
			Receiver *management.RawPacketReceiverCounters `json:"receiver"`
		} `json:"raw_packets"`
	}
	require.NoError(t, json.Unmarshal(encoded, &output))
	require.True(t, proto.Equal(response.ProcessorStats.RawPackets.Receiver, output.Raw.Receiver))
}

func TestRawReceiverStatusAbsentWithoutTerminalStore(t *testing.T) {
	pki := newRelayTestPKI(t)
	server, cert, key := pki.identity(t, "central")
	p, err := newTestProcessor(t, Config{
		ProcessorID: "central", ListenAddr: "127.0.0.1:0", TLSEnabled: true,
		TLSClientAuth: true, TLSCAFile: pki.caFile, TLSCertFile: cert, TLSKeyFile: key,
	})
	require.NoError(t, err)
	client := receiverStatusClient(t, pki, serveRelayTestProcessor(t, p, server, pki.pool))
	response, err := client.GetStatus()
	require.NoError(t, err)
	raw := response.GetProcessorStats().GetRawPackets()
	require.Equal(t, "best_effort", raw.GetProfile())
	require.Nil(t, raw.GetReceiver())
	topology, err := client.GetTopology()
	require.NoError(t, err)
	require.Nil(t, topology.GetProcessor().GetRawPacketReceiver())
}

package source

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func localSMSBudgetMetadata(t *testing.T, envelope *pipeline.PacketEnvelope) *data.PacketMetadata {
	t.Helper()
	result, metadata, ok, err := localSMSResult(envelope, false)
	require.NoError(t, err)
	require.True(t, ok)
	metadata.Protocol = "SIP"
	metadata.Sip = &data.SIPMetadata{CallId: result.CallID, Method: result.Method, CseqMethod: result.CSeqMethod, CseqNumber: result.CSeqNumber, ViaBranch: result.ViaBranch, FromUri: result.FromURI, ToUri: result.ToURI, FromUser: result.FromUser, ToUser: result.ToUser, Sms: grpcadapter.ToProtoSMS(result.SMS)}
	return metadata
}

func TestLocalSMSRewriteEncodingErrorDiscardsOnce(t *testing.T) {
	for _, path := range []string{"deliver", "retired"} {
		t.Run(path, func(t *testing.T) {
			s := smsSource(t, nil)
			env := smsSourcePacket(t, string([]byte{0xff}), "content", 0)
			env.CaptureTime = time.Unix(100, 0)
			if path == "retired" {
				s.smsBoundaryTime.Store(env.CaptureTime.Add(time.Second).UnixNano())
			}
			completed := 0
			s.appendEnvelope(env, nil, func() { completed++ }, nil)
			require.Equal(t, 1, completed)
			require.Empty(t, s.currentBatch)
			counts := s.localBatchStats()
			require.EqualValues(t, 1, counts.GetForwardingMetadataEncodingErrorPacketProducts())
			require.Zero(t, counts.GetForwardingMetadataRefusedPacketProducts())
			require.Zero(t, counts.BatchChannelDrops)
		})
	}
}

func TestLocalSMSNormalizedMetadataTransferPrecedesPendingInput(t *testing.T) {
	for _, finite := range []bool{false, true} {
		for _, outcome := range []string{"complete", "selection", "close"} {
			t.Run(fmt.Sprintf("finite=%t/%s", finite, outcome), func(t *testing.T) {
				first := smsSourcePacket(t, "first", "hel", 1)
				metadata := localSMSBudgetMetadata(t, first)
				cost := localMetadataCost(t, metadata)
				// Both completed originals can be queued even in the live case,
				// where saturation intentionally refuses rather than waits. Pending
				// metadata must nevertheless leave the forwarding pool entirely.
				s := payloadSource(t, 2*(cost+uint64(len(first.Data))))
				s.config.ProtocolMode, s.config.BatchSize = "voip", 1
				if finite {
					s.config.OfflineFiles = []string{"finite"}
				}
				owner := sipretention.New(8<<20, 8<<20)
				require.NoError(t, s.SetSIPRetention(owner))
				require.NoError(t, s.SetSMSConfig(smsflow.Config{Keywords: []string{"hello"}}))
				t.Cleanup(s.closeSMS)
				require.NoError(t, s.setPacketMetadata(first, metadata))
				require.Equal(t, cost, s.ForwardingPayloadSnapshot().Bytes)
				var completed atomic.Int32
				selected := true
				s.appendEnvelope(first, nil, func() { completed.Add(1) }, func(*pipeline.PacketEnvelope) bool { return selected })
				require.Equal(t, 1, s.SMSStats().PendingMessages)
				require.Zero(t, first.PreparedMetadataReservationBytes())
				require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
				require.Positive(t, owner.Snapshot().PayloadBytes)
				require.Positive(t, owner.Snapshot().MetadataBytes)
				require.Zero(t, completed.Load())
				if outcome == "close" {
					s.closeSMS()
				} else {
					selected = outcome == "complete"
					second := smsSourcePacket(t, "second", "lo", 2)
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					if finite {
						require.NoError(t, s.finitePayload.acquire(ctx, smsSourceInfo(second)))
					}
					next := localSMSBudgetMetadata(t, second)
					require.NoError(t, s.setPacketMetadata(second, next))
					// The real controller callback must finish without a generic
					// metadata wait while its decision mutex is held.
					done := make(chan struct{})
					go func() {
						defer close(done)
						s.appendEnvelope(second, nil, func() { completed.Add(1) }, func(*pipeline.PacketEnvelope) bool { return selected })
					}()
					if outcome == "complete" {
						for range 2 {
							select {
							case batch := <-s.Batches():
								batch.RunAfterProcess()
							case <-ctx.Done():
								t.Fatal("SMS callback did not publish completed originals")
							}
						}
					}
					select {
					case <-done:
					case <-ctx.Done():
						t.Fatal("SMS callback retained a forwarding preparation dependency")
					}
					s.finitePayload.release()
				}
				s.closeSMS()
				wantCompleted := 2
				if outcome == "close" {
					wantCompleted = 1
				}
				require.EqualValues(t, wantCompleted, completed.Load())
				require.Zero(t, owner.Snapshot().PayloadBytes)
				require.Zero(t, owner.Snapshot().MetadataBytes)
				require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
			})
		}
	}
}

func TestLocalSMSNormalizedMetadataTransferRefusalPreservesOldOwner(t *testing.T) {
	for _, axis := range []string{"missing", "payload", "metadata"} {
		t.Run(axis, func(t *testing.T) {
			s := payloadSource(t, 1<<20)
			env := &pipeline.PacketEnvelope{}
			require.NoError(t, s.setPacketMetadata(env, localBudgetMetadata()))
			before, metadata := env.PreparedMetadataReservationBytes(), env.Metadata
			var owner *sipretention.Owner
			if axis != "missing" {
				payload, meta := uint64(1<<20), uint64(1<<20)
				if axis == "payload" {
					payload = uint64(len(metadata.Payload)) - 1
				} else {
					meta = before - uint64(len(metadata.Payload)) - 1
				}
				owner = sipretention.New(payload, meta)
				lease, err := owner.TryReserve(0, 0)
				require.NoError(t, err)
				env.SIPRetention = lease
			}
			require.Error(t, transferLocalSMSMetadata(env))
			require.Same(t, metadata, env.Metadata)
			require.Equal(t, before, env.PreparedMetadataReservationBytes())
			require.Equal(t, before, s.ForwardingPayloadSnapshot().Bytes)
			env.ReleaseForwardingPayload()
			env.ReleaseForwardingPayload()
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
	// No bounded preparation exists in the compatibility path, so it needs no
	// invented SIP owner and remains a nonterminal no-op.
	require.NoError(t, transferLocalSMSMetadata(&pipeline.PacketEnvelope{}))
	s := smsSource(t, nil)
	s.forwardingPayloadPool = nil
	s.config.BatchSize = 1
	env := smsSourcePacket(t, "legacy", "hello", 0)
	require.NoError(t, s.setPacketMetadata(env, localSMSBudgetMetadata(t, env)))
	s.appendEnvelope(env, nil, nil, nil)
	batch := <-s.Batches()
	defer batch.RunAfterProcess()
	wire, err := batch.ToProtoBatchE()
	require.NoError(t, err)
	require.Equal(t, "hello", wire.Packets[0].Metadata.Sip.Sms.Text)
}

func TestFiniteSMSNormalizedMetadataReachesNextInputAndEOF(t *testing.T) {
	packets := []*pipeline.PacketEnvelope{smsSourcePacket(t, "first", "hel", 1), smsSourcePacket(t, "second", "lo", 2)}
	owner := sipretention.New(8<<20, 8<<20)
	config := voipprocessor.DefaultConfig()
	config.SIPRetention = owner
	probe := voipprocessor.NewSourceAdapter(voipprocessor.New(config))
	var maxCost, rawBytes uint64
	for _, packet := range packets {
		result := probe.ProcessPacketInfo(smsSourceInfo(packet))
		require.NotNil(t, result)
		require.NotNil(t, result.GetMetadata().Sip.Sms)
		maxCost = max(maxCost, localMetadataCost(t, result.GetMetadata()))
		rawBytes += uint64(len(packet.Data))
		result.Release()
	}
	probe.Close()
	// Both original packet spans and one complete normalization fit. The
	// independent SMS owner, rather than an increased forwarding cap, holds the
	// incomplete multipart entry until the next actual PCAP record arrives.
	path := filepath.Join(t.TempDir(), "multipart.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
	for i, packet := range packets {
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1000+int64(i), 0), CaptureLength: len(packet.Data), Length: len(packet.Data)}, packet.Data))
	}
	require.NoError(t, file.Close())
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, ProtocolMode: "voip", ForwardingPayloadBytes: rawBytes + maxCost, BatchSize: 1, BatchBuffer: 1, BatchTimeout: time.Hour})
	require.NoError(t, s.SetSIPRetention(owner))
	require.NoError(t, s.SetSMSConfig(smsflow.Config{Keywords: []string{"hello"}}))
	adapter := voipprocessor.NewSourceAdapter(voipprocessor.New(config))
	t.Cleanup(adapter.Close)
	s.SetVoIPProcessor(adapter)
	_, done := finiteLocalStart(t, s)
	batches := finiteLocalCollect(t, s)
	require.NoError(t, finiteLocalResult(t, done))
	var count int
	for _, batch := range batches {
		wire, err := batch.ToProtoBatchE()
		require.NoError(t, err)
		for _, packet := range wire.Packets {
			count++
			require.NotNil(t, packet.Metadata)
			require.NotNil(t, packet.Metadata.Sip)
			require.NotNil(t, packet.Metadata.Sip.Sms)
			require.NotNil(t, packet.Metadata.Sip.Sms.Assembly)
			require.Equal(t, "hello", packet.Metadata.Sip.Sms.Assembly.Text)
			i := count - 1
			require.Equal(t, packets[i].Data, packet.Data)
			require.Equal(t, time.Unix(1000+int64(i), 0).UnixNano(), packet.TimestampNs)
		}
	}
	require.Equal(t, 2, count)
	adapter.Close()
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

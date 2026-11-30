package source

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/stretchr/testify/require"
)

func TestLocalSMSRetentionProductionTransportMultipart(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			s := NewLocalSource(LocalSourceConfig{ProtocolMode: "voip", BatchSize: 2, BatchTimeout: time.Hour})
			owner := sipretention.New(8<<20, 8<<20)
			require.NoError(t, s.SetSIPRetention(owner))
			require.NoError(t, s.SetSMSConfig(smsflow.Config{Keywords: []string{"hello"}}))
			ctx, cancel := context.WithCancel(context.Background())
			s.ctx = ctx
			input := make(chan capture.PacketInfo, 2)
			injections := make(chan InjectedPacket, 2)
			if transport == "tcp" {
				s.SetTCPInjectionChannel(injections)
			}
			done := make(chan struct{})
			go func() { defer close(done); s.batchingWorker(input) }()
			t.Cleanup(func() { cancel(); <-done; s.closeSMS() })
			for part, text := range []string{"hel", "lo"} {
				envelope := smsSourcePacket(t, fmt.Sprintf("native-%d", part), text, uint8(part+1))
				if transport == "udp" {
					input <- smsSourceInfo(envelope)
				} else {
					result, _, _, err := localSMSResult(envelope, false)
					require.NoError(t, err)
					injections <- InjectedPacket{PacketInfo: smsTCPInfo(t, envelope), Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: result.CallID, Method: "MESSAGE", CseqMethod: "MESSAGE", CseqNumber: result.CSeqNumber, ViaBranch: result.ViaBranch, Sms: grpcadapter.ToProtoSMS(result.SMS)}}, SIPRetentionOwner: owner}
				}
				if part == 0 {
					require.Eventually(t, func() bool { return s.SMSStats().PendingMessages == 1 }, time.Second, time.Millisecond)
					require.Positive(t, owner.Snapshot().PayloadBytes)
					select {
					case batch := <-s.Batches():
						batch.ReleaseForwardingPayloads()
						t.Fatal("incomplete multipart SMS reached output")
					default:
					}
				}
			}
			select {
			case batch := <-s.Batches():
				t.Cleanup(batch.ReleaseForwardingPayloads)
				wire, err := batch.ToProtoBatchE()
				require.NoError(t, err)
				require.Len(t, wire.Packets, 2)
				for _, packet := range wire.Packets {
					require.Equal(t, "hello", packet.Metadata.Sip.Sms.Assembly.Text)
				}
				cancel()
				<-done
				s.closeSMS()
				batch.ReleaseForwardingPayloads()
				require.Zero(t, owner.Snapshot().PayloadBytes)
				require.Zero(t, owner.Snapshot().MetadataBytes)
			case <-time.After(time.Second):
				t.Fatal("completed multipart SMS did not reach output")
			}
		})
	}
}

func TestLocalSMSRetentionBindingOrdersAndMultipartOutput(t *testing.T) {
	for _, ownerFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("owner-first=%t", ownerFirst), func(t *testing.T) {
			s := NewLocalSource(LocalSourceConfig{ProtocolMode: "voip", BatchSize: 100})
			t.Cleanup(s.closeSMS)
			owner := sipretention.New(8<<20, 8<<20)
			if ownerFirst {
				require.NoError(t, s.SetSIPRetention(owner))
			}
			require.NoError(t, s.SetSMSConfig(smsflow.Config{Keywords: []string{"hello"}}))
			if !ownerFirst {
				require.NoError(t, s.SetSIPRetention(owner))
			}
			s.appendEnvelope(smsSourcePacket(t, "retained-first", "hel", 1), nil, nil, nil)
			require.EqualValues(t, 1, s.SMSStats().PendingMessages)
			require.Empty(t, s.currentBatch)
			require.Positive(t, owner.Snapshot().PayloadBytes)
			require.Positive(t, owner.Snapshot().MetadataBytes)
			s.appendEnvelope(smsSourcePacket(t, "retained-second", "lo", 2), nil, nil, nil)
			batch := smsBatch(t, s)
			t.Cleanup(batch.ReleaseForwardingPayloads)
			wire, err := batch.ToProtoBatchE()
			require.NoError(t, err)
			require.Len(t, wire.Packets, 2)
			for _, packet := range wire.Packets {
				require.Equal(t, "hello", packet.Metadata.Sip.Sms.Assembly.Text)
			}
			s.closeSMS()
			require.Positive(t, owner.Snapshot().PayloadBytes, "published envelopes own their retained handoff after controller close")
			batch.ReleaseForwardingPayloads()
			batch.ReleaseForwardingPayloads()
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

func TestLocalSMSRetentionRefusalPreservesFiniteErrorAxis(t *testing.T) {
	for _, payload := range []bool{false, true} {
		t.Run(fmt.Sprintf("payload=%t", payload), func(t *testing.T) {
			s := NewLocalSource(LocalSourceConfig{ProtocolMode: "voip", BatchSize: 100})
			t.Cleanup(s.closeSMS)
			s.config.OfflineFiles = []string{"finite-input.pcap"}
			want := sipretention.ErrMetadataFull
			if payload {
				want = sipretention.ErrPayloadFull
			}
			owner := sipretention.New(8<<20, 8<<20)
			require.NoError(t, s.SetSIPRetention(owner))
			require.NoError(t, s.SetSMSConfig(smsflow.Config{Keywords: []string{"hello"}}))
			// An independently retained sibling fills only the selected axis after
			// controller startup, so refusal belongs to processing rather than binding.
			snapshot := owner.Snapshot()
			var heldPayload, heldMetadata uint64
			if payload {
				heldPayload = snapshot.PayloadLimit - snapshot.PayloadBytes
			} else {
				heldMetadata = snapshot.MetadataLimit - snapshot.MetadataBytes
			}
			require.NoError(t, owner.Reserve(heldPayload, heldMetadata))
			held := true
			t.Cleanup(func() {
				if held {
					owner.Release(heldPayload, heldMetadata)
				}
			})
			s.appendEnvelope(smsSourcePacket(t, "refused", "hel", 1), nil, nil, nil)
			s.offlineErrorMu.Lock()
			err := s.offlineError
			s.offlineErrorMu.Unlock()
			require.ErrorIs(t, err, want)
			require.Empty(t, s.currentBatch)
			require.Zero(t, s.SMSStats().PendingMessages)
			s.closeSMS()
			owner.Release(heldPayload, heldMetadata)
			held = false
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

//go:build (processor || tap || all) && li

package processor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket/layers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func completedCallSIP(t *testing.T, at time.Time, callID, method, from string, sequence uint64) *data.CapturedPacket {
	t.Helper()
	raw := fmt.Appendf(nil, "%s %s SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-%d\r\nFrom: <%s>;tag=caller\r\nTo: <%s>\r\nCall-ID: %s\r\nCSeq: %d %s\r\nContent-Length: 0\r\n\r\n", method, dirRemoteURI, sequence, from, dirRemoteURI, callID, sequence, method)
	frame := liTestSIPFrame(t, raw, false)
	return &data.CapturedPacket{Data: frame, LinkType: uint32(layers.LinkTypeEthernet), TimestampNs: at.UnixNano(),
		CaptureLength: uint32(len(frame)), OriginalLength: uint32(len(frame)),
		Metadata: &data.PacketMetadata{Protocol: "SIP", Sip: &data.SIPMetadata{CallId: callID, Method: method, CseqMethod: method, CseqNumber: sequence, FromUri: dirTargetURI}},
	}
}

func TestProcessorCompletedCallKeepsOnlyIndependentlyAuthorizedSignaling(t *testing.T) {
	for _, origin := range []string{"local", "remote", "offline"} {
		t.Run(origin, func(t *testing.T) {
			dir := t.TempDir()
			p, err := newTestProcessor(t, Config{
				ProcessorID: "completed-signaling", ListenAddr: "localhost:0", MaxHunters: 1, LIEnabled: true,
				PcapWriterConfig: &PcapWriterConfig{Enabled: true, OutputDir: dir, FilePattern: "{callid}.pcap", SyncInterval: time.Hour},
			})
			require.NoError(t, err)
			p.ctx, p.cancel = context.WithCancel(context.Background())
			require.NoError(t, p.startLIManager())
			did, xid := uuid.New(), uuid.New()
			require.NoError(t, p.liManager.CreateDestination(&li.Destination{DID: did, Address: "mdf.example.invalid", Port: 9999, X2Enabled: true, X3Enabled: true}))
			require.NoError(t, p.liManager.ActivateTask(&li.InterceptTask{XID: xid, Targets: []li.TargetIdentity{dirTarget}, DestinationIDs: []uuid.UUID{did}, DeliveryType: li.DeliveryX2andX3}))
			filterID := "li-" + xid.String() + "-0"
			const callID = "completed-signaling@example.invalid"
			at := time.Now().UTC()
			replayIdentity := packetwire.BestEffortReplayIdentity{ProducerSessionID: "test-run", CaptureEpoch: "test-pass"}
			newPacket := func(method, from string, sequence uint64) *data.CapturedPacket {
				packet := completedCallSIP(t, at.Add(time.Duration(sequence)*time.Millisecond), callID, method, from, sequence)
				packet.MatchedFilterIds, packet.DirectMatchedFilterIds = []string{filterID}, []string{filterID}
				return packet
			}
			batchFor := func(packet *data.CapturedPacket, trusted bool) *source.PacketBatch {
				if origin == "offline" {
					when := time.Unix(0, packet.TimestampNs)
					batch := bestEffortPreparedBatch(t, replayIdentity, withOfflineLICapture(t, packet, when, when, false, false))
					batch.MediaSourceTrusted = trusted
					batch.HistoricalReplay = true
					return batch
				}
				batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: origin, Packets: []*data.CapturedPacket{packet}})
				require.NoError(t, err)
				batch.MediaSourceTrusted = trusted
				if origin == "local" {
					batch.Envelopes[0].Source.Kind = pipeline.SourceLiveCapture
				}
				return batch
			}
			invite := batchFor(newPacket("INVITE", dirTargetURI, 1), true)
			process := p.processBatchChecked
			key := callID
			if origin == "offline" {
				capture, err := p.beginPreparedCallCaptureForBestEffort(invite, replayIdentity)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, capture.Finish(context.Background())) })
				process = capture.ProcessBatch
				scope, err := fileCallScope(capture.scope, invite.Envelopes[0].Source.ObservationScope)
				require.NoError(t, err)
				key = scopedCallKey(scope, callID)
			}
			require.NoError(t, process(invite))
			result := p.callLifecycle.Finalize(key, CallFinalizationProtocolComplete)
			require.True(t, result.Finalized)
			require.NoError(t, result.Err)
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Len(t, entries, 1)
			original, err := os.ReadFile(filepath.Join(dir, entries[0].Name()))
			require.NoError(t, err)
			before := p.getLIEncodingStats()
			mediaState := liMediaDirection.Stats().CallsTracked

			// A current direct match reaches X2 even though the call writer is
			// already closed. An inherited filter, an untrusted source, or a
			// packet that no longer matches the selector cannot qualify.
			require.NoError(t, process(batchFor(newPacket("UPDATE", dirTargetURI, 2), true)))
			require.Equal(t, mediaState, liMediaDirection.Stats().CallsTracked)
			if pins, ok := liPinnedCalls.Load(xid); ok {
				_, pinned := pins.(*sync.Map).Load(key)
				require.False(t, pinned)
			}
			inherited := newPacket("UPDATE", dirTargetURI, 3)
			inherited.DirectMatchedFilterIds, inherited.InheritedMatchedFilterIds = nil, []string{filterID}
			require.NoError(t, process(batchFor(inherited, true)))
			untrustedErr := process(batchFor(newPacket("UPDATE", dirTargetURI, 4), false))
			if origin == "offline" {
				require.ErrorContains(t, untrustedErr, "analysis rejected")
			} else {
				require.NoError(t, untrustedErr)
			}
			require.NoError(t, process(batchFor(newPacket("UPDATE", "sip:other@example.invalid", 5), true)))
			rtp := newPacket("UPDATE", dirTargetURI, 6)
			rtp.Data = liTestSIPFrame(t, []byte{0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9}, false)
			rtp.CaptureLength, rtp.OriginalLength = uint32(len(rtp.Data)), uint32(len(rtp.Data))
			rtp.DirectMatchedFilterIds, rtp.InheritedMatchedFilterIds = nil, []string{filterID}
			rtp.Metadata = &data.PacketMetadata{Protocol: "RTP", Sip: &data.SIPMetadata{CallId: callID}, Rtp: &data.RTPMetadata{Ssrc: 9, Sequence: 1}}
			mediaErr := process(batchFor(rtp, true))
			if origin == "offline" {
				require.ErrorContains(t, mediaErr, "analysis rejected")
			} else {
				require.NoError(t, mediaErr)
			}
			require.NoError(t, p.liManager.DeactivateTask(xid))
			require.NoError(t, process(batchFor(newPacket("UPDATE", dirTargetURI, 7), true)))

			after := p.getLIEncodingStats()
			require.Equal(t, before.X2Encoded+1, after.X2Encoded)
			require.Equal(t, before.X3Encoded, after.X3Encoded)
			require.True(t, p.callLifecycle.HasCompletedCall(key))
			unchanged, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Len(t, unchanged, 1)
			contents, err := os.ReadFile(filepath.Join(dir, unchanged[0].Name()))
			require.NoError(t, err)
			require.Equal(t, original, contents)
		})
	}
}

func TestProcessorRetiredTrackerSignalingUsesPrivateLocalSelection(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "managed-signaling", ListenAddr: "localhost:0", MaxHunters: 1, LIEnabled: true})
	require.NoError(t, err)
	p.ctx, p.cancel = context.WithCancel(context.Background())
	require.NoError(t, p.startLIManager())
	p.config.LIHandover.Enabled = true
	p.config.LITaskFilterDistributionScope = "local_only"
	p.config.MediaRules.Sources = []MediaSourceMapping{{HunterID: "local", Interface: "source", HunterDomain: 3}}
	did, xid := uuid.New(), uuid.New()
	require.NoError(t, p.liManager.CreateDestination(&li.Destination{DID: did, Address: "mdf.example.invalid", Port: 9999, X2Enabled: true, X3Enabled: true}))
	require.NoError(t, p.liManager.ActivateTask(&li.InterceptTask{XID: xid, Targets: []li.TargetIdentity{dirTarget}, DestinationIDs: []uuid.UUID{did}, DeliveryType: li.DeliveryX2andX3}))
	before := p.getLIEncodingStats()
	for _, tc := range []struct {
		name          string
		source        pipeline.SourceKind
		domain        uint32
		retired       bool
		matchedFilter bool
	}{
		{name: "verified local", source: pipeline.SourceLiveCapture, domain: 3, retired: true},
		{name: "mapped to another domain", source: pipeline.SourceLiveCapture, domain: 4, retired: true},
		{name: "unsigned remote", source: pipeline.SourceGRPC, domain: 3, retired: true, matchedFilter: true},
		{name: "unclassified refusal", source: pipeline.SourceLiveCapture, domain: 3, matchedFilter: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packet := completedCallSIP(t, time.Now(), "retired-tracker@example.invalid", "UPDATE", dirTargetURI, 2)
			packet.InterfaceName = "source"
			packet.ObservationDomain, packet.ObservationDomainKnown = tc.domain, true
			if tc.matchedFilter {
				packet.MatchedFilterIds = []string{"li-" + xid.String() + "-0"}
				packet.DirectMatchedFilterIds = packet.MatchedFilterIds
			}
			batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: "local", Packets: []*data.CapturedPacket{packet}})
			require.NoError(t, err)
			batch.MediaSourceTrusted = true
			batch.Envelopes[0].Source.Kind = tc.source
			batch.Envelopes[0].CallLifecycleRejected = true
			batch.Envelopes[0].CallLifecycleRetired = tc.retired
			require.NoError(t, p.processBatchChecked(batch))
		})
	}
	after := p.getLIEncodingStats()
	require.Equal(t, before.X2Encoded+1, after.X2Encoded)
	require.Equal(t, before.X3Encoded, after.X3Encoded)
	require.Zero(t, p.callLifecycle.Telemetry().ActiveCalls)
}

func TestProcessorRejectedRetrySignalingUsesCurrentDirectTaskMatch(t *testing.T) {
	p, err := newTestProcessor(t, Config{
		ProcessorID: "retry-signaling", ListenAddr: "localhost:0", MaxHunters: 1, LIEnabled: true,
		CallCompletionMonitorConfig: &CallCompletionMonitorConfig{GracePeriod: time.Second, RetryWindow: time.Minute},
	})
	require.NoError(t, err)
	p.ctx, p.cancel = context.WithCancel(context.Background())
	require.NoError(t, p.startLIManager())
	did, xid := uuid.New(), uuid.New()
	require.NoError(t, p.liManager.CreateDestination(&li.Destination{DID: did, Address: "mdf.example.invalid", Port: 9999, X2Enabled: true, X3Enabled: true}))
	require.NoError(t, p.liManager.ActivateTask(&li.InterceptTask{XID: xid, Targets: []li.TargetIdentity{dirTarget}, DestinationIDs: []uuid.UUID{did}, DeliveryType: li.DeliveryX2andX3}))
	filterIDs := []string{"li-" + xid.String() + "-0"}
	const callID = "retry-signaling@example.invalid"
	at := time.Now().UTC()
	packet := func(method string, response uint32, branch, tag, from string, sequence uint64) *data.CapturedPacket {
		start := fmt.Sprintf("%s %s SIP/2.0", method, dirRemoteURI)
		if response != 0 {
			start = fmt.Sprintf("SIP/2.0 %d Test Response", response)
		}
		to := "<" + dirRemoteURI + ">"
		if tag != "" {
			to += ";tag=" + tag
		}
		raw := fmt.Appendf(nil, "%s\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-%s\r\nFrom: <%s>;tag=caller\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: %d %s\r\nContent-Length: 0\r\n\r\n",
			start, branch, from, to, callID, sequence, method)
		frame := liTestSIPFrame(t, raw, false)
		at = at.Add(time.Millisecond)
		return &data.CapturedPacket{Data: frame, LinkType: uint32(layers.LinkTypeEthernet), TimestampNs: at.UnixNano(),
			CaptureLength: uint32(len(frame)), OriginalLength: uint32(len(frame)), MatchedFilterIds: filterIDs, DirectMatchedFilterIds: filterIDs,
			Metadata: &data.PacketMetadata{Protocol: "SIP", Sip: &data.SIPMetadata{CallId: callID, Method: method, ResponseCode: response,
				CseqMethod: method, CseqNumber: sequence, FromUri: dirTargetURI, ToUri: dirRemoteURI, FromTag: "caller", ToTag: tag, ViaBranch: "z9hG4bK-" + branch}}}
	}
	process := func(trusted bool, packets ...*data.CapturedPacket) {
		batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: "remote", Packets: packets})
		require.NoError(t, err)
		batch.MediaSourceTrusted = trusted
		require.NoError(t, p.processBatchChecked(batch))
	}
	process(true, packet("INVITE", 0, "initial", "", dirTargetURI, 1),
		packet("INVITE", 407, "initial", "challenge", dirTargetURI, 1),
		packet("ACK", 0, "initial", "challenge", dirTargetURI, 1))
	callBefore, ok := p.callAggregator.GetCall(callID)
	require.True(t, ok)
	require.False(t, callBefore.RetryDeadline.IsZero())
	before := p.getLIEncodingStats()

	// A filter inherited from the call, a false raw identity, or an untrusted
	// batch cannot supply the rejected transaction's opening evidence.
	inherited := packet("INVITE", 0, "inherited", "", dirTargetURI, 1)
	inherited.DirectMatchedFilterIds, inherited.InheritedMatchedFilterIds = nil, filterIDs
	process(true, inherited, packet("INVITE", 200, "inherited", "inherited-peer", dirTargetURI, 1))
	process(true, packet("INVITE", 0, "spoofed", "", "sip:other@example.invalid", 1),
		packet("INVITE", 200, "spoofed", "spoofed-peer", dirTargetURI, 1))
	process(false, packet("INVITE", 0, "untrusted", "", dirTargetURI, 1))
	process(true, packet("INVITE", 200, "untrusted", "untrusted-peer", dirTargetURI, 1))
	p.config.LIHandover.Enabled = true
	process(true, packet("INVITE", 0, "unsigned", "", dirTargetURI, 1))
	p.config.LIHandover.Enabled = false
	process(true, packet("INVITE", 200, "unsigned", "unsigned-peer", dirTargetURI, 1))
	require.Equal(t, before.X2Encoded, p.getLIEncodingStats().X2Encoded)

	// Exact transaction and dialog evidence permits the current SIP task to
	// observe the rejected retry while the original call remains unchanged.
	process(true, packet("INVITE", 0, "retry", "", dirTargetURI, 1),
		packet("INVITE", 200, "retry", "retry-peer", "sip:other@example.invalid", 1),
		packet("ACK", 0, "retry-ack", "retry-peer", dirTargetURI, 1))
	require.Equal(t, before.X2Encoded+1, p.getLIEncodingStats().X2Encoded)
	process(true, packet("INVITE", 200, "retry", "retry-peer", dirTargetURI, 1),
		packet("ACK", 0, "retry-ack", "retry-peer", dirTargetURI, 1),
		packet("BYE", 0, "retry-bye", "retry-peer", dirTargetURI, 2),
		packet("BYE", 200, "retry-bye", "retry-peer", dirTargetURI, 2))
	after := p.getLIEncodingStats()
	require.Equal(t, before.X2Encoded+5, after.X2Encoded)
	require.Equal(t, before.X3Encoded, after.X3Encoded)
	callAfter, ok := p.callAggregator.GetCall(callID)
	require.True(t, ok)
	require.Equal(t, callBefore.State, callAfter.State)
	require.Equal(t, callBefore.PacketCount, callAfter.PacketCount)
	require.Equal(t, callBefore.RetryDeadline, callAfter.RetryDeadline)
	require.False(t, p.callLifecycle.HasCompletedCall(callID))
}

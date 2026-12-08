//go:build (processor || tap || all) && li && linux

package processor

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket/layers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestProcessorCancelledAttemptContinuationKeepsAuthorizedOutputs(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	products := serveTestMDF(t, listener)
	clock := &protocolHandoverClock{}
	const grace = time.Second
	dir := t.TempDir()
	cfg := storageKeyStartupConfig(t)
	cfg.ProcessorID = "continuation"
	cfg.PcapWriterConfig = &PcapWriterConfig{Enabled: true, OutputDir: dir, FilePattern: "{timestamp}_{callid}.pcap", SyncInterval: time.Hour}
	cfg.CallCompletionMonitorConfig = &CallCompletionMonitorConfig{GracePeriod: grace, Now: clock.now}
	p, err := newTestProcessor(t, cfg)
	require.NoError(t, err)
	p.ctx, p.cancel = context.WithCancel(context.Background())
	require.NoError(t, p.startLIManager())
	p.callAggregator.SetBYETimewait(grace)
	monitor := p.sessionOutputManager.monitor.(*CallCompletionMonitor)

	destination, task := uuid.New(), uuid.New()
	require.NoError(t, p.liManager.CreateDestination(&li.Destination{
		DID: destination, Address: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port,
		X2Enabled: true, X3Enabled: true, ProtocolType: "X2andX3",
	}))
	require.NoError(t, p.liManager.ActivateTask(&li.InterceptTask{
		XID: task, Targets: []li.TargetIdentity{dirTarget}, DestinationIDs: []uuid.UUID{destination}, DeliveryType: li.DeliveryX2andX3,
	}))
	filterID := "li-" + task.String() + "-0"
	const callID = "synthetic-continuation@example.invalid"
	start := time.Now().UTC()
	clock.set(start)

	process := func(hunter string, packet *data.CapturedPacket, media bool) {
		t.Helper()
		packet.MatchedFilterIds = []string{filterID}
		if media {
			packet.InheritedMatchedFilterIds = []string{filterID}
		} else {
			packet.DirectMatchedFilterIds = []string{filterID}
		}
		batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: hunter, Packets: []*data.CapturedPacket{packet}})
		require.NoError(t, err)
		batch.MediaSourceTrusted = true
		require.NoError(t, p.processBatchChecked(batch))
	}
	nextProduct := func() *x2x3.PDU {
		t.Helper()
		select {
		case product := <-products:
			require.Equal(t, task, product.Header.XID)
			return product
		case <-time.After(5 * time.Second):
			t.Fatalf("expected an authorized MDF product: encoding=%+v delivery=%+v", p.getLIEncodingStats(), liDeliveryClient.Stats())
			return nil
		}
	}
	generation := func() uint64 {
		t.Helper()
		admission, err := p.callLifecycle.Admit(callID)
		require.NoError(t, err)
		defer admission.Release()
		return admission.Generation()
	}

	var wantSIP [][]byte
	var correlation uint64
	sendSIP := func(hunter, startLine, method string, cseq uint64, branch, peer, sdp string, retain bool) {
		t.Helper()
		to := "<" + dirTargetURI + ">"
		if peer != "" {
			to += ";tag=" + peer
		}
		raw := fmt.Appendf(nil, "%s\r\nVia: SIP/2.0/UDP 10.23.0.1;branch=%s\r\nFrom: <%s>;tag=caller\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: %d %s\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
			startLine, branch, dirRemoteURI, to, callID, cseq, method, len(sdp), sdp)
		parsed, err := sip.Parse(raw, sip.ParseOptions{})
		require.NoError(t, err)
		packet := protocolHandoverPacket(t, clock.now(), &layers.UDP{SrcPort: 5060, DstPort: 5060}, raw)
		packet.Metadata.Protocol = "SIP"
		packet.Metadata.Sip = &data.SIPMetadata{
			CallId: parsed.CallID, Method: parsed.Method, ResponseCode: uint32(parsed.ResponseCode),
			CseqMethod: parsed.CSeqMethod, CseqNumber: parsed.CSeqNumber, ViaBranch: parsed.ViaBranch,
			FromUser: parsed.FromUser, ToUser: parsed.ToUser, FromUri: parsed.FromURI, ToUri: parsed.ToURI,
			FromTag: parsed.FromTag, ToTag: parsed.ToTag, MediaPorts: sip.MediaPorts(parsed.SDP),
		}
		process(hunter, packet, false)
		if retain {
			wantSIP = append(wantSIP, packet.Data)
		}
		product := nextProduct()
		require.Equal(t, x2x3.PDUTypeX2, product.Header.Type)
		require.Equal(t, raw, product.Payload)
		if correlation == 0 {
			correlation = product.Header.CorrelationID
		}
		require.Equal(t, correlation, product.Header.CorrelationID)
	}

	const first = "z9hG4bK-first"
	const second = "z9hG4bK-next"
	invite := "INVITE " + dirTargetURI + " SIP/2.0"
	offer := "v=0\r\nc=IN IP4 10.23.0.1\r\nm=audio 40000 RTP/AVP 0\r\n"
	answer := "v=0\r\nc=IN IP4 10.23.0.2\r\nm=audio 40002 RTP/AVP 0\r\n"
	sendSIP("edge-a", invite, "INVITE", 1, first, "", offer, true)
	originalGeneration := generation()
	sendSIP("edge-a", "CANCEL "+dirTargetURI+" SIP/2.0", "CANCEL", 1, first, "", "", true)
	sendSIP("edge-b", "SIP/2.0 200 OK", "CANCEL", 1, first, "first-peer", "", true)
	pending, exists := p.callAggregator.GetCall(callID)
	require.True(t, exists)
	require.Equal(t, voip.CallStateTrying, pending.State)

	sendSIP("edge-b", "SIP/2.0 487 Request Terminated", "INVITE", 1, first, "first-peer", "", true)
	cancelled, exists := p.callAggregator.GetCall(callID)
	require.True(t, exists)
	require.Equal(t, voip.CallStateCancelled, cancelled.State)
	require.True(t, cancelled.RetryDeadline.Equal(start.Add(grace)))
	monitor.checkEndedCalls()
	monitor.processPendingClose()
	require.False(t, p.callLifecycle.HasCompletedCall(callID))
	clock.set(start.Add(grace / 2))
	sendSIP("edge-a", invite, "INVITE", 2, second, "", offer, true)
	sendSIP("edge-b", "SIP/2.0 200 OK", "INVITE", 2, second, "second-peer", answer, true)
	require.Equal(t, originalGeneration, generation())
	active, exists := p.callAggregator.GetCall(callID)
	require.True(t, exists)
	require.Equal(t, voip.CallStateActive, active.State)

	clock.set(start.Add(grace))
	monitor.checkEndedCalls()
	monitor.processPendingClose()
	require.False(t, p.callLifecycle.HasCompletedCall(callID), "the previous deadline cannot retire the continued call")
	media := protocolHandoverRTP(t, clock.now(), 1)
	media.Metadata.Sip.CallId = callID
	process("edge-b", media, true)
	content := nextProduct()
	require.Equal(t, x2x3.PDUTypeX3, content.Header.Type)
	require.Equal(t, x2x3.PayloadFormatRTP, content.Header.PayloadFormat)
	require.Equal(t, correlation, content.Header.CorrelationID)
	require.Equal(t, media.Data, content.Payload)

	sendSIP("edge-b", "BYE "+dirTargetURI+" SIP/2.0", "BYE", 3, "z9hG4bK-bye", "second-peer", "", true)
	clock.set(start.Add(2 * grace))
	monitor.checkEndedCalls()
	clock.set(start.Add(3 * grace))
	monitor.processPendingClose()
	require.True(t, p.callLifecycle.HasCompletedCall(callID))
	require.Equal(t, wantSIP, protocolHandoverPCAP(t, dir, "sip"))
	require.Equal(t, [][]byte{media.Data}, protocolHandoverPCAP(t, dir, "rtp"))

	sendSIP("edge-b", "UPDATE "+dirTargetURI+" SIP/2.0", "UPDATE", 4, "z9hG4bK-update", "second-peer", "", false)
	before := p.getLIEncodingStats()
	lateMedia := protocolHandoverRTP(t, clock.now(), 2)
	lateMedia.Metadata.Sip.CallId = callID
	process("edge-b", lateMedia, true)
	require.Equal(t, before.X3Encoded, p.getLIEncodingStats().X3Encoded)
	require.Equal(t, wantSIP, protocolHandoverPCAP(t, dir, "sip"))
	require.Equal(t, [][]byte{media.Data}, protocolHandoverPCAP(t, dir, "rtp"))
}

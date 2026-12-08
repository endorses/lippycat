//go:build (processor || tap || all) && li && linux

package processor

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/voip"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// Replay complete frames through the native SIP parser and source verdict so
// both output assertions also exercise the local call admission path.
func TestNativeDialogSignalingReachesAuthorizedOutputs(t *testing.T) {
	const grace = time.Second
	const retryWindow = 3 * time.Second
	const diversionWindow = 4 * time.Second
	const peer = "peer"
	const first = "first"
	invite := dialogReplayMessage{method: "INVITE", cseq: 1, branch: first}
	progress := invite.reply("183 Session Progress", peer)
	progress.headers = "Require: 100rel\r\nRSeq: 91\r\n"
	progress.sdp = dialogReplaySDP("192.0.2.2", 20004)
	prack := dialogReplayMessage{method: "PRACK", cseq: 2, branch: "prack", toTag: peer, headers: "RAck: 91 1 INVITE\r\n"}
	update := dialogReplayMessage{method: "UPDATE", cseq: 3, branch: "update", toTag: peer, sdp: dialogReplaySDP("192.0.2.1", 20006)}
	updateReply := update.reply("200 OK", peer)
	updateReply.sdp = dialogReplaySDP("192.0.2.2", 20008)
	reverseUpdate := dialogReplayMessage{method: "UPDATE", cseq: 2, branch: "reverse-update", toTag: peer, reverse: true, sdp: dialogReplaySDP("192.0.2.2", 20010)}
	reverseUpdateReply := reverseUpdate.reply("200 OK", peer)
	reverseUpdateReply.sdp = dialogReplaySDP("192.0.2.1", 20012)
	answer := invite.reply("200 OK", peer)
	cancel := dialogReplayMessage{method: "CANCEL", cseq: 1, branch: first}
	negativeACK := dialogReplayMessage{method: "ACK", cseq: 1, branch: first, toTag: peer}
	cancelled := []dialogReplayMessage{invite, invite.reply("180 Ringing", peer), cancel, cancel.reply("200 OK", peer), invite.reply("487 Request Terminated", peer), negativeACK}
	continued := dialogReplayMessage{method: "INVITE", cseq: 2, branch: "continued"}
	bye := dialogReplayMessage{method: "BYE", cseq: 2, branch: "bye", toTag: peer}
	ack := dialogReplayMessage{method: "ACK", cseq: 1, branch: "ack", toTag: peer}
	challengedBYE := bye.reply("407 Proxy Authentication Required", peer)
	challengedBYE.headers = "Proxy-Authenticate: Digest realm=\"example.invalid\", nonce=\"fixture\"\r\n"
	retryBYE := dialogReplayMessage{method: "BYE", cseq: 3, branch: "bye-retry", toTag: peer, headers: testProxyAuthorization}
	hops := dialogReplayAtThreeHops([]dialogReplayMessage{invite, answer, ack, bye, bye.reply("200 OK", peer)})
	forwarded := dialogReplayMessage{method: "INVITE", cseq: 1, branch: "forwarded"}
	const forwardedPeer = "forwarded-peer"
	reinvites := append(append([]dialogReplayMessage(nil), cancelled...), forwarded, forwarded.reply("200 OK", forwardedPeer))
	for seq := uint64(2); seq <= 11; seq++ {
		reinvite := dialogReplayMessage{method: "INVITE", cseq: seq, branch: fmt.Sprintf("reinvite-%d", seq), toTag: forwardedPeer, sdp: dialogReplaySDP("192.0.2.1", 21000+uint16(seq)*2)}
		ack := dialogReplayMessage{method: "ACK", cseq: seq, branch: fmt.Sprintf("ack-%d", seq), toTag: forwardedPeer}
		reinvites = append(reinvites, reinvite, reinvite.reply("200 OK", forwardedPeer), ack)
	}
	// An exact transaction ACK reaches the call PCAP during terminal grace.
	// Rejected signaling can still have independent X2 authorization.
	terminalInvite := invite
	terminalInvite.sdp = dialogReplaySDP("192.0.2.1", 24000)
	wrongACK := negativeACK
	wrongACK.branch = "wrong-branch"
	wrongACK.omitCallPCAP = true
	lateACK := negativeACK
	lateACK.delay = grace
	lateACK.headers = "User-Agent: replay-late\r\n"
	lateACK.omitCallPCAP = true
	rejectedInvite := dialogReplayMessage{method: "INVITE", cseq: 2, branch: "rejected",
		sdp: terminalInvite.sdp, omitCallPCAP: true}
	rejectedAnswer := rejectedInvite.reply("200 OK", "rejected-peer")
	rejectedAnswer.sdp = dialogReplaySDP("192.0.2.2", 24002)
	rejectedMedia := dialogReplayMessage{rtp: true, omitCallPCAP: true}
	type replayCase struct {
		name     string
		messages []dialogReplayMessage
	}
	cases := []replayCase{
		{"early_updates", []dialogReplayMessage{invite, progress, prack, prack.reply("200 OK", peer), update, updateReply, reverseUpdate, reverseUpdateReply, answer}},
		{"ack_after_cancel", cancelled},
		{"ack_before_continuation", append(append([]dialogReplayMessage(nil), cancelled...), continued, continued.reply("200 OK", "continued-peer"))},
		{"bye_at_three_hops", hops},
		{"bye_after_proxy_challenge", []dialogReplayMessage{invite, answer, ack, bye, challengedBYE, retryBYE, retryBYE.reply("200 OK", peer)}},
		{"forwarding_and_reinvites_at_three_hops", dialogReplayAtThreeHops(reinvites)},
		{"terminal_failure_ack_only", []dialogReplayMessage{terminalInvite, terminalInvite.reply("404 Not Found", peer),
			wrongACK, rejectedMedia, rejectedInvite, rejectedAnswer, rejectedMedia, negativeACK, lateACK}},
	}
	for _, status := range []struct {
		name, line, failureHeaders, retryHeaders string
		cseq                                     uint64
		delay                                    time.Duration
	}{
		{"401", "401 Unauthorized", "WWW-Authenticate: Digest realm=\"example.invalid\", nonce=\"fixture\"\r\n", testAuthorization, 2, 2 * grace},
		{"407", "407 Proxy Authentication Required", "Proxy-Authenticate: Digest realm=\"example.invalid\", nonce=\"fixture\"\r\n", testProxyAuthorization, 2, 2 * grace},
		{"422", "422 Session Interval Too Small", "Min-SE: 1800\r\n", "Session-Expires: 1800\r\n", 2, 2 * grace},
		{"484_retry", "484 Address Incomplete", "", "", 2, 2 * grace},
		{"488_retry", "488 Not Acceptable Here", "", "", 2, 2 * grace},
		{"302", "302 Moved Temporarily", "Contact: <sip:diversion@example.invalid>\r\n", "", 2, 0},
		{"486_retry", "486 Busy Here", "", "", 2, 0},
		{"408_diversion", "408 Request Timeout", "", "", 1, 0},
		{"480_diversion", "480 Temporarily Unavailable", "", "", 1, 0},
		{"486_diversion", "486 Busy Here", "", "", 1, 0},
		{"487_diversion", "487 Request Terminated", "", "", 1, 0},
		{"500_diversion", "500 Server Internal Error", "", "", 1, 3 * grace},
		{"504_diversion", "504 Server Time-out", "", "", 1, 3 * grace},
		{"603_diversion", "603 Decline", "", "", 1, 0},
	} {
		failure := invite.reply(status.line, peer)
		failure.headers = status.failureHeaders
		const continuedPeer = "continued-peer"
		retry := dialogReplayMessage{method: "INVITE", cseq: status.cseq, branch: "retry", headers: status.retryHeaders,
			sdp: dialogReplaySDP("192.0.2.1", 24000), delay: status.delay}
		resumed := retry.reply("200 OK", continuedPeer)
		resumed.sdp = dialogReplaySDP("192.0.2.2", 24002)
		finalACK := dialogReplayMessage{method: "ACK", cseq: retry.cseq, branch: "retry-ack", toTag: continuedPeer}
		finalBYE := dialogReplayMessage{method: "BYE", cseq: retry.cseq + 1, branch: "retry-bye", toTag: continuedPeer}
		messages := []dialogReplayMessage{invite}
		if status.cseq == invite.cseq {
			messages = append(messages, invite.reply("180 Ringing", peer))
		}
		messages = append(messages, failure, negativeACK, retry, resumed, finalACK,
			dialogReplayMessage{rtp: true}, finalBYE, finalBYE.reply("200 OK", continuedPeer))
		cases = append(cases, replayCase{"invite_after_" + status.name, messages})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "dialog.pcap")
			frames, payloads, media := writeDialogReplay(t, path, tc.messages)
			cfg := storageKeyStartupConfig(t)
			cfg.ProcessorID = "dialog-replay"
			// Allow the entire fixture to be pending while the MDF connects.
			cfg.LIDeliveryX2SpoolMaxBytes = 8 << 20
			cfg.PcapWriterConfig = &PcapWriterConfig{Enabled: true, OutputDir: dir, FilePattern: "{timestamp}_{callid}.pcap", SyncInterval: time.Hour}
			cfg.CallCompletionMonitorConfig = &CallCompletionMonitorConfig{GracePeriod: grace, RetryWindow: retryWindow, DiversionWindow: diversionWindow}
			cfg.MediaRules = MediaRulesConfig{Sources: []MediaSourceMapping{{HunterID: "dialog-replay-local", Interface: "dialog.pcap", Domain: 7, HunterDomain: 9}}}
			cfg.LIDeliveryShutdownTimeout = 5 * time.Second
			p, err := newTestProcessor(t, cfg)
			require.NoError(t, err)
			port, products := sipReplayMDF(t)
			destination := &li.Destination{DID: uuid.New(), Address: "127.0.0.1", Port: port, X2Enabled: true, X3Enabled: true, ProtocolType: "X2andX3"}
			require.NoError(t, p.liManager.CreateDestination(destination))
			task := &li.InterceptTask{XID: uuid.New(), Targets: []li.TargetIdentity{dirTarget}, DestinationIDs: []uuid.UUID{destination.DID}, DeliveryType: li.DeliveryX2andX3}
			require.NoError(t, p.liManager.ActivateTask(task))

			local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: cfg.ProcessorID, OfflineFiles: []string{path}, BatchSize: 1, ProtocolMode: "voip"})
			local.SetObservationDomains(map[string]mediaadmission.DomainID{"dialog.pcap": 9})
			filter := sipReplayTaskFilter{id: "li-" + task.XID.String() + "-0"}
			local.SetApplicationFilter(filter)
			nativeCfg := voipprocessor.DefaultConfig()
			nativeCfg.ObservationClock = local.ProtocolObservationClock()
			nativeCfg.ApplicationFilter = filter
			nativeCfg.NeedFilterIDs = true
			nativeCfg.CompletionGrace = grace
			nativeCfg.SIPRetryWindow = retryWindow
			nativeCfg.SIPDiversionWindow = diversionWindow
			nativeCfg.FileCorrelationIsolation = true
			adapter := voipprocessor.NewSourceAdapter(voipprocessor.New(nativeCfg))
			t.Cleanup(adapter.Close)
			local.SetVoIPProcessor(adapter)
			p.SetPacketSource(local)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			productCount := len(payloads) + len(media)
			received := make(chan *x2x3.PDU, productCount)
			go func() {
				defer close(received)
				for range productCount {
					select {
					case product := <-products:
						received <- product
					case <-ctx.Done():
						return
					}
				}
			}()
			before := p.getLIEncodingStats()
			require.NoError(t, p.Start(ctx))
			require.NoError(t, p.Shutdown())
			require.EqualValues(t, len(payloads), p.getLIEncodingStats().X2Encoded-before.X2Encoded)
			require.EqualValues(t, len(media), p.getLIEncodingStats().X3Encoded-before.X3Encoded)
			require.Zero(t, p.liStorage.client.Stats().X2Dropped, "every encoded signaling product must reach delivery")
			require.Equal(t, frames, protocolHandoverPCAP(t, dir, "sip"))
			if len(media) > 0 {
				require.Equal(t, media, protocolHandoverPCAP(t, dir, "rtp"))
			} else {
				rtpFiles, err := filepath.Glob(filepath.Join(dir, "*_rtp.pcap"))
				require.NoError(t, err)
				require.Empty(t, rtpFiles)
			}
			// The MDF reads pooled TLS streams independently. Sequence
			// numbers carry signaling order across those connections.
			parser := x2x3.NewAttributeParser()
			streamPayloads := map[x2x3.PDUType][][]byte{x2x3.PDUTypeX2: payloads, x2x3.PDUTypeX3: media}
			seen := map[x2x3.PDUType][]bool{x2x3.PDUTypeX2: make([]bool, len(payloads)), x2x3.PDUTypeX3: make([]bool, len(media))}
			var correlation uint64
			for i := range productCount {
				product, ok := <-received
				require.True(t, ok, "expected LI product %d: %v", i, ctx.Err())
				require.Equal(t, task.XID, product.Header.XID)
				wantPayloads, known := streamPayloads[product.Header.Type]
				require.True(t, known, "unexpected LI interface %d", product.Header.Type)
				streamSeen := seen[product.Header.Type]
				attribute := x2x3.FindAttribute(product.Attributes, x2x3.AttrSequenceNumber)
				require.NotNil(t, attribute, "LI product lacks its sequence number")
				sequence, err := parser.ParseSequenceNumber(attribute)
				require.NoError(t, err)
				require.Less(t, sequence, uint32(len(wantPayloads)))
				require.False(t, streamSeen[sequence], "duplicate LI interface %d sequence %d", product.Header.Type, sequence)
				require.Equal(t, wantPayloads[sequence], product.Payload, "LI interface %d sequence %d", product.Header.Type, sequence)
				streamSeen[sequence] = true
				if i == 0 {
					correlation = product.Header.CorrelationID
				}
				require.Equal(t, correlation, product.Header.CorrelationID)
			}
		})
	}
}

const testAuthorization = "Authorization: Digest username=\"fixture\", realm=\"example.invalid\", nonce=\"fixture\", uri=\"sip:example.invalid\", response=\"fixture\"\r\n"
const testProxyAuthorization = "Proxy-" + testAuthorization

type dialogReplayMessage struct {
	method, branch, status, toTag, headers, sdp string
	cseq                                        uint64
	delay                                       time.Duration
	hop                                         byte
	reverse                                     bool
	rtp                                         bool
	omitCallPCAP                                bool
}

func (m dialogReplayMessage) reply(status, toTag string) dialogReplayMessage {
	m.status, m.toTag, m.headers, m.sdp = status, toTag, "", ""
	m.delay = 0
	return m
}

func dialogReplayAtThreeHops(messages []dialogReplayMessage) []dialogReplayMessage {
	var observations []dialogReplayMessage
	for _, message := range messages {
		for hop := byte(0); hop < 3; hop++ {
			observation := message
			observation.hop = hop
			observation.branch = fmt.Sprintf("%s-%d", message.branch, hop)
			observations = append(observations, observation)
		}
	}
	return observations
}

func dialogReplaySDP(address string, port uint16) string {
	return fmt.Sprintf("v=0\r\nc=IN IP4 %s\r\nm=audio %d RTP/AVP 0\r\n", address, port)
}

func writeDialogReplay(t *testing.T, path string, messages []dialogReplayMessage) (frames, payloads, media [][]byte) {
	t.Helper()
	f, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(f)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	at := time.Unix(1700000000, 0).UTC()
	for _, m := range messages {
		at = at.Add(time.Millisecond + m.delay)
		fromURI, fromTag, toURI, toTag := dirRemoteURI, "caller", dirTargetURI, m.toTag
		if m.reverse {
			fromURI, fromTag, toURI, toTag = toURI, toTag, fromURI, fromTag
		}
		src, dst := net.IPv4(192, 0, 2, 1+2*m.hop), net.IPv4(192, 0, 2, 2+2*m.hop)
		if m.reverse {
			src, dst = dst, src
		}
		via := src.String()
		start := m.method + " " + toURI + " SIP/2.0"
		if m.status != "" {
			start = "SIP/2.0 " + m.status
			src, dst = dst, src
		}
		to := "<" + toURI + ">"
		if toTag != "" {
			to += ";tag=" + toTag
		}
		var contentType string
		if m.sdp != "" {
			contentType = "Content-Type: application/sdp\r\n"
		}
		udp := &layers.UDP{SrcPort: 5060, DstPort: 5060}
		var payload []byte
		if m.rtp {
			udp.SrcPort, udp.DstPort = 24000, 24002
			payload = make([]byte, 172)
			payload[0] = 0x80
			binary.BigEndian.PutUint16(payload[2:4], 1)
			binary.BigEndian.PutUint32(payload[4:8], 160)
			binary.BigEndian.PutUint32(payload[8:12], 0x12345678)
		} else {
			payload = fmt.Appendf(nil, "%s\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bK-%s\r\nFrom: <%s>;tag=%s\r\nTo: %s\r\nCall-ID: synthetic-dialog@example.invalid\r\nCSeq: %d %s\r\n%s%sContent-Length: %d\r\n\r\n%s",
				start, via, m.branch, fromURI, fromTag, to, m.cseq, m.method, m.headers, contentType, len(m.sdp), m.sdp)
		}
		ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: src, DstIP: dst}
		require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
		frame := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(frame, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, udp, gopacket.Payload(payload)))
		raw := frame.Bytes()
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}, raw))
		if m.rtp {
			if !m.omitCallPCAP {
				media = append(media, raw)
			}
		} else {
			if !m.omitCallPCAP {
				frames = append(frames, raw)
			}
			payloads = append(payloads, payload)
		}
	}
	require.NoError(t, f.Close())
	return frames, payloads, media
}

func TestProcessorCancelledAttemptContinuationKeepsAuthorizedOutputs(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	products := serveTestMDF(t, listener)
	clock := &protocolHandoverClock{}
	const grace = time.Second
	const diversionWindow = 4 * time.Second
	dir := t.TempDir()
	cfg := storageKeyStartupConfig(t)
	cfg.ProcessorID = "continuation"
	cfg.PcapWriterConfig = &PcapWriterConfig{Enabled: true, OutputDir: dir, FilePattern: "{timestamp}_{callid}.pcap", SyncInterval: time.Hour}
	cfg.CallCompletionMonitorConfig = &CallCompletionMonitorConfig{GracePeriod: grace, DiversionWindow: diversionWindow, Now: clock.now}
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
	require.True(t, cancelled.RetryDeadline.Equal(start.Add(diversionWindow)))
	monitor.checkEndedCalls()
	monitor.processPendingClose()
	require.False(t, p.callLifecycle.HasCompletedCall(callID))
	clock.set(start.Add(grace / 2))
	sendSIP("edge-a", invite, "INVITE", 2, second, "", offer, true)
	sendSIP("edge-b", invite, "INVITE", 2, "z9hG4bK-next-hop", "", offer, true)
	sendSIP("edge-b", "SIP/2.0 183 Session Progress", "INVITE", 2, "z9hG4bK-next-hop", "early-peer", "", true)
	sendSIP("edge-b", "SIP/2.0 200 OK", "INVITE", 2, second, "second-peer", answer, true)
	require.Equal(t, originalGeneration, generation())
	active, exists := p.callAggregator.GetCall(callID)
	require.True(t, exists)
	require.Equal(t, voip.CallStateActive, active.State)

	clock.set(start.Add(diversionWindow))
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
	clock.set(start.Add(diversionWindow + grace - time.Nanosecond))
	monitor.checkEndedCalls()
	monitor.processPendingClose()
	require.False(t, p.callLifecycle.HasCompletedCall(callID), "the pending early dialog has the original grace to answer")
	clock.set(start.Add(diversionWindow + grace))
	monitor.checkEndedCalls()
	monitor.processPendingClose()
	require.True(t, p.callLifecycle.HasCompletedCall(callID), "the unanswered early dialog does not extend the BYE grace period")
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

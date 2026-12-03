//go:build all

package hunt

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHuntVoIPTCPReplayFramingAtPacketAndEventReceivers(t *testing.T) {
	const hunterID = "sip-framing-edge"
	dir := t.TempDir()
	path := filepath.Join(dir, "framing.pcap")
	originals, payloadBytes := writeVoIPTCPFramingReplay(t, path)
	cert, key := voipReplayCertificate(t, dir, hunterID)
	rule := &management.Filter{Id: "selected-user", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true}

	t.Run("packets", func(t *testing.T) {
		dir := t.TempDir()
		output := filepath.Join(dir, "selected.pcap")
		p := newVoIPReplayReceiver(t, dir, output, cert, key, rule)
		batches := observeVoIPReplay(t, p)
		runVoIPFileReplay(t, hunterID, p.ListenAddr(), path, cert, key, 1, "--preserve-tcp-originals")
		require.EqualValues(t, 2, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
		checkHTTPCommandReplayPCAP(t, output, originals)

		pending := map[string]bool{"boundary-split": true, "whole-positive": true}
		deadline := time.After(5 * time.Second)
		for len(pending) > 0 {
			select {
			case batch := <-batches:
				require.Equal(t, hunterID, batch.GetHunterId())
				for _, pkt := range batch.GetPackets() {
					callID := pkt.GetMetadata().GetSip().GetCallId()
					require.True(t, pending[callID], "unexpected or repeated SIP message %q", callID)
					delete(pending, callID)
					require.Equal(t, []string{rule.Id}, pkt.GetMatchedFilterIds())
					require.Equal(t, []string{rule.Id}, pkt.GetDirectMatchedFilterIds())
					require.Empty(t, pkt.GetInheritedMatchedFilterIds())
					require.Equal(t, path, pkt.GetOfflineProvenance().GetInputFile())
				}
			case <-deadline:
				t.Fatalf("missing SIP messages %v", pending)
			}
		}
	})

	t.Run("events", func(t *testing.T) {
		p, sink := newVoIPConnectionReceiver(t, t.TempDir(), cert, key, rule)
		runVoIPFileReplay(t, hunterID, p.ListenAddr(), path, cert, key, 1,
			"--forward-mode=events", "--event-delivery-profile=memory_only", "--event-spool-dir="+t.TempDir())
		sink.join()
		require.Zero(t, p.GetStats().TotalPacketsReceived)
		checkVoIPTCPReplayConnection(t, sink, hunterID, path, originals, payloadBytes)
	})
}

func checkVoIPTCPReplayConnection(t *testing.T, sink voipConnectionSink, hunterID, path string, originals []tcpReplayRecord, payloadBytes int) {
	t.Helper()
	require.Len(t, sink.connections, 1)
	conn := <-sink.connections
	env := conn.Envelope()
	require.True(t, events.HasValidDeliveryIdentity(env))
	require.Equal(t, hunterID, env.NodeID)
	require.Equal(t, path, env.Provenance.InputFile)
	require.Equal(t, events.CaptureScopeFiltered, env.CaptureScope)
	require.True(t, env.Partial)
	require.EqualValues(t, layers.IPProtocolTCP, env.Flow.Protocol)
	require.Equal(t, "192.0.2.10", env.Flow.SourceAddress.String())
	require.Equal(t, "192.0.2.20", env.Flow.DestinationAddress.String())
	require.EqualValues(t, 42000, env.Flow.SourcePort)
	require.EqualValues(t, 5060, env.Flow.DestinationPort)
	require.True(t, originals[0].info.Timestamp.Equal(env.Timestamp))
	require.Equal(t, originals[len(originals)-1].info.Timestamp.Sub(originals[0].info.Timestamp), conn.Duration)
	require.EqualValues(t, len(originals), conn.OriginPackets)
	require.EqualValues(t, payloadBytes, conn.OriginBytes)
	// Each segment has a 20-byte IPv4 and TCP header. Ethernet padding
	// on short segments contributes to capture length only.
	require.EqualValues(t, payloadBytes+40*len(originals), conn.OriginIPBytes)
	require.Zero(t, conn.ResponsePackets)
}

func newVoIPTCPReplayWriter(t *testing.T, path string) (func(layers.TCPPort, uint32, []byte) tcpReplayRecord, func()) {
	t.Helper()
	f, err := os.Create(path)
	require.NoError(t, err)
	closeFile := func() { require.NoError(t, f.Close()) }
	writer := pcapgo.NewWriterNanos(f)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	at := time.Unix(1_700_000_000, 250_000_000)
	write := func(client layers.TCPPort, sequence uint32, payload []byte) tcpReplayRecord {
		t.Helper()
		syn := payload == nil
		info, err := eventfixture.SSHSegment(true, layers.TCP{SrcPort: client, DstPort: 5060, Seq: sequence, SYN: syn, PSH: !syn, ACK: !syn}, payload, at)
		require.NoError(t, err)
		record := tcpReplayRecord{data: info.Packet.Data(), info: info.Packet.Metadata().CaptureInfo}
		require.NoError(t, writer.WritePacket(record.info, record.data))
		at = at.Add(time.Millisecond)
		return record
	}
	return write, closeFile
}

func voipTCPReplayInvite(user, callID, extra, body string) []byte {
	message := eventfixture.DialogMessage(user, callID, "INVITE sip:peer@example.invalid SIP/2.0", "peer",
		"z9hG4bK-"+callID, "1 INVITE", extra, body)
	return bytes.Replace(message, []byte("Via: SIP/2.0/UDP"), []byte("Via: SIP/2.0/TCP"), 1)
}

func writeVoIPTCPFramingReplay(t *testing.T, path string) ([]tcpReplayRecord, int) {
	t.Helper()
	write, closeFile := newVoIPTCPReplayWriter(t, path)
	defer closeFile()
	invite := func(user, callID, extra string) []byte {
		return voipTCPReplayInvite(user, callID, extra, eventfixture.AudioSDP("192.0.2.10", 12000))
	}

	split := invite("selected", "boundary-split", "")
	// Cut inside the method, selected From user, decimal length, final CRLF, and SDP body.
	cuts := []int{2}
	for _, prefix := range []string{"From: <sip:sel", "Content-Length: ", "\r\n\r", "m=aud"} {
		idx := bytes.Index(split, []byte(prefix))
		require.GreaterOrEqual(t, idx, 0, "missing boundary %q", prefix)
		end := idx + len(prefix)
		if prefix == "Content-Length: " {
			end++ // first of the two decimal digits
		}
		cuts = append(cuts, end)
	}
	write(42000, 1000, nil)
	sequence := uint32(1001)
	var originals []tcpReplayRecord
	begin := 0
	for _, end := range append(cuts, len(split)) {
		require.Greater(t, end, begin)
		originals = append(originals, write(42000, sequence+uint32(begin), split[begin:end]))
		begin = end
	}
	// The bytes are already consumed. This retransmission supplies no new SIP range.
	lastCut := cuts[len(cuts)-1]
	write(42000, sequence+uint32(lastCut), split[lastCut:])
	sequence += uint32(len(split))
	excluded := invite("excluded", "unmatched-complete", "")
	write(42000, sequence, excluded)
	whole := invite("selected", "whole-positive", "")
	originals = append(originals, write(42000, sequence+uint32(len(excluded)), whole))

	// Neither a conflicting compact length nor an incomplete body can supply
	// positive selection. Distinct tuples keep the two refusals independent.
	write(42001, 1000, nil)
	write(42001, 1001, invite("selected", "conflicting-length", "l: 0\r\n"))
	write(42002, 1000, nil)
	short := invite("selected", "incomplete-body", "")
	write(42002, 1001, short[:len(short)-1])
	return originals, len(split) + len(whole)
}

func TestHuntVoIPTCPReplayPayloadRetentionAtReceivers(t *testing.T) {
	const hunterID = "sip-retention-edge"
	dir := t.TempDir()
	path := filepath.Join(dir, "retention.pcap")
	originals, guardBytes, largeBytes := writeVoIPTCPRetentionReplay(t, path)
	cert, key := voipReplayCertificate(t, dir, hunterID)
	rule := &management.Filter{Id: "selected-user", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true}
	for _, tc := range []struct {
		name   string
		budget uint64
	}{
		{"default", sipretention.DefaultPayloadBytes},
		{"limited", 176 << 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, payloadBytes, messages := originals, guardBytes+largeBytes, 2
			limited := tc.budget != sipretention.DefaultPayloadBytes
			if limited {
				want, payloadBytes, messages = originals[:1], guardBytes, 1
			}
			run := func(t *testing.T, address string, flags ...string) {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				cmd := voipFileReplayCommand(ctx, hunterID, address, path, cert, key, 1, flags...)
				cmd.Env = append(cmd.Env, "LIPPYCAT_VOIP_SIP_RETAINED_PAYLOAD_BYTES="+strconv.FormatUint(tc.budget, 10))
				log, err := cmd.CombinedOutput()
				require.NoError(t, ctx.Err(), "%s", log)
				if limited {
					require.Error(t, err)
					require.Contains(t, string(log), sipretention.ErrPayloadFull.Error())
				} else {
					require.NoError(t, err, "%s", log)
				}
			}
			t.Run("packets", func(t *testing.T) {
				dir := t.TempDir()
				out := filepath.Join(dir, "selected.pcap")
				p := newVoIPReplayReceiver(t, dir, out, cert, key, rule)
				run(t, p.ListenAddr(), "--preserve-tcp-originals")
				require.EqualValues(t, messages, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
				checkHTTPCommandReplayPCAP(t, out, want)
			})
			t.Run("events", func(t *testing.T) {
				p, sink := newVoIPConnectionReceiver(t, t.TempDir(), cert, key, rule)
				run(t, p.ListenAddr(), "--forward-mode=events", "--event-delivery-profile=memory_only", "--event-spool-dir="+t.TempDir())
				sink.join()
				require.Zero(t, p.GetStats().TotalPacketsReceived)
				checkVoIPTCPReplayConnection(t, sink, hunterID, path, want, payloadBytes)
			})
		})
	}
}

func writeVoIPTCPRetentionReplay(t *testing.T, path string) ([]tcpReplayRecord, int, int) {
	t.Helper()
	write, closeFile := newVoIPTCPReplayWriter(t, path)
	defer closeFile()
	// The TCP reader reserves 136 KiB for the two directions of this tuple.
	// A 52 KiB body fits the SIP parser but exceeds what remains of 176 KiB.
	guard := voipTCPReplayInvite("selected", "guard", "", "")
	large := voipTCPReplayInvite("selected", "large", "", strings.Repeat("x", 52<<10))
	large = bytes.Replace(large, []byte("application/sdp"), []byte("text/plain"), 1)
	write(42000, 1000, nil)
	sequence := uint32(1001)
	originals := []tcpReplayRecord{write(42000, sequence, guard)}
	sequence += uint32(len(guard))
	for begin := 0; begin < len(large); begin += 4096 {
		end := min(begin+4096, len(large))
		originals = append(originals, write(42000, sequence+uint32(begin), large[begin:end]))
	}
	return originals, len(guard), len(large)
}

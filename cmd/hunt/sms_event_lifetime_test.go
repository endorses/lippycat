//go:build all

package hunt

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHuntVoIPMultipartEventReportFollowsOriginalParts(t *testing.T) {
	const hunterID = "sms-events-edge"
	const lifetime = 2 * time.Second
	t.Setenv("LIPPYCAT_HUNTER_VOIP_SMS_LIFETIME", lifetime.String())
	for _, tc := range []struct {
		name              string
		replyAt, duration time.Duration
		originPackets     uint64
		conflict          bool
	}{
		{"before deadline", lifetime - time.Nanosecond, lifetime - time.Nanosecond, 3, false},
		{"at deadline", lifetime, time.Second, 2, false},
		{"conflict before reply", lifetime - time.Nanosecond, time.Second, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "sms.pcap")
			at := time.Unix(1_700_000_000, 0)
			writeMultipartEventReport(t, input, at, tc.replyAt, tc.conflict)
			cert, key := voipReplayCertificate(t, dir, hunterID)
			filter := &management.Filter{Id: "alice", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}
			p, sink := newVoIPConnectionReceiver(t, dir, cert, key, filter)
			runVoIPFileReplay(t, hunterID, p.ListenAddr(), input, cert, key, 1, "--sms-keywords=hello", "--udp-only", "--forward-mode=events", "--event-delivery-profile=memory_only", "--event-spool-dir="+t.TempDir())
			sink.join()
			require.Zero(t, p.GetStats().TotalPacketsReceived)
			require.Len(t, sink.connections, 1)
			conn := <-sink.connections
			require.Equal(t, hunterID, conn.Envelope().NodeID)
			require.Equal(t, input, conn.Envelope().Provenance.InputFile)
			require.True(t, at.Equal(conn.Envelope().Timestamp))
			require.EqualValues(t, tc.originPackets, conn.OriginPackets)
			require.EqualValues(t, 1, conn.ResponsePackets, "the admitted RP-ACK remains in the summary")
			require.Equal(t, tc.duration, conn.Duration)
		})
	}
}

func writeMultipartEventReport(t *testing.T, path string, at time.Time, replyAt time.Duration, conflict bool) {
	t.Helper()
	f, err := os.Create(path)
	require.NoError(t, err)
	w := pcapgo.NewWriterNanos(f)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	write := func(offset time.Duration, src, dst string, payload []byte) {
		t.Helper()
		p, err := eventfixture.NetworkDatagram(src, dst, 5060, 5060, payload, at.Add(offset))
		require.NoError(t, err)
		require.NoError(t, w.WritePacket(p.Packet.Metadata().CaptureInfo, p.Packet.Data()))
	}
	const client, server = "192.0.2.1", "192.0.2.2"
	write(0, client, server, eventfixture.MultipartSMSMessage("first", "hel", 42, 1))
	write(100*time.Millisecond, client, server, eventfixture.MultipartSMSMessage("second", "lo", 42, 2))
	// The SMS service returns RP-ACK (3) for the second request's RP reference (3).
	// Its own SIP transaction shares neither request's branch or Call-ID.
	const headers = "From: <sip:bob@example.test>;tag=bob\r\nTo: <sip:alice@example.test>\r\nCall-ID: report\r\nCSeq: 1 MESSAGE\r\nVia: SIP/2.0/UDP peer;branch=z9hG4bK-report\r\n"
	write(time.Second, server, client, append([]byte("MESSAGE sip:alice@example.test SIP/2.0\r\n"+headers+"Content-Type: application/vnd.3gpp.sms\r\nContent-Length: 2\r\n\r\n"), 3, 3))
	if conflict {
		write(1500*time.Millisecond, client, server, eventfixture.MultipartSMSMessage("first", "bad", 42, 1))
	}
	write(replyAt, client, server, []byte("SIP/2.0 200 OK\r\n"+headers+"Content-Length: 0\r\n\r\n"))
	require.NoError(t, f.Close())
}

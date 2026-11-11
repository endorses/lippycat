package source

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func finiteSIPRetentionFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "retention.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	body := strings.Repeat("x", 8192)
	sip := buildUDPSIPPacket(t, fmt.Sprintf("INVITE sip:bob@example.test SIP/2.0\r\nFrom: <sip:alice@example.test>;tag=alice\r\nTo: <sip:bob@example.test>\r\nCall-ID: finite-retention\r\nCSeq: 1 INVITE\r\nContent-Length: %d\r\n\r\n%s", len(body), body)).Packet.Data()
	for index, raw := range [][]byte{finiteLocalFrame(t, 42), sip} {
		at := time.Unix(1000+int64(index), 0)
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}, raw))
	}
	require.NoError(t, file.Close())
	return path
}

func TestFiniteSIPRetentionRefusalReportsErrorAfterAcceptedPrefixDrains(t *testing.T) {
	for _, test := range []struct {
		name              string
		payload, metadata uint64
		want              error
	}{
		{"payload", 4096, 1 << 20, sipretention.ErrPayloadFull},
		{"metadata", 1 << 20, 8192, sipretention.ErrMetadataFull},
		{"accepted-control", 16 << 20, 16 << 20, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := finiteSIPRetentionFile(t)
			// The long batching timeout makes EOF/resource handling responsible
			// for delivering the accepted prefix, rather than a periodic flush.
			s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, BatchSize: 100, BatchBuffer: 1, BatchTimeout: time.Hour, ProtocolMode: "voip"})
			owner := sipretention.New(test.payload, test.metadata)
			require.NoError(t, s.SetSIPRetention(owner))
			config := voipprocessor.DefaultConfig()
			config.SIPRetention = owner
			config.OnSIPRetentionError = s.ReportSIPRetentionError
			adapter := voipprocessor.NewSourceAdapter(voipprocessor.New(config))
			t.Cleanup(adapter.Close)
			s.SetVoIPProcessor(adapter)
			_, done := finiteLocalStart(t, s)
			batches := finiteLocalCollect(t, s)
			err := finiteLocalResult(t, done)
			if test.want != nil {
				require.ErrorIs(t, err, test.want)
			} else {
				require.NoError(t, err)
			}
			var prefix, classifiedSIP bool
			for _, batch := range batches {
				for _, envelope := range batch.Envelopes {
					packet := envelope.Packet()
					if packet != nil {
						if udp, ok := packet.TransportLayer().(*layers.UDP); ok && udp.DstPort == 55000 {
							require.Equal(t, []byte{42}, udp.Payload)
							require.Zero(t, envelope.Source.LogicalSequence)
							prefix = true
						}
					}
					projected, err := grpcadapter.ToCapturedPacket(envelope)
					require.NoError(t, err)
					if projected.Metadata != nil && projected.Metadata.Sip != nil && projected.Metadata.Sip.CallId == "finite-retention" {
						classifiedSIP = true
					}
				}
			}
			require.True(t, prefix, "a later resource refusal must preserve delivery of accepted non-SIP input")
			if test.want == nil {
				require.True(t, classifiedSIP, "control proves the fixture reaches actual SIP analysis")
				require.Positive(t, owner.Snapshot().PeakPayloadBytes, "control must exercise owned SIP allocations")
				require.Positive(t, owner.Snapshot().PeakMetadataBytes)
			} else {
				require.False(t, classifiedSIP, "refused SIP analysis must not publish unowned parsed metadata")
			}
			adapter.Close()
			stats := owner.Snapshot()
			require.Zero(t, stats.PayloadBytes)
			require.Zero(t, stats.MetadataBytes)
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
			if test.name == "payload" {
				require.Positive(t, stats.PayloadRejected)
				require.Zero(t, stats.MetadataRejected)
			}
			if test.name == "metadata" {
				require.Positive(t, stats.MetadataRejected)
				require.Zero(t, stats.PayloadRejected)
			}
		})
	}
}

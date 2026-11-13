//go:build processor || tap || all

package processor

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestSMTPAnalysisValidationBeforeSideEffects(t *testing.T) {
	for _, profile := range []*eventanalysis.SMTPConfig{
		{Ports: []uint16{465}}, {Ports: []uint16{0}}, {CaptureBody: true},
		{MaxBodySize: eventanalysis.MaxReassembledApplicationBytes + 1},
	} {
		root := filepath.Join(t.TempDir(), "unopened")
		p, err := New(Config{SMTPAnalysis: profile, FilterFile: filepath.Join(root, "filters.yaml"), WriteFile: filepath.Join(root, "output.pcap")})
		require.Nil(t, p)
		require.ErrorContains(t, err, "SMTP analysis configuration")
		_, err = os.Stat(root)
		require.ErrorIs(t, err, os.ErrNotExist)
	}
	root := filepath.Join(t.TempDir(), "unopened")
	p, err := New(Config{SMTPAnalysis: &eventanalysis.SMTPConfig{}, HTTPAnalysis: processorHTTPProfile(80), FilterFile: filepath.Join(root, "filters.yaml")})
	require.Nil(t, p)
	require.ErrorContains(t, err, "mutually exclusive")
	_, err = os.Stat(root)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestSMTPAnalysisOwnsProfileBeforeDeferredRuntimeAndSelectsCustomPort(t *testing.T) {
	calls := 0
	profile := &eventanalysis.SMTPConfig{Ports: []uint16{443}, CaptureBody: true, MaxBodySize: 6,
		Selector: eventanalysis.SMTPMessageSelectorFunc(func(m *types.EmailMetadata) bool {
			calls++
			require.Equal(t, "selected", m.Subject)
			require.Equal(t, "needle", m.BodyPreview)
			return m.BodyPreview == "needle"
		})}
	p, err := newTestProcessor(t, Config{ProcessorID: "smtp-analysis", ListenAddr: "127.0.0.1:0", SMTPAnalysis: profile})
	require.NoError(t, err)
	require.Nil(t, p.eventRuntime)
	profile.Ports[0], profile.CaptureBody, profile.MaxBodySize, profile.Selector = 25, false, 0, nil
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindSMTP, events.KindHTTP, events.KindTLS))
	require.NoError(t, p.eventDispatcher.Start(context.Background()))
	seq := [2]uint32{101, 501}
	observe := func(server bool, payload string) {
		i := 0
		src, dst := layers.TCPPort(40000), layers.TCPPort(443)
		if server {
			i = 1
			src, dst = dst, src
		}
		info, err := eventfixture.SSHSegment(!server, layers.TCP{SrcPort: src, DstPort: dst, Seq: seq[i], ACK: true}, []byte(payload), eventfixture.BaseTime.Add(time.Duration(i)*time.Millisecond))
		require.NoError(t, err)
		seq[i] += uint32(len(payload))
		sourceIP, destinationIP := "192.0.2.10", "192.0.2.20"
		if server {
			sourceIP, destinationIP = destinationIP, sourceIP
		}
		p.emitProtocolEvents("smtp-source", []*data.CapturedPacket{{Data: info.Packet.Data(), LinkType: uint32(info.LinkType), TimestampNs: info.Packet.Metadata().Timestamp.UnixNano(), CaptureLength: uint32(len(info.Packet.Data())), OriginalLength: uint32(len(info.Packet.Data())), InterfaceName: "smtp-test", Metadata: &data.PacketMetadata{SrcIp: sourceIP, DstIp: destinationIP, SrcPort: uint32(src), DstPort: uint32(dst), Transport: "tcp", Protocol: "TLS", Email: &data.EmailMetadata{Subject: "forged"}}}})
	}
	observe(false, "MAIL FROM:<a@example.test>\r\nDATA\r\n")
	observe(true, "250 sender\r\n354 continue\r\n")
	observe(false, "Subject: selected\r\n\r\nneedle\r\n.\r\n")
	all := completedProcessorHTTPEvents(t, p, sink)
	require.Equal(t, 1, calls)
	require.Len(t, all, 1)
	message, ok := all[0].(events.SMTPEvent)
	require.True(t, ok)
	require.Equal(t, "selected", message.Subject)
	require.True(t, events.HasValidDeliveryIdentity(message.Envelope()))
	require.Zero(t, p.eventRuntime.Stats().ReassemblyRetention.Used)
}

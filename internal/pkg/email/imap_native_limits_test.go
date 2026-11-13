//go:build hunter || all

package email

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func nativeMailPortPacket(t *testing.T, info capture.PacketInfo, port uint16) capture.PacketInfo {
	t.Helper()
	ip := *info.Packet.NetworkLayer().(*layers.IPv4)
	tcp := *info.Packet.TransportLayer().(*layers.TCP)
	if tcp.SrcPort == 25 {
		tcp.SrcPort = layers.TCPPort(port)
	} else {
		tcp.DstPort = layers.TCPPort(port)
	}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
	wire := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &ip, &tcp, gopacket.Payload(tcp.Payload)))
	ci := info.Packet.Metadata().CaptureInfo
	ci.Length = len(wire.Bytes())
	ci.CaptureLength = ci.Length
	info.Packet = gopacket.NewPacket(wire.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	info.Packet.Metadata().CaptureInfo = ci
	return info
}
func nativeMailProvider() *deferredNativeMailProvider {
	return &deferredNativeMailProvider{processorMailForwarder: processorMailForwarder{results: make(chan processorMailResult, 32)}, owners: make(chan []string, 32)}
}
func TestNativeAllMailSharesSessionAndWorkerLimits(t *testing.T) {
	for _, tc := range []struct {
		name              string
		sessions, workers int
		first             uint16
	}{{"sessions", 1, 8, 25}, {"workers", 8, 1, 110}} {
		t.Run(tc.name, func(t *testing.T) {
			provider := nativeMailProvider()
			p, err := NewNativeMailPacketProcessorChecked(context.Background(), provider, nil, SMTPStreamFactoryConfig{MaxGoroutines: tc.workers, HunterBuffer: MailBufferConfig{MaxSessions: tc.sessions}}, NativeMailProtocols{SMTP: []uint16{25}, POP3: []uint16{110}, IMAP: []uint16{143}})
			require.NoError(t, err)
			t.Cleanup(p.Close)
			now := time.Now()
			first := nativeMailPortPacket(t, processorMailPacket(t, mailScope(t, "first"), 100, true, "", now), tc.first)
			p.ProcessPacket(first)
			require.Equal(t, 1, p.GetBufferStats().ActiveBuffers)
			for _, port := range []uint16{110, 143} {
				if port == tc.first {
					continue
				}
				p.ProcessPacket(nativeMailPortPacket(t, processorMailPacket(t, mailScope(t, "second"), 100, true, "", now), port))
			}
			if tc.name == "sessions" {
				require.Equal(t, 1, p.GetBufferStats().ActiveBuffers)
				require.GreaterOrEqual(t, p.GetBufferStats().RejectedPackets, uint64(2))
			} else {
				require.Eventually(t, func() bool { return p.GetBufferStats().AbortedSessions > 0 }, time.Second, time.Millisecond)
			}
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedBytes)
			require.Zero(t, p.GetBufferStats().RetainedMetadataBytes)
		})
	}
}
func TestNativeIMAPCheckedLiteralRefusesBeforeAllocation(t *testing.T) {
	for _, marker := range []string{"{18446744073709551615}", "{18446744073709551616}", "{4097}"} {
		t.Run(marker, func(t *testing.T) {
			provider := nativeMailProvider()
			p, err := NewIMAPPacketProcessorChecked(context.Background(), provider, nil, SMTPStreamFactoryConfig{MaxPendingBytes: 4096, HunterBuffer: MailBufferConfig{MaxBytes: 128 << 10, MaxSessionBytes: 128 << 10}})
			require.NoError(t, err)
			t.Cleanup(p.Close)
			now := time.Now()
			scope := mailScope(t, "literal")
			p.ProcessPacket(nativeMailPortPacket(t, processorMailPacket(t, scope, 100, true, "a1 FETCH 1 BODY[]\r\n", now), 143))
			p.ProcessPacket(nativeMailPortPacket(t, processorMailDirectionalPacket(t, scope, 900, false, true, "* 1 FETCH (BODY[] "+marker+"\r\n", now), 143))
			require.Eventually(t, func() bool { return p.GetBufferStats().AbortedSessions == 1 }, time.Second, time.Millisecond)
			require.LessOrEqual(t, p.GetBufferStats().RetainedBytes, uint64(128<<10))
			require.Empty(t, provider.results)
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedBytes)
		})
	}
}

func TestNativeIMAPMailboxRequiresCompleteQuotedToken(t *testing.T) {
	for _, tc := range []struct {
		input, value string
		known        bool
	}{
		{`"shared inbox"`, "shared inbox", true}, {`"shared inbox" (\\Seen) {42}`, "shared inbox", true},
		{`"inbox"junk`, "", false}, {`"inbox"\tother`, "", false}, {`"unfinished`, "", false},
	} {
		t.Run(tc.input, func(t *testing.T) {
			value, known := imapNativeMailbox(tc.input)
			require.Equal(t, tc.known, known)
			require.Equal(t, tc.value, value)
		})
	}
}

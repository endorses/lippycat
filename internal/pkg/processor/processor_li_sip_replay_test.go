//go:build (processor || tap || all) && li

package processor

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type sipReplayTaskFilter struct{ id string }

func (f sipReplayTaskFilter) MatchPacket(gopacket.Packet) bool { return true }
func (f sipReplayTaskFilter) MatchPacketWithIDs(gopacket.Packet) (bool, []string) {
	return true, []string{f.id}
}
func (f sipReplayTaskFilter) MatchPacketLevelWithIDs(gopacket.Packet) (bool, []string) {
	return true, []string{f.id}
}

func TestSIPFiniteRepeatedCapturePreservesLogicalIdentityAndAuthority(t *testing.T) {
	for _, authority := range []string{"retained", "revoked", "expired"} {
		t.Run(authority, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "sip.pcap")
			at := time.Unix(1700000000, 123000000).UTC()
			payloads := [][]byte{
				[]byte(fmt.Sprintf("INVITE %s SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-repeat\r\nFrom: <%s>;tag=from\r\nTo: <%s>\r\nCall-ID: %s\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n", dirRemoteURI, dirTargetURI, dirRemoteURI, dirCallID)),
				[]byte(fmt.Sprintf("SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-repeat\r\nFrom: <%s>;tag=from\r\nTo: <%s>;tag=to\r\nCall-ID: %s\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n", dirTargetURI, dirRemoteURI, dirCallID)),
			}
			f, err := os.Create(path)
			require.NoError(t, err)
			writer := pcapgo.NewWriterNanos(f)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
			var frames [][]byte
			for i, payload := range payloads {
				eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
				ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
				udp := &layers.UDP{SrcPort: 5060, DstPort: 5060}
				require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
				buf := gopacket.NewSerializeBuffer()
				require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload(payload)))
				raw := append([]byte(nil), buf.Bytes()...)
				frames = append(frames, raw)
				require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: at.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(raw), Length: len(raw)}, raw))
			}
			require.NoError(t, f.Close())
			cert := "../../../test/testcerts/li"
			correlation := li.DefaultCallCorrelationConfig()
			correlation.SessionHeaders = []string{"X-Session"}
			p, err := newTestProcessor(t, Config{ProcessorID: "sip-repeat", ListenAddr: "127.0.0.1:0", MaxHunters: 1, LIEnabled: true,
				LICallCorrelation: correlation, WriteFile: filepath.Join(dir, "ordinary.pcap"),
				MediaRules:            MediaRulesConfig{Sources: []MediaSourceMapping{{HunterID: "sip-repeat-local", Interface: "sip.pcap", Domain: 7, HunterDomain: 9}}},
				LIDeliveryTLSCertFile: filepath.Join(cert, "delivery-client-cert.pem"), LIDeliveryTLSKeyFile: filepath.Join(cert, "delivery-client-key.pem"), LIDeliveryTLSCAFile: filepath.Join(cert, "ca-cert.pem"), LIDeliveryShutdownTimeout: 5 * time.Second})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, p.Shutdown()) })
			port, received := sipReplayMDF(t)
			destination := &li.Destination{DID: uuid.New(), Address: "127.0.0.1", Port: port, X2Enabled: true, ProtocolType: "X2Only"}
			require.NoError(t, p.liManager.CreateDestination(destination))
			task := &li.InterceptTask{XID: uuid.New(), Targets: []li.TargetIdentity{dirTarget}, DestinationIDs: []uuid.UUID{destination.DID}, DeliveryType: li.DeliveryX2Only}
			if authority == "expired" {
				task.EndTime = time.Now().Add(time.Second)
				task.ImplicitDeactivationAllowed = true
			}
			require.NoError(t, p.liManager.ActivateTask(task))
			active, err := p.liManager.GetTaskDetails(task.XID)
			require.NoError(t, err)
			passes := uint32(2)
			local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "sip-repeat", OfflineFiles: []string{path}, OfflinePasses: &passes, BatchSize: 1, BatchBuffer: 8, BufferSize: 8, ProtocolMode: "voip"})
			local.SetObservationDomains(map[string]mediaadmission.DomainID{"sip.pcap": 9})
			local.SetApplicationFilter(sipReplayTaskFilter{id: "li-" + task.XID.String() + "-0"})
			var adapter *voipprocessor.SourceAdapter
			installNative := func() {
				config := voipprocessor.DefaultConfig()
				config.ObservationClock = local.ProtocolObservationClock()
				adapter = voipprocessor.NewSourceAdapter(voipprocessor.New(config))
				local.SetVoIPProcessor(adapter)
			}
			installNative()
			t.Cleanup(func() { adapter.Close() })
			var firstEpoch string
			require.NoError(t, local.SetReplayPassRearm(func(ctx context.Context, pass uint32) error {
				if pass != 2 {
					return fmt.Errorf("unexpected pass %d", pass)
				}
				firstEpoch = local.FirstCaptureEpoch()
				adapter.Close()
				installNative()
				if authority == "revoked" {
					return p.liManager.DeactivateTask(task.XID)
				}
				if authority == "expired" {
					timer := time.NewTimer(time.Until(active.EndTime) + time.Millisecond)
					defer timer.Stop()
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-timer.C:
					}
				}
				return nil
			}))
			p.SetPacketSource(local)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			before := p.getLIEncodingStats()
			require.NoError(t, p.Start(ctx))
			require.NotEmpty(t, firstEpoch)
			require.NoError(t, p.Shutdown())
			want := 4
			if authority != "retained" {
				want = 2
			}
			require.EqualValues(t, want, p.getLIEncodingStats().X2Encoded-before.X2Encoded, "both complete passes remain ordinary capture, while LI follows current authority")
			var cin uint64
			for i := 0; i < want; i++ {
				select {
				case product := <-received:
					require.Equal(t, task.XID, product.Header.XID)
					require.Equal(t, x2x3.PayloadFormatSIP, product.Header.PayloadFormat)
					require.Equal(t, payloads[i%2], product.Payload, "original SIP Call-ID and payload remain unchanged")
					require.Equal(t, x2x3.NewAttributeBuilder().Timestamp(at.Add(time.Duration(i%2)*time.Millisecond)).Value, x2x3.FindAttribute(product.Attributes, x2x3.AttrTimestamp).Value)
					if i == 0 {
						cin = product.Header.CorrelationID
					} else {
						require.Equal(t, cin, product.Header.CorrelationID, "physical replay does not allocate another logical CIN")
					}
				case <-ctx.Done():
					t.Fatal("accepted SIP did not drain to MDF")
				}
			}
			select {
			case extra := <-received:
				t.Fatalf("unauthorized extra product: %+v", extra.Header)
			default:
			}
			out, err := os.Open(p.config.WriteFile)
			require.NoError(t, err)
			defer func() { require.NoError(t, out.Close()) }()
			reader, err := pcapgo.NewReader(out)
			require.NoError(t, err)
			for i := 0; i < 4; i++ {
				raw, info, err := reader.ReadPacketData()
				require.NoError(t, err)
				require.Equal(t, frames[i%2], raw)
				require.Equal(t, at.Add(time.Duration(i%2)*time.Millisecond), info.Timestamp)
			}
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}

func TestLIReplayMemoryMediaOrdersAndDrainsAcceptedPrefixAtEOF(t *testing.T) {
	cfg := storageKeyStartupConfig(t)
	cfg.ProcessorID = "replay-memory"
	cfg.MaxHunters = 1
	cfg.LIDeliveryShutdownTimeout = 5 * time.Second
	p, err := newTestProcessor(t, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, p.Shutdown()) })
	p.ctx, p.cancel = context.WithCancel(context.Background())
	require.NoError(t, p.startLIManager())
	passes := uint32(2)
	p.SetPacketSource(source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused"}, OfflinePasses: &passes}))
	port, received := sipReplayMDF(t)
	destination := &li.Destination{DID: uuid.New(), Address: "127.0.0.1", Port: port, X3Enabled: true}
	require.NoError(t, p.liManager.CreateDestination(destination))
	task := &li.InterceptTask{XID: uuid.New(), Targets: []li.TargetIdentity{dirTarget}, DestinationIDs: []uuid.UUID{destination.DID}, DeliveryType: li.DeliveryX3Only}
	require.NoError(t, p.liManager.ActivateTask(task))
	filter := "li-" + task.XID.String() + "-0"
	key := scopedCallKey("replay/first", dirCallID)
	at := time.Unix(1700000000, 0).UTC()
	expected := make(map[byte][]byte)
	for _, sequence := range []uint16{1, 3, 2, 5} {
		packet := dirRTPPacket(42, dirGWAddr, dirGWPort, dirCoreAddr, dirCorePort)
		packet.CaptureCallKey = key
		packet.ReplayPass = 1
		packet.Timestamp = at
		packet.VoIPData.SequenceNum = sequence
		rtp := make([]byte, 16)
		rtp[0], rtp[1] = 0x80, 104
		binary.BigEndian.PutUint16(rtp[2:4], sequence)
		binary.BigEndian.PutUint32(rtp[8:12], 42)
		ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP(dirGWAddr), DstIP: net.ParseIP(dirCoreAddr)}
		udp := &layers.UDP{SrcPort: 40696, DstPort: 35448}
		require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
		frame := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(frame, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload(rtp)))
		packet.RawData = append([]byte(nil), frame.Bytes()...)
		packet.NodeID = "replay-memory-local"
		packet.Interface = "media.pcap"
		packet.LinkType = layers.LinkTypeRaw
		expected[byte(sequence)] = packet.RawData
		admission, err := p.callLifecycle.Admit(key)
		require.NoError(t, err)
		defer admission.Release()
		p.processLIPacketWithAdmission(packet, nil, []string{filter}, admission)
		admission.Release()
	}
	result := p.callLifecycle.Finalize(key, CallFinalizationCaptureEnd)
	require.True(t, result.Finalized)
	require.NoError(t, result.Err, "physical EOF must synchronously join the accepted memory reorder prefix")
	for _, sequence := range []byte{1, 2, 3, 5} {
		select {
		case product := <-received:
			require.Equal(t, x2x3.PDUTypeX3, product.Header.Type)
			require.Equal(t, expected[sequence], product.Payload)
			require.Equal(t, x2x3.NewAttributeBuilder().Timestamp(at).Value, x2x3.FindAttribute(product.Attributes, x2x3.AttrTimestamp).Value)
		case <-time.After(5 * time.Second):
			t.Fatalf("accepted media %d lost at physical EOF: encoding=%+v delivery=%+v", sequence, p.getLIEncodingStats(), liDeliveryClient.Stats())
		}
	}
	before := p.getLIEncodingStats()
	late := dirRTPPacket(42, dirGWAddr, dirGWPort, dirCoreAddr, dirCorePort)
	late.CaptureCallKey = key
	late.ReplayPass = 1
	late.Timestamp = at
	p.processLIPacketWithProvenance(late, nil, []string{filter})
	require.Equal(t, before.X3Encoded, p.getLIEncodingStats().X3Encoded, "new work after EOF cannot use the accepted-prefix exemption")
	require.Greater(t, p.getLIEncodingStats().X3FinalizedSuppressed, before.X3FinalizedSuppressed)
}

// The delivery manager may establish independent pool connections. Accept every
// connection using the existing joined TLS fixture rather than a one-shot MDF.
func sipReplayMDF(t *testing.T) (int, <-chan *x2x3.PDU) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address, port := listener.Addr().String(), listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())
	products := (&persistentProcessorFixture{address: address}).listenMDF(t)
	return port, products
}

//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type packetTestSnapshot struct{ generation int }

func (*packetTestSnapshot) Bytes() int { return 16 }
func (s *packetTestSnapshot) Intersect(other PacketSelectionSnapshot, _ int) (PacketSelectionSnapshot, error) {
	g := s.generation
	if other.(*packetTestSnapshot).generation != g {
		g = 0
	}
	return &packetTestSnapshot{g}, nil
}

type packetTestProof struct{ selected bool }

func (*packetTestProof) Bytes() int { return 16 }

type packetTestProvider struct {
	generation   int
	selected     map[string]bool
	independent  bool
	packets      []capture.PacketInfo
	metadata     []*data.PacketMetadata
	releases     []func()
	messages     []PacketMessage
	losses       uint64
	blockEntered chan struct{}
	blockRelease chan struct{}
	reject       bool
	detached     func(context.Context, capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error
}

func (*packetTestProvider) TLSPacketSnapshotBudget(capture.PacketInfo, int) (int, error) {
	return 16, nil
}
func (v *packetTestProvider) SnapshotTLSPacket(capture.PacketInfo, int) (PacketSelectionSnapshot, error) {
	return &packetTestSnapshot{v.generation}, nil
}
func (*packetTestProvider) TLSMessageProofBudget(PacketSelectionSnapshot, int) (int, error) {
	return 16, nil
}
func (v *packetTestProvider) SelectTLSMessage(s PacketSelectionSnapshot, m PacketMessage, _ int) (PacketMessageProof, error) {
	v.messages = append(v.messages, PacketMessage{Metadata: m.Metadata})
	if s.(*packetTestSnapshot).generation == 0 {
		return nil, nil
	}
	return &packetTestProof{v.selected[m.Metadata.SNI]}, nil
}
func (*packetTestProvider) TLSOriginalOwnersBudget(PacketSelectionSnapshot, int, int) (int, error) {
	return 16, nil
}
func (v *packetTestProvider) SelectTLSOriginalOwners(s PacketSelectionSnapshot, owners []PacketMessageProof, _ int) (PacketSelectedContribution, error) {
	selected := v.independent
	if len(owners) > 0 {
		selected = true
		for _, owner := range owners {
			if owner == nil || !owner.(*packetTestProof).selected {
				selected = false
			}
		}
	}
	if v.independent {
		selected = true
	}
	if !selected {
		return PacketSelectedContribution{}, nil
	}
	generation := s.(*packetTestSnapshot).generation
	return PacketSelectedContribution{Bytes: 16, ForwardDetached: v.detached, ForwardRetained: func(info capture.PacketInfo, m *data.PacketMetadata, guard func() bool, release func()) error {
		if v.blockEntered != nil {
			close(v.blockEntered)
			<-v.blockRelease
			v.blockEntered = nil
		}
		if v.reject {
			release()
			return errors.Join(ErrPacketSelectionRejected, errors.New("policy closed"))
		}
		if generation != v.generation || !guard() {
			release()
			return nil
		}
		v.packets = append(v.packets, info)
		v.metadata = append(v.metadata, m)
		v.releases = append(v.releases, release)
		return nil
	}}, nil
}
func (v *packetTestProvider) RecordTLSLoss(_ string, n uint64) { v.losses += n }

func nativeTLSPacket(t *testing.T, reverse bool, seq uint32, syn bool, payload []byte, at time.Time) gopacket.Packet {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	tcp := &layers.TCP{SrcPort: 40000, DstPort: 18443, Seq: seq, SYN: syn, ACK: !syn, Window: 65535}
	if reverse {
		ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
		tcp.SrcPort, tcp.DstPort = tcp.DstPort, tcp.SrcPort
		if syn {
			tcp.ACK = true
		}
	}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(payload)))
	packet := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(buf.Bytes()), Length: len(buf.Bytes())}
	return packet
}
func newTLSPacketOwner(t *testing.T) (*PacketProcessor, *packetTestProvider, func(gopacket.Packet)) {
	t.Helper()
	v := &packetTestProvider{generation: 1, selected: map[string]bool{"example.com": true, "selected.test": true}}
	p, err := NewPacketProcessor(context.Background(), v, PacketProcessorConfig{MaxBytes: 64 << 20, MaxSessions: 20, MaxApplicationBytes: 1 << 20, Ports: []uint16{18443}, MaxAge: 30 * time.Second, ObservationClock: observationclock.NewReplay()})
	require.NoError(t, err)
	t.Cleanup(func() {
		p.Close()
		for _, release := range v.releases {
			release()
		}
		require.Zero(t, p.Stats().RetainedBytes)
	})
	feed := func(packet gopacket.Packet) {
		p.ProcessPacket(capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: "eth0", SourcePath: "tls.pcap", ObservationTime: packet.Metadata().Timestamp, ObservationTimeKnown: true})
	}
	return p, v, feed
}
func TestTLSPacketOwnerEveryTCPSplitPreservesFIFOOriginals(t *testing.T) {
	frame := clientHelloFixture(t)
	for cut := 1; cut < len(frame); cut++ {
		t.Run(string(rune(cut+64)), func(t *testing.T) {
			p, v, feed := newTLSPacketOwner(t)
			at := time.Unix(100, 0)
			feed(nativeTLSPacket(t, false, 100, true, nil, at))
			a := nativeTLSPacket(t, false, 101, false, frame[:cut], at)
			z := nativeTLSPacket(t, false, 101+uint32(cut), false, frame[cut:], at.Add(time.Second))
			feed(a)
			require.Empty(t, v.packets)
			feed(z)
			require.Len(t, v.packets, 2)
			require.Equal(t, a.Data(), v.packets[0].Packet.Data())
			require.Equal(t, z.Data(), v.packets[1].Packet.Data())
			require.Nil(t, v.metadata[0].Tls)
			require.Nil(t, v.metadata[1].Tls)
			require.NoError(t, p.FinishCapture(context.Background()))
			require.Positive(t, p.Stats().RetainedBytes)
		})
	}
}
func TestTLSPacketOwnerSharedHeaderConjoinsAllOwnersWithoutDoubleCoverage(t *testing.T) {
	for _, complete := range []bool{false, true} {
		t.Run(map[bool]string{false: "incomplete", true: "complete"}[complete], func(t *testing.T) {
			p, v, feed := newTLSPacketOwner(t)
			at := time.Unix(100, 0)
			hello := clientHelloFixture(t)[5:]
			record := streamRecord(append(append([]byte(nil), hello...), hello[:8]...))
			feed(nativeTLSPacket(t, false, 100, true, nil, at))
			header := nativeTLSPacket(t, false, 101, false, record[:5], at)
			body := nativeTLSPacket(t, false, 106, false, record[5:], at)
			feed(header)
			feed(body)
			require.Empty(t, v.packets, "header is owned by the still-pending successor as well as the completed first hello")
			if complete {
				tail := nativeTLSPacket(t, false, 101+uint32(len(record)), false, streamRecord(hello[8:]), at)
				feed(tail)
				require.Len(t, v.packets, 3)
				require.Equal(t, header.Data(), v.packets[0].Packet.Data())
				require.Equal(t, body.Data(), v.packets[1].Packet.Data())
			}
			require.NoError(t, p.FinishCapture(context.Background()))
			if !complete {
				require.Empty(t, v.packets)
				require.Positive(t, v.losses)
			}
		})
	}
}
func TestTLSPacketOwnerCoalescedUnselectedAndOpaqueSuffixCannotBorrowHello(t *testing.T) {
	for _, suffix := range [][]byte{bytes.Replace(clientHelloFixture(t), []byte("example.com"), []byte("unmatch.com"), 1), {23, 3, 3, 0, 1, 1}} {
		t.Run(string(rune(len(suffix))), func(t *testing.T) {
			_, v, feed := newTLSPacketOwner(t)
			at := time.Unix(100, 0)
			feed(nativeTLSPacket(t, false, 100, true, nil, at))
			feed(nativeTLSPacket(t, false, 101, false, append(clientHelloFixture(t), suffix...), at))
			require.Empty(t, v.packets)
			require.Zero(t, v.losses)
		})
	}
}
func TestTLSPacketOwnerIdenticalRetransmissionNoPermanentHistory(t *testing.T) {
	p, v, feed := newTLSPacketOwner(t)
	at := time.Unix(100, 0)
	frame := clientHelloFixture(t)
	feed(nativeTLSPacket(t, false, 100, true, nil, at))
	packet := nativeTLSPacket(t, false, 101, false, frame, at)
	feed(packet)
	require.Len(t, v.packets, 1)
	require.NotNil(t, v.metadata[0].Tls)
	feed(packet)
	require.Len(t, v.packets, 1)
	require.NoError(t, p.FinishCapture(context.Background()))
	require.Zero(t, v.losses)
}
func TestTLSPacketOwnerSelectionRefusalIsNotRawLoss(t *testing.T) {
	p, v, feed := newTLSPacketOwner(t)
	v.reject = true
	at := time.Unix(100, 0)
	feed(nativeTLSPacket(t, false, 100, true, nil, at))
	feed(nativeTLSPacket(t, false, 101, false, clientHelloFixture(t), at))
	require.NoError(t, p.FinishCapture(context.Background()))
	require.Zero(t, v.losses)
	require.Empty(t, p.Stats().FirstFailure)
}

func TestTLSFinitePublicationPreservesSemanticSelectionAfterDetachedRefusal(t *testing.T) {
	p, provider, feed := newTLSPacketOwner(t)
	p.SetFinitePublication(true)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	entered := make(chan context.Context, 1)
	releaseProbe := make(chan struct{})
	var published [][]byte
	probe := true
	provider.detached = func(ctx context.Context, info capture.PacketInfo, _ *data.PacketMetadata, _ func() bool, release func()) error {
		defer release()
		if probe {
			probe = false
			entered <- ctx
			select {
			case <-releaseProbe:
			case <-ctx.Done():
				return ctx.Err()
			}
			return ErrPacketSelectionRejected
		}
		published = append(published, bytes.Clone(info.Packet.Data()))
		return nil
	}
	frame := clientHelloFixture(t)
	cut := len(frame) / 2
	at := time.Unix(100, 0)
	feed(nativeTLSPacket(t, false, 100, true, nil, at))
	first := nativeTLSPacket(t, false, 101, false, frame[:cut], at)
	last := nativeTLSPacket(t, false, 101+uint32(cut), false, frame[cut:], at)
	provider.independent = true
	feed(first)
	select {
	case <-entered:
		t.Fatal("publisher ran while the ingress lock was owned")
	default:
	}
	drained := make(chan struct{})
	go func() { p.DrainFinitePublication(ctx); close(drained) }()
	select {
	case publicationCtx := <-entered:
		require.Same(t, ctx, publicationCtx)
	case <-ctx.Done():
		t.Fatal("the pending publication did not reach the detached callback")
	}
	observed := make(chan PacketProcessorStats, 1)
	go func() { observed <- p.Stats() }()
	select {
	case stats := <-observed:
		require.Zero(t, stats.ForwardedPackets)
		require.Positive(t, stats.RetainedPackets)
	case <-ctx.Done():
		t.Fatal("detached publication held the TLS graph lock")
	}
	close(releaseProbe)
	<-drained
	provider.independent = false
	feed(last)
	require.Empty(t, published)
	require.NoError(t, p.FinishCapture(ctx))
	require.Equal(t, [][]byte{first.Data(), last.Data()}, published)
	require.EqualValues(t, 2, p.Stats().ForwardedPackets)
	require.Zero(t, p.Stats().LostPackets)
	require.Empty(t, p.Stats().FirstFailure)
	require.Zero(t, p.Stats().RetainedBytes)
}

func TestTLSPacketOwnerFinishCancellationDoesNotBlockBehindProvider(t *testing.T) {
	p, v, feed := newTLSPacketOwner(t)
	v.blockEntered = make(chan struct{})
	v.blockRelease = make(chan struct{})
	at := time.Unix(100, 0)
	feed(nativeTLSPacket(t, false, 100, true, nil, at))
	done := make(chan struct{})
	go func() { defer close(done); feed(nativeTLSPacket(t, false, 101, false, clientHelloFixture(t), at)) }()
	<-v.blockEntered
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, p.FinishCapture(ctx), context.Canceled)
	close(v.blockRelease)
	<-done
	require.NoError(t, p.FinishCapture(context.Background()))
}
func TestTLSPacketOwnerStatsSaturate(t *testing.T) {
	p, _, _ := newTLSPacketOwner(t)
	p.stats.ProcessedPackets = math.MaxUint64
	p.addCounter(&p.stats.ProcessedPackets, 1)
	require.Equal(t, uint64(math.MaxUint64), p.Stats().ProcessedPackets)
	require.True(t, p.Stats().CountersSaturated)
}

func TestTLSPacketOwnerCompleteUnsupportedHandshakeIsNonmatchNotFailure(t *testing.T) {
	p, v, feed := newTLSPacketOwner(t)
	at := time.Unix(100, 0)
	feed(nativeTLSPacket(t, false, 100, true, nil, at))
	certificate := streamRecord([]byte{HandshakeTypeCertificate, 0, 0, 1, 0})
	feed(nativeTLSPacket(t, false, 101, false, append(clientHelloFixture(t), certificate...), at))
	require.Empty(t, v.packets, "a hello cannot select opaque sibling handshake bytes")
	require.Empty(t, p.Stats().FirstFailure)
	require.NoError(t, p.FinishCapture(context.Background()))
	require.Zero(t, v.losses)
}

func TestTLSPacketOwnerSharedQuotaRefusalFencesOnlyPhysicalSibling(t *testing.T) {
	p, v, _ := newTLSPacketOwner(t)
	at := time.Unix(100, 0)
	frame := clientHelloFixture(t)
	cut := len(frame) / 2
	feed := func(iface string, seq uint32, syn bool, payload []byte) {
		packet := nativeTLSPacket(t, false, seq, syn, payload, at)
		p.ProcessPacket(capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: iface, SourcePath: "tls.pcap", ObservationTime: at, ObservationTimeKnown: true})
	}
	feed("eth0", 100, true, nil)
	feed("eth1", 100, true, nil)
	feed("eth0", 101, false, frame[:cut])
	feed("eth1", 101, false, frame[:cut])
	held := p.quota.available() - 100
	require.True(t, p.reserve(held))
	feed("eth0", 101+uint32(cut), false, frame[cut:])
	p.release(held)
	failed, healthy := 0, 0
	for s := p.streams; s != nil; s = s.next {
		if s.failed {
			failed++
		} else {
			healthy++
		}
	}
	require.Equal(t, 1, failed)
	require.Equal(t, 1, healthy)
	feed("eth1", 101+uint32(cut), false, frame[cut:])
	require.Len(t, v.packets, 2)
	for _, packet := range v.packets {
		require.Equal(t, "eth1", packet.Interface)
	}
	require.NoError(t, p.FinishCapture(context.Background()))
}
func TestTLSPacketOwnerUnknownPhysicalSourceRefusesSemanticAdmission(t *testing.T) {
	p, v, _ := newTLSPacketOwner(t)
	p.cfg.ObservationClock = observationclock.NewLive(nil)
	at := time.Unix(100, 0)
	for _, packet := range []gopacket.Packet{nativeTLSPacket(t, false, 100, true, nil, at), nativeTLSPacket(t, false, 101, false, clientHelloFixture(t), at)} {
		p.ProcessPacket(capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, ObservationTime: at, ObservationTimeKnown: true})
	}
	require.Empty(t, v.messages)
	require.Empty(t, v.packets)
	require.Zero(t, p.Stats().ActiveSessions)
}

func TestTLSPacketConfigPreflightsMinimumAndInvalidLimits(t *testing.T) {
	cfg := PacketProcessorConfig{MaxBytes: 1, MaxSessions: 20, MaxApplicationBytes: 1 << 20, Ports: []uint16{18443}, MaxAge: 30 * time.Second}
	err := cfg.Validate()
	require.ErrorContains(t, err, "minimum native reservation")
	t.Log(err)
	cfg.MaxBytes = 64 << 20
	require.NoError(t, cfg.Validate())
	cfg.MaxAge = 0
	require.Error(t, cfg.Validate())
}

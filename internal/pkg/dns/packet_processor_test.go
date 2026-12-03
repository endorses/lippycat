package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"math"
	"sync"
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
	selected     map[uint16]bool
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

func (*packetTestProvider) DNSPacketSnapshotBudget(capture.PacketInfo, int) (int, error) {
	return 16, nil
}
func (v *packetTestProvider) SnapshotDNSPacket(capture.PacketInfo, int) (PacketSelectionSnapshot, error) {
	return &packetTestSnapshot{v.generation}, nil
}
func (*packetTestProvider) DNSMessageProofBudget(PacketSelectionSnapshot, int) (int, error) {
	return 16, nil
}
func (v *packetTestProvider) SelectDNSMessage(s PacketSelectionSnapshot, m PacketMessage, _ int) (PacketMessageProof, error) {
	v.messages = append(v.messages, PacketMessage{Metadata: m.Metadata})
	if s.(*packetTestSnapshot).generation == 0 {
		return nil, nil
	}
	return &packetTestProof{v.selected[m.Metadata.TransactionID]}, nil
}
func (*packetTestProvider) DNSOriginalOwnersBudget(PacketSelectionSnapshot, int, int) (int, error) {
	return 16, nil
}
func (v *packetTestProvider) SelectDNSOriginalOwners(s PacketSelectionSnapshot, owners []PacketMessageProof, _ int) (PacketSelectedContribution, error) {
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
func (v *packetTestProvider) RecordDNSLoss(_ string, n uint64) { v.losses += n }
func newPacketTestOwner(t *testing.T) (*PacketProcessor, *packetTestProvider, func(gopacket.Packet)) {
	t.Helper()
	v := &packetTestProvider{generation: 1, selected: map[uint16]bool{7: true, 9: true}}
	p, err := NewPacketProcessor(context.Background(), v, PacketProcessorConfig{MaxBytes: 64 << 20, MaxSessions: 20, Ports: []uint16{53}, MaxAge: 30 * time.Second, ObservationClock: observationclock.NewReplay()})
	require.NoError(t, err)
	t.Cleanup(func() {
		p.Close()
		for _, release := range v.releases {
			release()
		}
		require.Zero(t, p.Stats().RetainedBytes)
	})
	feed := func(packet gopacket.Packet) {
		p.ProcessPacket(capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: "eth0", SourcePath: "dns.pcap", ObservationScope: trackerScope(t, "edge", "eth0"), ObservationTime: packet.Metadata().Timestamp, ObservationTimeKnown: true})
	}
	return p, v, feed
}
func TestDNSPacketOwnerSplitEveryBoundaryPreservesFIFOOriginals(t *testing.T) {
	frame := nativeDNSFrame(t, false, 7)
	for cut := 1; cut < len(frame); cut++ {
		t.Run(string(rune(cut+64)), func(t *testing.T) {
			p, v, feed := newPacketTestOwner(t)
			at := time.Unix(100, 0)
			feed(nativeDNSPacket(t, false, 100, true, nil, at))
			first := nativeDNSPacket(t, false, 101, false, frame[:cut], at)
			last := nativeDNSPacket(t, false, 101+uint32(cut), false, frame[cut:], at.Add(time.Second))
			feed(first)
			require.Empty(t, v.packets)
			feed(last)
			require.Len(t, v.packets, 2)
			require.Equal(t, first.Data(), v.packets[0].Packet.Data())
			require.Equal(t, last.Data(), v.packets[1].Packet.Data())
			require.Nil(t, v.metadata[0].Dns)
			require.Nil(t, v.metadata[1].Dns)
			require.NoError(t, p.FinishCapture(context.Background()))
			require.Positive(t, p.Stats().RetainedBytes)
		})
	}
}
func TestDNSPacketOwnerCoalescedConjunctionAndUnresolvedTail(t *testing.T) {
	for _, selected := range []bool{false, true} {
		t.Run(map[bool]string{false: "nonmatch", true: "selected"}[selected], func(t *testing.T) {
			_, v, feed := newPacketTestOwner(t)
			v.selected[8] = selected
			at := time.Unix(100, 0)
			feed(nativeDNSPacket(t, false, 100, true, nil, at))
			a, b := nativeDNSFrame(t, false, 7), nativeDNSFrame(t, false, 8)
			combined := append(append([]byte(nil), a...), b[:3]...)
			feed(nativeDNSPacket(t, false, 101, false, combined, at))
			require.Empty(t, v.packets)
			feed(nativeDNSPacket(t, false, 101+uint32(len(combined)), false, b[3:], at))
			if selected {
				require.Len(t, v.packets, 2)
				require.Nil(t, v.metadata[0].Dns)
			} else {
				require.Empty(t, v.packets)
			}
		})
	}
	p, v, feed := newPacketTestOwner(t)
	at := time.Unix(100, 0)
	feed(nativeDNSPacket(t, false, 100, true, nil, at))
	frame := append(nativeDNSFrame(t, false, 7), 0)
	feed(nativeDNSPacket(t, false, 101, false, frame, at))
	require.NoError(t, p.FinishCapture(context.Background()))
	require.Empty(t, v.packets)
}
func TestDNSPacketOwnerIndependentPublicationRetainsPendingConflictEvidence(t *testing.T) {
	p, v, feed := newPacketTestOwner(t)
	v.independent = true
	at := time.Unix(100, 0)
	feed(nativeDNSPacket(t, false, 100, true, nil, at))
	frame := nativeDNSFrame(t, false, 7)
	feed(nativeDNSPacket(t, false, 101, false, frame[:8], at))
	require.Len(t, v.packets, 2)
	for _, release := range v.releases {
		release()
	}
	v.releases = nil
	require.Positive(t, p.Stats().RetainedBytes)
	conflict := append([]byte(nil), frame[:8]...)
	conflict[4] ^= 1
	feed(nativeDNSPacket(t, false, 101, false, conflict, at))
	feed(nativeDNSPacket(t, false, 109, false, frame[8:], at))
	require.Empty(t, v.messages)
}
func TestDNSPacketOwnerUDPExactMetadataAndImmutableBytes(t *testing.T) {
	_, v, feed := newPacketTestOwner(t)
	packet, _ := trackerPacket(t, false, false, 42000, []string{"selected.test"}, time.Unix(100, 0))
	udp := packet.TransportLayer().(*layers.UDP)
	binary.BigEndian.PutUint16(udp.Payload[:2], 7)
	feed(packet)
	require.Len(t, v.packets, 1)
	require.NotNil(t, v.metadata[0].Dns)
	require.Equal(t, packet.Data(), v.packets[0].Packet.Data())
}

func TestDNSPacketOwnerFinishCancellationDoesNotWaitForHeldProvider(t *testing.T) {
	p, v, feed := newPacketTestOwner(t)
	v.independent = true
	entered, released := make(chan struct{}), make(chan struct{})
	v.blockEntered, v.blockRelease = entered, released
	done := make(chan struct{})
	go func() { defer close(done); feed(nativeDNSPacket(t, false, 100, true, nil, time.Unix(100, 0))) }()
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	finished := make(chan error, 1)
	go func() { finished <- p.FinishCapture(ctx) }()
	select {
	case err := <-finished:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("canceled finish waited on provider")
	}
	close(released)
	<-done
	p.Close()
}
func TestDNSPacketOwnerLiveExpiryUsesOwnedClockAndDeadline(t *testing.T) {
	v := &packetTestProvider{generation: 1, selected: map[uint16]bool{7: true}}
	now := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	p, err := NewPacketProcessor(context.Background(), v, PacketProcessorConfig{MaxBytes: 64 << 20, MaxSessions: 20, Ports: []uint16{53}, MaxAge: time.Second, ObservationClock: observationclock.NewLive(func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return now })})
	require.NoError(t, err)
	defer p.Close()
	feed := func(packet gopacket.Packet) {
		p.ProcessPacket(capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, ObservationScope: trackerScope(t, "edge", "eth0")})
	}
	feed(nativeDNSPacket(t, false, 100, true, nil, time.Unix(99999999, 0)))
	frame := nativeDNSFrame(t, false, 7)
	feed(nativeDNSPacket(t, false, 101, false, frame[:8], time.Unix(99999999, 0)))
	require.Equal(t, 1, p.Stats().RetainedPackets)
	clockMu.Lock()
	now = now.Add(time.Second)
	clockMu.Unlock()
	require.NoError(t, p.AdvanceObservation())
	require.Zero(t, p.Stats().RetainedPackets)
	require.EqualValues(t, 1, v.losses)
}

func TestDNSPacketOwnerCurrentSelectionRefusalIsNotLoss(t *testing.T) {
	p, v, feed := newPacketTestOwner(t)
	v.reject = true
	at := time.Unix(100, 0)
	feed(nativeDNSPacket(t, false, 100, true, nil, at))
	feed(nativeDNSPacket(t, false, 101, false, nativeDNSFrame(t, false, 7), at))
	require.NoError(t, p.FinishCapture(context.Background()))
	require.Zero(t, v.losses)
	require.Zero(t, p.Stats().LostPackets)
	require.Empty(t, p.Stats().FirstFailure)
}
func TestDNSPacketOwnerPhysicalAvailabilityAndExactResponseMetadata(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(map[bool]string{false: "known-gozero", true: "missing-contributor"}[missing], func(t *testing.T) {
			p, v, _ := newPacketTestOwner(t)
			at := time.Time{}
			feed := func(packet gopacket.Packet, untimed bool) {
				info := capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, SourcePath: "dns.pcapng", ObservationScope: trackerScope(t, "edge", "eth0"), ObservationTime: packet.Metadata().Timestamp, ObservationTimeKnown: true}
				if untimed {
					info.Provenance = &offline.PacketProvenance{Context: offline.CaptureContext{TimestampMissing: true}}
				}
				p.ProcessPacket(info)
			}
			feed(nativeDNSPacket(t, false, 100, true, nil, at), false)
			feed(nativeDNSPacket(t, true, 900, true, nil, at), false)
			query, response := nativeDNSFrame(t, false, 7), nativeDNSFrame(t, true, 7)
			feed(nativeDNSPacket(t, false, 101, false, query[:8], at), missing)
			feed(nativeDNSPacket(t, false, 109, false, query[8:], at), false)
			feed(nativeDNSPacket(t, true, 901, false, response, at.Add(time.Second)), false)
			require.Len(t, v.messages, 2)
			require.Equal(t, !missing, v.messages[1].Metadata.CorrelatedQuery)
			require.Len(t, v.packets, 3)
			require.NotNil(t, v.metadata[2].Dns)
			require.Equal(t, !missing, v.metadata[2].Dns.CorrelatedQuery)
			if !missing {
				require.EqualValues(t, 1000, v.metadata[2].Dns.QueryResponseTimeMs)
			}
		})
	}
}

func TestDNSPacketOwnerCompletedRetransmissionIsUnavailableNotLost(t *testing.T) {
	p, v, feed := newPacketTestOwner(t)
	at := time.Unix(100, 0)
	feed(nativeDNSPacket(t, false, 100, true, nil, at))
	frame := nativeDNSFrame(t, false, 7)
	feed(nativeDNSPacket(t, false, 101, false, frame, at))
	require.Len(t, v.packets, 1)
	feed(nativeDNSPacket(t, false, 101, false, frame, at))
	require.Len(t, v.packets, 1)
	require.NoError(t, p.FinishCapture(context.Background()))
	require.Zero(t, p.Stats().LostPackets)
	require.Zero(t, p.Stats().RetainedPackets-1, "only detached first publication remains")
}
func TestDNSPacketOwnerRetainedDuplicateReusesOnlyLiveEdges(t *testing.T) {
	p, v, feed := newPacketTestOwner(t)
	at := time.Unix(100, 0)
	feed(nativeDNSPacket(t, false, 100, true, nil, at))
	first, last := nativeDNSFrame(t, false, 7), nativeDNSFrame(t, false, 9)
	body := append(append([]byte(nil), first...), last[:8]...)
	feed(nativeDNSPacket(t, false, 101, false, body, at))
	feed(nativeDNSPacket(t, false, 101, false, body, at))
	require.Empty(t, v.packets)
	feed(nativeDNSPacket(t, false, 101+uint32(len(body)), false, last[8:], at))
	require.Len(t, v.packets, 3)
	require.NoError(t, p.FinishCapture(context.Background()))
	require.Zero(t, p.Stats().LostPackets)
}
func TestDNSPacketOwnerCountersSaturateWithStickyAvailability(t *testing.T) {
	p, _, _ := newPacketTestOwner(t)
	p.addCounter(&p.stats.ProcessedPackets, math.MaxUint64)
	require.False(t, p.Stats().CountersSaturated)
	p.addCounter(&p.stats.ProcessedPackets, 1)
	require.EqualValues(t, uint64(math.MaxUint64), p.Stats().ProcessedPackets)
	require.True(t, p.Stats().CountersSaturated)
	p.addCounter(&p.stats.ForwardedPackets, 1)
	require.True(t, p.Stats().CountersSaturated)
}

func TestDNSPacketOwnerUnavailableAnalysisIndependentOriginalIsNotRawLoss(t *testing.T) {
	for _, udp := range []bool{false, true} {
		t.Run(map[bool]string{false: "no-syn", true: "malformed-udp"}[udp], func(t *testing.T) {
			p, v, feed := newPacketTestOwner(t)
			v.independent = true
			packet := nativeDNSPacket(t, false, 101, false, []byte{0, 12, 1}, time.Unix(100, 0))
			if udp {
				packet, _ = trackerPacket(t, false, false, 42000, []string{"selected.test"}, time.Unix(100, 0))
				binary.BigEndian.PutUint16(packet.TransportLayer().(*layers.UDP).Payload[4:6], 65535)
			}
			feed(packet)
			require.NoError(t, p.FinishCapture(context.Background()))
			require.Len(t, v.packets, 1)
			require.Zero(t, p.Stats().LostPackets)
			require.Zero(t, v.losses)
		})
	}
}
func TestDNSPacketOwnerSharedByteRefusalFencesOnlyAffectedScope(t *testing.T) {
	v := &packetTestProvider{generation: 1, selected: map[uint16]bool{7: true}}
	cfg := PacketProcessorConfig{MaxSessions: 20, Ports: []uint16{53}, MaxAge: 30 * time.Second, ObservationClock: observationclock.NewReplay()}
	cfg.MaxBytes = packetProcessorFixedBytes(cfg) + (64 << 10)
	p, err := NewPacketProcessor(context.Background(), v, cfg)
	require.NoError(t, err)
	defer func() {
		p.Close()
		for _, release := range v.releases {
			release()
		}
		require.Zero(t, p.Stats().RetainedBytes)
	}()
	at := time.Unix(100, 0)
	feed := func(iface string, packet gopacket.Packet) {
		p.ProcessPacket(capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, SourcePath: "dns.pcap", ObservationScope: trackerScope(t, "edge", iface), ObservationTime: at, ObservationTimeKnown: true})
		require.LessOrEqual(t, p.Stats().RetainedBytes, cfg.MaxBytes)
	}
	feed("one", nativeDNSPacket(t, false, 100, true, nil, at))
	feed("two", nativeDNSPacket(t, false, 100, true, nil, at))
	frame := nativeDNSFrame(t, false, 7)
	feed("one", nativeDNSPacket(t, false, 101, false, frame[:8], at))
	feed("one", nativeDNSPacket(t, false, 109, false, make([]byte, 65000), at))
	feed("two", nativeDNSPacket(t, false, 101, false, frame, at))
	require.Len(t, v.packets, 1)
	require.Equal(t, trackerScope(t, "edge", "two"), v.packets[0].ObservationScope)
	require.EqualValues(t, 2, p.Stats().LostPackets)
}

func TestDNSPacketOwnerDecodeBudgetSettlesOneOriginalAfterSelection(t *testing.T) {
	for _, independent := range []bool{false, true} {
		t.Run(map[bool]string{false: "unpublished", true: "independent original published"}[independent], func(t *testing.T) {
			p, provider, feed := newPacketTestOwner(t)
			provider.independent = independent
			packet, _ := trackerPacket(t, false, false, 42000, []string{"selected.test"}, time.Unix(100, 0))
			wire, ok := PacketWire(packet)
			require.True(t, ok)
			// Leave room for original retention and independent publication but not DNS decoding.
			held := uint64(p.available()) - dnsPacketDecodeWorkspace(wire)
			require.True(t, p.reserve(held))
			defer p.release(held)
			feed(packet)
			require.Equal(t, "decode_limit", p.Stats().FirstFailure)
			var wantLost uint64 = 1
			if independent {
				wantLost = 0
				require.Len(t, provider.packets, 1)
			} else {
				require.Empty(t, provider.packets)
			}
			require.Equal(t, wantLost, p.Stats().LostPackets)
			require.Equal(t, wantLost, provider.losses)
		})
	}
}

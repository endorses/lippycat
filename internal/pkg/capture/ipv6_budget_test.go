package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func boundedV6(t *testing.T, slots, fragments, payload, perDatagram int) *IPv6Defragmenter {
	t.Helper()
	d, err := NewIPv6DefragmenterWithConfig(IPv6DefragConfig{MaxDatagrams: slots, MaxFragments: fragments, MaxPayloadBytes: payload, MaxFragmentsPerDatagram: perDatagram, StaleAge: time.Second})
	require.NoError(t, err)
	t.Cleanup(d.Close)
	return d
}

func TestIPv6PoolLimitsAcrossIsolatedScopes(t *testing.T) {
	d := boundedV6(t, 2, 3, 16, 3)
	other := d.NewScope()
	defer other.Close()
	ip := mkV6("2001:db8::1", "2001:db8::2")
	base := time.Unix(100, 0)
	_, err := d.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH")), base)
	require.NoError(t, err)
	out, err := other.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 42, []byte("IJKL")), base)
	require.NoError(t, err)
	require.Nil(t, out, "separate domains cannot complete each other")
	require.Equal(t, 2, d.AggregateSnapshot().RetainedDatagrams)
	require.Equal(t, 12, d.AggregateSnapshot().InFlightPayloadBytes)
	out, err = d.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolTCP, 1, false, 42, []byte("IJKL")), base)
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Equal(t, layers.IPProtocolUDP, out.NextHeader, "the zero-offset header supplies the protocol")
	require.Equal(t, 4, d.AggregateSnapshot().InFlightPayloadBytes)
	out, err = other.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH")), base)
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Zero(t, d.AggregateSnapshot().InFlightPayloadBytes)
	require.Equal(t, uint64(2), d.AggregateSnapshot().CompletedDatagrams)
}

func TestIPv6AtomicIndependentOfPressureAndConflict(t *testing.T) {
	d := boundedV6(t, 1, 1, 8, 1)
	ip := mkV6("2001:db8::1", "2001:db8::2")
	base := time.Unix(100, 0)
	_, err := d.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH")), base)
	require.NoError(t, err)
	for _, poison := range []bool{false, true} {
		if poison {
			_, err = d.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("XBCDEFGH")), base)
			require.ErrorContains(t, err, "overlapping")
		}
		before := d.AggregateSnapshot()
		out, err := d.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, false, 42, bytes.Repeat([]byte{'x'}, 64)), base)
		require.NoError(t, err)
		require.Len(t, out.Payload, 64)
		after := d.AggregateSnapshot()
		require.Equal(t, before.RetainedDatagrams, after.RetainedDatagrams)
		require.Equal(t, before.InFlightPayloadBytes, after.InFlightPayloadBytes)
		require.Equal(t, before.PoisonedDatagrams, after.PoisonedDatagrams)
	}
	_, err = d.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 42, []byte("tail")), base.Add(time.Second-time.Nanosecond))
	require.ErrorContains(t, err, "invalidated")
	d.AdvanceTime(base.Add(time.Second))
	require.Zero(t, d.AggregateSnapshot().RetainedDatagrams)
}

func TestIPv6OverlapBarrierAndDuplicateRetention(t *testing.T) {
	for _, sameBytes := range []bool{true, false} {
		d := boundedV6(t, 1, 2, 32, 2)
		ip := mkV6("2001:db8::1", "2001:db8::2")
		base := time.Unix(100, 0)
		first := mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGHIJKLMNOP"))
		_, err := d.DefragIPv6WithTimestamp(ip, first, base)
		require.NoError(t, err)
		_, err = d.DefragIPv6WithTimestamp(ip, first, base.Add(time.Second-time.Nanosecond))
		require.NoError(t, err)
		require.Equal(t, 1, d.Snapshot().InFlightFragments)
		data := []byte("IJKLMNOPQRSTUVWX")
		if !sameBytes {
			data[0] = 'X'
		}
		_, err = d.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, true, 42, data), base)
		require.ErrorContains(t, err, "overlapping")
		require.Zero(t, d.Snapshot().InFlightPayloadBytes)
		require.Equal(t, 1, d.Snapshot().PoisonedDatagrams)
		d.AdvanceTime(base.Add(time.Second))
		require.Zero(t, d.Snapshot().RetainedDatagrams, "duplicates/conflicts cannot renew the original idle deadline")
	}
}

func TestIPv6CapacityDoesNotEvictAdmittedScopes(t *testing.T) {
	for _, limits := range []IPv6DefragConfig{
		{MaxDatagrams: 1, MaxFragments: 3, MaxFragmentsPerDatagram: 3, MaxPayloadBytes: 32},
		{MaxDatagrams: 2, MaxFragments: 2, MaxFragmentsPerDatagram: 2, MaxPayloadBytes: 32},
		{MaxDatagrams: 2, MaxFragments: 3, MaxFragmentsPerDatagram: 3, MaxPayloadBytes: 16},
	} {
		d, err := NewIPv6DefragmenterWithConfig(limits)
		require.NoError(t, err)
		ip := mkV6("2001:db8::1", "2001:db8::2")
		_, err = d.DefragIPv6(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH")))
		require.NoError(t, err)
		if limits.MaxDatagrams != 1 {
			_, err = d.DefragIPv6(ip, mkV6Frag(layers.IPProtocolUDP, 1, true, 42, []byte("IJKLMNOP")))
			require.NoError(t, err)
		}
		other := d.NewScope()
		before := d.AggregateSnapshot()
		_, err = other.DefragIPv6(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("OTHERDAT")))
		require.ErrorContains(t, err, "capacity")
		after := d.AggregateSnapshot()
		require.Equal(t, before.RetainedDatagrams, after.RetainedDatagrams)
		require.Equal(t, before.InFlightPayloadBytes, after.InFlightPayloadBytes)
		d.Close()
		_, err = other.DefragIPv6(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("OTHERDAT")))
		require.NoError(t, err)
		other.Close()
		require.Zero(t, d.AggregateSnapshot().RetainedDatagrams)
	}
}

func TestIPv6CloseFencesLateClockAndReservations(t *testing.T) {
	d := boundedV6(t, 2, 3, 32, 3)
	other := d.NewScope()
	defer other.Close()
	ip := mkV6("2001:db8::1", "2001:db8::2")
	base := time.Unix(100, 0)
	for _, owner := range []*IPv6Defragmenter{d, other} {
		_, err := owner.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH")), base)
		require.NoError(t, err)
	}
	d.Close()
	d.Close()
	d.AdvanceTime(base.Add(time.Hour))
	require.Zero(t, d.DiscardOlderThan(base.Add(time.Hour)))
	_, err := d.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 42, []byte("tail")), base)
	require.ErrorContains(t, err, "closed")
	out, err := other.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 42, []byte("tail")), base.Add(time.Second-time.Nanosecond))
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Zero(t, d.AggregateSnapshot().InFlightPayloadBytes)
	for _, entry := range d.expiry.oldest[:cap(d.expiry.oldest)] {
		require.Nil(t, entry)
	}
}

func TestIPv6ReaderLookaheadSharesBudgetAndPreservesSectionClock(t *testing.T) {
	pool := boundedV6(t, 1, 2, 32, 2)
	slow, fast := pool.NewReaderScope(), pool.NewReaderScope()
	defer slow.Close()
	defer fast.Close()
	ip := mkV6("2001:db8::1", "2001:db8::2")
	first := mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH"))
	final := mkV6Frag(layers.IPProtocolUDP, 1, false, 42, []byte("tail"))
	at := time.Unix(100, 0)
	future := at.Add(time.Hour)
	_, err := slow.DefragIPv6WithTimestamp(ip, first, at)
	require.NoError(t, err)
	_, err = fast.DefragIPv6WithTimestamp(ip, first, future)
	require.ErrorContains(t, err, "capacity")
	require.Zero(t, fast.DiscardOlderThan(future))
	require.Zero(t, pool.AggregateSnapshot().ExpiredDatagrams)
	require.Equal(t, 1, pool.AggregateSnapshot().RetainedDatagrams)

	out, err := slow.DefragIPv6WithTimestamp(ip, final, at.Add(time.Millisecond))
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Equal(t, []byte("ABCDEFGHtail"), out.Payload)
	_, err = fast.DefragIPv6WithTimestamp(ip, first, future)
	require.NoError(t, err, "completing the slow reader releases capacity for the fast reader")

	// Section rollover releases old keys while retaining this reader's
	// high-water mark even when the new section starts with earlier timestamps.
	fast.Close()
	section := fast.NewScope()
	defer section.Close()
	_, err = section.DefragIPv6WithTimestamp(ip, first, at)
	require.NoError(t, err)
	section.AdvanceTime(future.Add(time.Second - time.Nanosecond))
	require.Equal(t, 1, section.Snapshot().RetainedDatagrams)
	section.AdvanceTime(future.Add(time.Second))
	require.Zero(t, section.Snapshot().RetainedDatagrams)
	require.EqualValues(t, 1, pool.AggregateSnapshot().ExpiredDatagrams)
	require.EqualValues(t, 1, pool.AggregateSnapshot().CompletedDatagrams)
	require.EqualValues(t, 1, pool.AggregateSnapshot().Rejections.DatagramLimit)
	require.Zero(t, pool.AggregateSnapshot().InFlightPayloadBytes)
}

func TestIPv6HighWaterExpiryAndMalformedInvalidation(t *testing.T) {
	d := boundedV6(t, 2, 2, 32, 2)
	other := d.NewScope()
	defer other.Close()
	ip := mkV6("2001:db8::1", "2001:db8::2")
	base := time.Unix(100, 0)
	_, err := d.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH")), base)
	require.NoError(t, err)
	other.AdvanceTime(base.Add(time.Second))
	out, err := d.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 42, []byte("tail")), base)
	require.NoError(t, err)
	require.Nil(t, out)
	require.Equal(t, uint64(1), d.Snapshot().ExpiredDatagrams)
	_, err = d.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("badsize")), base)
	require.Error(t, err)
	require.Zero(t, d.Snapshot().InFlightPayloadBytes)
	require.Equal(t, 1, d.Snapshot().PoisonedDatagrams)
}

func TestIPv6HeaderAndPayloadOwnership(t *testing.T) {
	d := NewIPv6Defragmenter()
	defer d.Close()
	ip := mkV6("2001:db8::1", "2001:db8::2")
	ip.HopLimit = 42
	ip.FlowLabel = 123
	first := mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH"))
	_, err := d.DefragIPv6(ip, first)
	require.NoError(t, err)
	ip.SrcIP[0] = 0
	ip.HopLimit = 1
	first.Payload[0] = 'X'
	finalIP := mkV6("2001:db8::1", "2001:db8::2")
	finalIP.HopLimit = 99
	out, err := d.DefragIPv6(finalIP, mkV6Frag(layers.IPProtocolTCP, 1, false, 42, []byte("tail")))
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Equal(t, []byte("ABCDEFGHtail"), out.Payload)
	require.Equal(t, uint8(42), out.HopLimit)
	require.Equal(t, uint32(123), out.FlowLabel)
	require.Equal(t, layers.IPProtocolUDP, out.NextHeader)
}

func withV6HopByHop(raw []byte) []byte {
	result := append([]byte(nil), raw[:40]...)
	result[6] = byte(layers.IPProtocolIPv6HopByHop)
	binary.BigEndian.PutUint16(result[4:6], binary.BigEndian.Uint16(raw[4:6])+8)
	result = append(result, byte(layers.IPProtocolIPv6Fragment), 0, 0, 0, 0, 0, 0, 0)
	return append(result, raw[40:]...)
}

func TestIPv6ZeroOffsetExtensionPrefixAndBudget(t *testing.T) {
	frames := udpFragmentFrames(t, true, 5060, []byte("INVITE sip:alice@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n"))
	first := gopacket.NewPacket(withV6HopByHop(frames[0]), layers.LinkTypeRaw, gopacket.Default)
	last := gopacket.NewPacket(frames[1], layers.LinkTypeRaw, gopacket.Default)
	d := boundedV6(t, 1, 2, 256, 2)
	_, err := d.DefragIPv6(first.NetworkLayer().(*layers.IPv6), first.Layer(layers.LayerTypeIPv6Fragment).(*layers.IPv6Fragment))
	require.NoError(t, err)
	require.Equal(t, 32, d.Snapshot().InFlightPayloadBytes, "retained extension prefix participates in the byte budget")
	out, err := d.DefragIPv6(last.NetworkLayer().(*layers.IPv6), last.Layer(layers.LayerTypeIPv6Fragment).(*layers.IPv6Fragment))
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Equal(t, layers.IPProtocolIPv6HopByHop, out.NextHeader)
	require.Equal(t, byte(layers.IPProtocolUDP), out.Payload[0])
	rebuilt := rebuildReassembledIPv6Packet(last, out, layers.LinkTypeRaw)
	require.NotNil(t, rebuilt.TransportLayer())
	require.Contains(t, string(rebuilt.TransportLayer().LayerPayload()), "INVITE")
}

func TestIPv6CaptureDomainsShareBudgetAndTelemetry(t *testing.T) {
	base := boundedV6(t, 1, 2, 32, 2)
	states := newCaptureDomainStates([]pcaptypes.PcapInterface{&mockPcapInterface{name: "signal"}, &mockPcapInterface{name: "other"}}, scopedTestInstaller{}, NewIPv4Defragmenter(), base, time.Now)
	ip := mkV6("2001:db8::1", "2001:db8::2")
	_, err := states[0].ipv6.DefragIPv6(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH")))
	require.NoError(t, err)
	_, err = states[1].ipv6.DefragIPv6(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 42, []byte("tail")))
	require.ErrorContains(t, err, "capacity")
	collector := newTelemetryCollector(nil)
	collector.ipv6 = base
	got := collector.report("signal", 0, 0, 0, nil).IPv6Defrag
	require.Equal(t, base.AggregateSnapshot(), got)
	require.Equal(t, 1, got.RetainedDatagrams)
	states[1].ipv6.Close()
}

func TestIPv6ConcurrentScopesCannotMultiplyLimits(t *testing.T) {
	base := boundedV6(t, 4, 4, 32, 4)
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			scope := base.NewScope()
			defer scope.Close()
			_, err := scope.DefragIPv6(mkV6("2001:db8::1", "2001:db8::2"), mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH")))
			if err != nil && !strings.Contains(err.Error(), "capacity") {
				t.Errorf("unexpected admission error: %v", err)
			}
			s := base.AggregateSnapshot()
			if s.RetainedDatagrams > 4 || s.InFlightFragments > 4 || s.InFlightPayloadBytes > 32 {
				t.Errorf("aggregate reservation exceeded: %+v", s)
			}
		}()
	}
	wg.Wait()
	require.Zero(t, base.AggregateSnapshot().InFlightPayloadBytes)
}

func TestIPv6AtomicCaptureWithReassemblyDisabledAndPending(t *testing.T) {
	payload := []byte("INVITE sip:alice@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n")
	frames := udpFragmentFrames(t, true, 5060, payload)
	atomic := append([]byte(nil), frames[0][:48]...)
	atomic[42], atomic[43] = 0, 0
	atomic = append(atomic, frames[0][48:]...)
	atomic = append(atomic, frames[1][48:]...)
	binary.BigEndian.PutUint16(atomic[4:6], uint16(len(atomic)-40))
	for _, reassemble := range []bool{false, true} {
		packets := [][]byte{atomic}
		if reassemble {
			packets = [][]byte{frames[0], atomic, frames[1]}
		}
		output := runFragmentCapture(t, packets, layers.LinkTypeRaw, CaptureOptions{ReassembleIPFragments: reassemble})
		want := 1
		if reassemble {
			want = 2
		}
		require.Len(t, output, want)
		for _, info := range output {
			if reassemble {
				require.Nil(t, info.Packet.Layer(layers.LayerTypeIPv6Fragment))
				require.Equal(t, payload, info.Packet.TransportLayer().LayerPayload())
			} else {
				require.Equal(t, atomic, info.Packet.Data(), "disabled reconstruction preserves original atomic frames")
			}
		}
	}
}

func TestIPv6TypedLimitsValidateBeforeCaptureOrFileOpen(t *testing.T) {
	for _, config := range []IPv6DefragConfig{{MaxDatagrams: -1}, {MaxFragments: -1}, {MaxPayloadBytes: -1}, {MaxFragmentsPerDatagram: -1}, {StaleAge: -1}, {MaxDatagrams: 4, MaxFragments: 2, MaxFragmentsPerDatagram: 2}, {MaxFragmentsPerDatagram: IPv6MaximumFragmentListLen + 1}} {
		_, err := config.Resolve()
		require.Error(t, err)
		source := &typedCaptureInterface{mockPcapInterface: &mockPcapInterface{name: "unopened"}}
		buffer := NewPacketBuffer(t.Context(), 8)
		var startup error
		InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{IPv6Defrag: config})
		require.Error(t, startup)
		require.False(t, source.opened)
		buffer.Close()
		ctx := WithIPv6DefragConfig(t.Context(), config)
		_, err = newOfflineCursor(ctx, pcaptypes.CreateLiveInterface("missing-source"), "", 0)
		require.ErrorContains(t, err, "IPv6 reassembly")
	}
}

func TestIPv6OrderedOwnersSharePoolAndReleaseOnClose(t *testing.T) {
	ctx, err := withOfflineFragmentPools(WithIPv6DefragConfig(t.Context(), IPv6DefragConfig{MaxDatagrams: 1, MaxFragments: 2, MaxFragmentsPerDatagram: 2, MaxPayloadBytes: 32}))
	require.NoError(t, err)
	one, err := offlineIPv6Owner(ctx)
	require.NoError(t, err)
	two, err := offlineIPv6Owner(ctx)
	require.NoError(t, err)
	defer two.Close()
	ip := mkV6("2001:db8::1", "2001:db8::2")
	_, err = one.DefragIPv6(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH")))
	require.NoError(t, err)
	_, err = two.DefragIPv6(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 42, []byte("tail")))
	require.ErrorContains(t, err, "capacity")
	cursor := &offlineCursor{ip6: one}
	require.NoError(t, cursor.Close())
	_, err = two.DefragIPv6(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 42, []byte("tail")))
	require.NoError(t, err)
	_, err = two.DefragIPv6(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH")))
	require.NoError(t, err)
	require.Zero(t, two.AggregateSnapshot().RetainedDatagrams)
}

func TestIPv6OrderedEOFReleasesSharedBudgetForNextFile(t *testing.T) {
	frames := udpFragmentFrames(t, true, 5060, []byte("INVITE sip:alice@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n"))
	var devices []pcaptypes.PcapInterface
	for i, records := range [][][]byte{{frames[0]}, frames} {
		path := filepath.Join(t.TempDir(), "capture.pcap")
		f, err := os.Create(path)
		require.NoError(t, err)
		writer := pcapgo.NewWriter(f)
		require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
		for j, data := range records {
			require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(int64(100+i+j), 0), CaptureLength: len(data), Length: len(data)}, data))
		}
		require.NoError(t, f.Close())
		f, err = os.Open(path)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, f.Close()) })
		devices = append(devices, pcaptypes.CreateOfflineInterface(f))
	}
	ctx := WithIPv6DefragConfig(t.Context(), IPv6DefragConfig{MaxDatagrams: 1, MaxFragments: 2, MaxFragmentsPerDatagram: 2, MaxPayloadBytes: 256})
	count := 0
	err := RunOfflineOrderedStream(ctx, devices, "", func(_ context.Context, packets <-chan PacketInfo) error {
		for info := range packets {
			if info.Packet.TransportLayer() == nil {
				return fmt.Errorf("completed IPv6 packet has no transport layer")
			}
			count++
		}
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 1, count, "EOF in an incomplete file must not consume the next file's quota")
}

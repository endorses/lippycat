package capture

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
)

func TestLiveFragmentOriginalsUseOnePhysicalPolicy(t *testing.T) {
	for name, ip6 := range map[string]bool{"IPv4": false, "IPv6": true} {
		t.Run(name, func(t *testing.T) {
			other := udpFragmentFrames(t, ip6, 5060, bytes.Repeat([]byte{0xaa}, 48))
			expected := udpFragmentFrames(t, ip6, 5060, bytes.Repeat([]byte{0xbb}, 48))
			type input struct {
				data   []byte
				during uint64
			}
			frames := []input{
				{other[0], 1}, // Same tuple and fragment ID as the later datagram.
				{other[1], 0}, // Policy unpublished during the read.
				{other[1], 2}, // Read began before the new policy became available.
				{expected[1], 2},
				{expected[1], 2}, // Duplicate original, with a different timestamp.
				{expected[0], 2},
			}
			generation := uint64(1)
			stamp := time.Unix(1600000000, 123).UTC()
			var expectedData [][]byte
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			i := 0
			var shared []byte
			reader := scriptedPacketReader{read: func() (gopacket.Packet, error) {
				if i == len(frames) {
					cancel()
					return nil, io.EOF
				}
				raw := fragmentEthernet(t, frames[i].data, ip6).Data()
				if len(shared) == 0 {
					shared = make([]byte, 200)
				}
				copy(shared, raw)
				packet := gopacket.NewPacket(shared[:len(raw)], layers.LinkTypeEthernet, gopacket.DecodeOptions{NoCopy: true})
				packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: stamp.Add(-time.Duration(i) * time.Second), CaptureLength: len(raw), Length: len(raw) + i, InterfaceIndex: 3}
				generation = frames[i].during
				if i == 3 || i == 5 {
					expectedData = append(expectedData, bytes.Clone(raw))
				}
				i++
				return packet, nil
			}}
			d4, d6 := NewIPv4Defragmenter(), NewIPv6Defragmenter()
			defer d4.Close()
			defer d6.Close()
			h := readinessHandle(t)
			b := NewPacketBuffer(t.Context(), 8)
			defer b.Close()
			budget := &fragmentOriginalBudget{limit: maxFragmentOriginalBytes}
			var received []PacketInfo
			restore := SetPacketObserver(func(info *PacketInfo) {
				require.EqualValues(t, 2, info.FragmentOriginalRecords().PhysicalPolicyGeneration())
				require.Zero(t, CapturePolicyGeneration(info.Packet), "an original-output publication must not split an ordinary TCP message")
				received = append(received, *info)
				require.GreaterOrEqual(t, budget.used, len(info.FragmentOriginalRecords().Data()))
			})
			defer restore()
			opts := CaptureOptions{ReassembleIPFragments: true, RetainFragmentOriginals: true, PhysicalPolicyGeneration: func() uint64 { return generation }, fragmentOriginalBudget: budget, sourceIndex: 2}
			require.NoError(t, captureFromPreparedReader(ctx, &mockPcapInterface{name: "mirror", handle: h}, h, b, d4, d6, newTelemetryCollector(nil), &sync.Mutex{}, reader, opts))
			require.Len(t, received, 1)
			info := received[0]
			require.Equal(t, bytes.Repeat([]byte{0xbb}, 48), info.Packet.TransportLayer().LayerPayload())
			require.Equal(t, stamp.Add(-5*time.Second), info.Packet.Metadata().Timestamp)
			group := info.FragmentOriginalRecords()
			require.Same(t, group, (PacketInfo{Packet: info.Packet}).FragmentOriginalRecords())
			handle, known := group.LiveCaptureHandle()
			require.True(t, known)
			require.EqualValues(t, 2, handle)
			require.Equal(t, 2, group.Len())
			for j, ordinal := range []int{3, 5} {
				data, link, ci, o, known := group.Record(j)
				require.Equal(t, layers.LinkTypeEthernet, link)
				require.Equal(t, expectedData[j], data)
				require.EqualValues(t, ordinal, o)
				require.True(t, known)
				require.True(t, ci.Timestamp.Equal(stamp.Add(-time.Duration(ordinal)*time.Second)))
				require.Equal(t, len(data), ci.CaptureLength)
				require.Equal(t, len(data)+ordinal, ci.Length)
				require.Equal(t, 3, ci.InterfaceIndex)
			}
			// Only the pending head admitted under the retired generation
			// remains until expiry or capture shutdown.
			require.Positive(t, budget.used)
			d4.Close()
			d6.Close()
			require.Zero(t, budget.used)
		})
	}
}

func TestLiveFragmentObservationUsesCheckedCookedInterfaceIndex(t *testing.T) {
	frame := cookedIdentityFrame(17, nil)
	packet := gopacket.NewPacket(frame, layers.LinkTypeLinuxSLL2, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{CaptureLength: len(frame), Length: len(frame), InterfaceIndex: 2}
	stampLiveInterfaceIndex(packet, cookedInterfaceIndex(packet))
	reader := livePhysicalReader{link: layers.LinkTypeLinuxSLL2, ordinal: 1, generation: 1}
	observation := reader.observation(packet)
	require.EqualValues(t, CaptureInterfaceIndex(packet), observation.record.Capture.InterfaceIndex)
	require.EqualValues(t, 17, observation.record.Capture.InterfaceIndex)
}

func TestLiveFragmentGroupFencedBeforeLogicalHandoff(t *testing.T) {
	h := readinessHandle(t)
	d4, d6 := NewIPv4Defragmenter(), NewIPv6Defragmenter()
	defer d4.Close()
	defer d6.Close()
	b := NewPacketBuffer(t.Context(), 8)
	defer b.Close()
	budget := &fragmentOriginalBudget{limit: maxFragmentOriginalBytes}
	frames := udpFragmentFrames(t, false, 5060, bytes.Repeat([]byte{2}, 48))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reader := scriptedPacketReader{read: func() (gopacket.Packet, error) {
		if len(frames) == 0 {
			cancel()
			return nil, io.EOF
		}
		packet := fragmentEthernet(t, frames[0], false)
		frames = frames[1:]
		return packet, nil
	}}
	restore := SetPacketObserver(func(*PacketInfo) { t.Fatal("retired group reached the capture observer") })
	defer restore()
	checks := 0
	opts := CaptureOptions{ReassembleIPFragments: true, RetainFragmentOriginals: true, fragmentOriginalBudget: budget, PhysicalPolicyGeneration: func() uint64 {
		checks++
		if checks > 4 {
			return 2
		} // Both physical reads succeeded under the first generation.
		return 1
	}}
	require.NoError(t, captureFromPreparedReader(ctx, &mockPcapInterface{name: "mirror", handle: h}, h, b, d4, d6, newTelemetryCollector(nil), &sync.Mutex{}, reader, opts))
	require.EqualValues(t, 1, d4.Snapshot().CompletedDatagrams)
	require.Zero(t, budget.used)
}

func TestLiveFragmentOriginalsRequirePublisherBeforeStart(t *testing.T) {
	source := &observationSource{mockPcapInterface: &mockPcapInterface{name: "mirror"}}
	b := NewPacketBuffer(t.Context(), 8)
	defer b.Close()
	var readiness error
	InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", b, func(_ []layers.LinkType, err error) { readiness = err }, CaptureOptions{ReassembleIPFragments: true, RetainFragmentOriginals: true})
	require.ErrorContains(t, readiness, "physical policy generation")
	require.False(t, source.opened)
}

func TestLiveFragmentOriginalBudgetHeldAcrossConcurrentHandoffs(t *testing.T) {
	// The unfinished datagrams from either reader fit. A completed IPv4
	// group parked at the output boundary leaves too little room for IPv6.
	budget := &fragmentOriginalBudget{limit: 6000}
	base4, base6 := NewIPv4Defragmenter(), NewIPv6Defragmenter()
	defer base4.Close()
	defer base6.Close()
	handle4, handle6 := readinessHandle(t), readinessHandle(t)
	buffer := NewPacketBuffer(t.Context(), 8)
	defer buffer.Close()
	frames4 := udpFragmentFrames(t, false, 5060, bytes.Repeat([]byte{7}, 48))
	frames6 := udpFragmentFrames(t, true, 5060, bytes.Repeat([]byte{8}, 48))
	frames4[0] = append(frames4[0], make([]byte, 800)...)
	frames4[1] = append(frames4[1], make([]byte, 800)...)
	frames6[0] = append(frames6[0], make([]byte, 2050)...)
	parked := make(chan *packetview.FragmentOriginals, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	accepted6 := 0
	restore := SetPacketObserver(func(info *PacketInfo) {
		switch info.Interface {
		case "source4":
			parked <- info.FragmentOriginalRecords()
			<-release
		case "source6":
			accepted6++
		}
	})
	defer restore()
	type input struct {
		name   string
		handle *pcap.Handle
		index  uint32
		v4     *IPv4Defragmenter
		v6     *IPv6Defragmenter
		frames [][]byte
		ip6    bool
	}
	run := func(in input) error {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		reader := scriptedPacketReader{read: func() (gopacket.Packet, error) {
			if len(in.frames) == 0 {
				cancel()
				return nil, io.EOF
			}
			packet := fragmentEthernet(t, in.frames[0], in.ip6)
			in.frames = in.frames[1:]
			return packet, nil
		}}
		return captureFromPreparedReader(ctx, &mockPcapInterface{name: in.name, handle: in.handle}, in.handle, buffer, in.v4, in.v6, newTelemetryCollector(nil), &sync.Mutex{}, reader, CaptureOptions{
			ReassembleIPFragments: true, RetainFragmentOriginals: true, PhysicalPolicyGeneration: func() uint64 { return 1 },
			fragmentOriginalBudget: budget, sourceIndex: in.index,
		})
	}
	done := make(chan error, 1)
	go func() { done <- run(input{"source4", handle4, 0, base4, base6, frames4, false}) }()
	select {
	case group := <-parked:
		budget.mu.Lock()
		n := budget.used
		budget.mu.Unlock()
		require.Equal(t, len(group.Data()), n, "only the completed packed extent remains")
	case <-time.After(5 * time.Second):
		t.Fatal("source did not reach handoff")
	}
	second := input{"source6", handle6, 1, base4.NewScope(), base6.NewScope(), frames6[:1], true}
	require.NoError(t, run(second))
	require.EqualValues(t, 1, second.v6.Snapshot().Rejections.PayloadLimit)
	require.Zero(t, second.v6.Snapshot().InFlightFragments)
	unblock()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("capture reader did not join")
	}
	require.Zero(t, budget.used)
	second.frames = frames6
	require.NoError(t, run(second))
	require.Equal(t, 1, accepted6)
	require.Zero(t, budget.used)
	second.v4.Close()
	second.v6.Close()
}

func TestLiveUDPConnEvidencePreservesLogicalReassembly(t *testing.T) {
	for name, ip6 := range map[string]bool{"IPv4": false, "IPv6": true} {
		for _, mode := range []string{"funded", "full-after-first", "publication", "unpublished"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				payload := bytes.Repeat([]byte{0xac}, 48)
				raw := udpFragmentFrames(t, ip6, 5060, payload)
				generation := uint64(1)
				budget := &fragmentOriginalBudget{limit: maxFragmentOriginalBytes}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				start := time.Unix(1000, 123)
				i := 0
				reader := scriptedPacketReader{read: func() (gopacket.Packet, error) {
					if i == len(raw) {
						cancel()
						return nil, io.EOF
					}
					if i == 1 {
						require.Positive(t, budget.used)
						switch mode {
						case "full-after-first":
							budget.limit = budget.used
						case "publication":
							generation++
						case "unpublished":
							generation = 0
						}
					}
					packet := fragmentEthernet(t, raw[i], ip6)
					packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: start.Add(time.Duration(i) * time.Second), CaptureLength: len(packet.Data()), Length: len(packet.Data()), InterfaceIndex: 3}
					i++
					return packet, nil
				}}
				d4, d6 := NewIPv4Defragmenter(), NewIPv6Defragmenter()
				defer d4.Close()
				defer d6.Close()
				h := readinessHandle(t)
				b := NewPacketBuffer(t.Context(), 8)
				defer b.Close()
				var received []PacketInfo
				restore := SetPacketObserver(func(info *PacketInfo) { received = append(received, *info) })
				defer restore()
				opts := CaptureOptions{ReassembleIPFragments: true, RetainLiveUDPConnFragments: true, PhysicalPolicyGeneration: func() uint64 { return generation }, fragmentOriginalBudget: budget}
				require.NoError(t, captureFromPreparedReader(ctx, &mockPcapInterface{name: "mirror", handle: h}, h, b, d4, d6, newTelemetryCollector(nil), &sync.Mutex{}, reader, opts))
				require.Len(t, received, 1)
				info := received[0]
				require.Equal(t, payload, info.Packet.TransportLayer().LayerPayload())
				require.Nil(t, info.FragmentOriginalRecords())
				if mode == "funded" {
					require.NotNil(t, info.LiveUDPConnFragments)
					require.Equal(t, 2, info.LiveUDPConnFragments.Len())
					_, verified, err := DeriveLiveUDPFragmentObservation(info.LiveUDPConnFragments, info.Packet.Data(), info.LinkType)
					require.NoError(t, err)
					first, last, known := verified.TimeRange()
					require.True(t, known)
					require.True(t, first.Equal(start))
					require.True(t, last.Equal(start.Add(time.Second)))
				} else {
					require.Nil(t, info.LiveUDPConnFragments)
				}
				require.Zero(t, budget.used)
			})
		}
	}
}

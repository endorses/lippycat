package capture

import (
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type scopedTestInstaller struct{ testFilterInstaller }

func (scopedTestInstaller) CaptureScope(name string) uint32 {
	switch name {
	case "other":
		return 1
	case "third":
		return 2
	}
	return 0
}
func TestAdmissionDomainsIsolateFragmentsAndESPCaches(t *testing.T) {
	base := NewIPv4Defragmenter()
	states := newCaptureDomainStates([]pcaptypes.PcapInterface{&mockPcapInterface{name: "signal"}, &mockPcapInterface{name: "media"}, &mockPcapInterface{name: "other"}}, scopedTestInstaller{}, base, NewIPv6Defragmenter(), time.Now)
	require.Len(t, states, 2)
	frames := udpFragmentFrames(t, false, 5060, []byte("INVITE sip:alice@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n"))
	first := gopacket.NewPacket(frames[0], layers.LayerTypeIPv4, gopacket.Default).Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	second := gopacket.NewPacket(frames[1], layers.LayerTypeIPv4, gopacket.Default).Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	packet, err := states[0].ipv4.DefragIPv4(first)
	require.NoError(t, err)
	require.Nil(t, packet)
	packet, err = states[1].ipv4.DefragIPv4(second)
	require.NoError(t, err)
	require.Nil(t, packet, "different observation domains must not complete each other's datagram")
	packet, err = states[0].ipv4.DefragIPv4(second)
	require.NoError(t, err)
	require.NotNil(t, packet, "interfaces within one domain share reassembly")
	key := espAssociationKey{spi: 42}
	states[0].esp.Store(key, layers.IPProtocolUDP)
	_, ok := states[1].esp.Load(key)
	require.False(t, ok)
	snapshot := base.AggregateSnapshot()
	require.EqualValues(t, 3, snapshot.ObservedFragments)
	require.EqualValues(t, 1, snapshot.CompletedDatagrams)
}

func TestCaptureActivationsOwnESPContext(t *testing.T) {
	now := time.Unix(100, 0)
	makeState := func() *captureDomainState {
		state := newCaptureDomainStates(nil, nil, NewIPv4Defragmenter(), NewIPv6Defragmenter(), func() time.Time { return now })[0]
		t.Cleanup(state.ipv4.Close)
		t.Cleanup(state.ipv6.Close)
		return state
	}
	first := makeState()
	spi := espAssociationKey{spi: 42}
	fragment := espFragmentKey{}
	first.esp.Store(spi, layers.IPProtocolUDP)
	first.fragments.Store(fragment, ipv6FragInfo{spi: 42})
	second := makeState()
	_, ok := second.esp.Load(spi)
	require.False(t, ok)
	_, ok = second.fragments.Load(fragment)
	require.False(t, ok)

	now = now.Add(30 * time.Second)
	require.Equal(t, 1, first.fragments.Sweep())
	require.Zero(t, first.esp.Sweep())
	now = now.Add(4*time.Minute + 30*time.Second)
	require.Equal(t, 1, first.esp.Sweep())
}

func TestLiveIPv4FragmentLimitAcrossCaptureDomains(t *testing.T) {
	handle := readinessHandle(t)
	base4, err := NewIPv4DefragmenterWithConfig(IPv4DefragConfig{MaxDatagrams: 2, MaxFragments: 3, MaxFragmentsPerDatagram: 2})
	require.NoError(t, err)
	base6 := NewIPv6Defragmenter()
	names := []string{"signal", "other", "third"}
	var ifaces []pcaptypes.PcapInterface
	for _, name := range names {
		ifaces = append(ifaces, &mockPcapInterface{name: name, handle: handle})
	}
	installer := scopedTestInstaller{}
	states := newCaptureDomainStates(ifaces, installer, base4, base6, time.Now)
	for _, state := range states {
		t.Cleanup(state.ipv4.Close)
		t.Cleanup(state.ipv6.Close)
	}
	buffer := NewPacketBuffer(t.Context(), 8)
	t.Cleanup(buffer.Close)
	collector := newTelemetryCollector(nil)
	collector.ipv4 = base4
	var reported FragmentDiagnostics
	collector.fragmentObserver = func(s FragmentDiagnostics) { reported = s }
	payloads := make([][]byte, len(names))
	frames := make([][][]byte, len(names))
	for i, name := range names {
		payloads[i] = []byte("INVITE sip:" + name + "@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n")
		frames[i] = udpFragmentFrames(t, false, 5060, payloads[i])
	}

	// Feed one fragment through the live reader at a time. All sources reuse
	// the same IP tuple and fragment ID. A later completion proves the older
	// reservation survived both peer admission and the capacity rejection.
	dispatch := func(source, piece int) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		packet := fragmentEthernet(t, frames[source][piece], false)
		reader := scriptedPacketReader{read: func() (gopacket.Packet, error) {
			if packet == nil {
				cancel()
				return nil, io.EOF
			}
			out := packet
			packet = nil
			return out, nil
		}}
		state := states[captureScope(installer, names[source])]
		require.NoError(t, captureFromPreparedReader(ctx, ifaces[source], handle, buffer, state.ipv4, state.ipv6, collector, &sync.Mutex{}, reader, CaptureOptions{domainState: state, ReassembleIPFragments: true}))
		collector.reportFragments()
		require.Equal(t, base4.AggregateSnapshot(), reported.IPv4)
		require.Equal(t, reported.IPv4, collector.report(names[source], 0, 0, 0, nil).IPv4Defrag)
		require.LessOrEqual(t, reported.IPv4.InFlightDatagrams, 2)
		require.LessOrEqual(t, reported.IPv4.InFlightFragments, 3)
	}
	dispatch(0, 0)
	dispatch(1, 0)
	atLimit := reported.IPv4
	require.Equal(t, 2, atLimit.InFlightDatagrams)
	dispatch(2, 0)
	require.Equal(t, atLimit.InFlightPayloadBytes, reported.IPv4.InFlightPayloadBytes)
	require.Equal(t, 2, reported.IPv4.InFlightFragments)
	require.EqualValues(t, 1, reported.IPv4.Rejections.DatagramLimit)
	require.Zero(t, reported.IPv4.CapacityEvictions)
	require.Zero(t, states[2].ipv4.Snapshot().InFlightDatagrams)

	dispatch(0, 1)
	dispatch(2, 0)
	dispatch(1, 1)
	dispatch(2, 1)
	require.EqualValues(t, 7, reported.IPv4.ObservedFragments)
	require.EqualValues(t, 3, reported.IPv4.CompletedDatagrams)
	require.EqualValues(t, 1, reported.IPv4.RejectedFragments)
	require.Zero(t, reported.IPv4.InFlightDatagrams)
	require.Zero(t, reported.IPv4.InFlightPayloadBytes)
	buffer.CloseInputs()
	var output []PacketInfo
	for info := range buffer.Receive() {
		output = append(output, info)
	}
	require.Len(t, output, 3)
	for i, info := range output {
		require.Equal(t, names[i], info.Interface)
		require.Equal(t, payloads[i], info.Packet.TransportLayer().LayerPayload())
	}
}

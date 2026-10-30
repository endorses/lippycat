package capture

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type observationSource struct {
	*mockPcapInterface
	opened bool
}

func (s *observationSource) SetHandle() error {
	s.opened = true
	return s.mockPcapInterface.SetHandle()
}

type offlineObservationSource struct{ *observationSource }

func (*offlineObservationSource) IsOffline() bool { return true }

func TestObservationSourcePreflightRejectsEveryInvalidIdentityBeforeOpen(t *testing.T) {
	for _, tc := range []struct{ name, node, source string }{
		{"node", strings.Repeat("n", observationscope.MaxIdentifierBytes+1), "valid"},
		{"source", "node", strings.Repeat("s", observationscope.MaxIdentifierBytes+1)},
		{"invalid-utf8", "node", "\xff"},
		{"missing-source", "node", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := &observationSource{mockPcapInterface: &mockPcapInterface{name: "first"}}
			second := &observationSource{mockPcapInterface: &mockPcapInterface{name: tc.source}}
			buffer := NewPacketBuffer(t.Context(), 8)
			defer buffer.Close()
			var startup error
			InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{first, second}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{SourceNodeID: tc.node})
			require.Error(t, startup)
			if len(tc.node) > observationscope.MaxIdentifierBytes {
				require.NotContains(t, startup.Error(), tc.node)
			}
			if len(tc.source) > observationscope.MaxIdentifierBytes || tc.source == "\xff" {
				require.NotContains(t, startup.Error(), tc.source)
			}
			require.False(t, first.opened)
			require.False(t, second.opened)
			select {
			case <-buffer.Receive():
				t.Fatal("invalid source published a packet")
			default:
			}
		})
	}
}

func TestObservationSourceEpochAndUnavailableFacts(t *testing.T) {
	first := &mockPcapInterface{name: "exact/path/interface"}
	second := &mockPcapInterface{name: "another-interface"}
	sources := []pcaptypes.PcapInterface{first, second}
	scopes, err := prepareObservationSources(sources, "node", bytes.NewReader(bytes.Repeat([]byte{1}, 16)))
	require.NoError(t, err)
	require.Len(t, scopes, 2)
	require.Equal(t, scopes[0].CaptureEpoch(), scopes[1].CaptureEpoch())
	require.Len(t, scopes[0].CaptureEpoch(), 32)
	for i, scope := range scopes {
		require.Equal(t, "node", scope.NodeID())
		require.Equal(t, sources[i].Name(), scope.InterfaceName())
		require.Empty(t, scope.ProducerSessionID())
		_, known := scope.ObservationDomain()
		require.False(t, known)
		_, known = scope.Encapsulation()
		require.False(t, known)
	}
	next, err := prepareObservationSources(sources, "node", bytes.NewReader(bytes.Repeat([]byte{2}, 16)))
	require.NoError(t, err)
	require.NotEqual(t, scopes[0].CaptureEpoch(), next[0].CaptureEpoch())
	scopes, err = prepareObservationSources([]pcaptypes.PcapInterface{nil}, "", nil)
	require.NoError(t, err, "unconfigured capture keeps existing source validation behavior")
	require.Nil(t, scopes)
	_, err = prepareObservationSources(sources, "node", bytes.NewReader(nil))
	require.ErrorIs(t, err, io.EOF)
}

type observationRandomFailure struct{ err error }

func (r observationRandomFailure) Read([]byte) (int, error) { return 0, r.err }

func TestObservationSourceRandomFailureIsSafeAndRetainsCause(t *testing.T) {
	cause := errors.New("SECRET random provider detail")
	_, err := prepareObservationSources([]pcaptypes.PcapInterface{&mockPcapInterface{name: "source"}}, "node", observationRandomFailure{err: cause})
	require.ErrorIs(t, err, cause)
	require.NotContains(t, err.Error(), "SECRET")
}

func TestOriginalRecordScopeUsesOnlyOriginalBackendFacts(t *testing.T) {
	base, err := observationscope.New(observationscope.Facts{NodeID: "node", CaptureEpoch: "epoch", InterfaceName: "interface"})
	require.NoError(t, err)
	packet := createTestPacket().Packet
	for _, index := range []int{-1, 0, 37} {
		packet.Metadata().InterfaceIndex = index
		got := originalRecordScope(base, packet)
		value, known := got.InterfaceIndex()
		require.Equal(t, index > 0, known)
		if index > 0 {
			require.EqualValues(t, index, value)
		}
		require.Equal(t, observationscope.IPv4, got.IPVersion())
	}
	wide := uint64(^uint32(0)) + 1
	if uint64(^uint(0)>>1) >= wide {
		packet.Metadata().InterfaceIndex = int(wide)
		_, known := originalRecordScope(base, packet).InterfaceIndex()
		require.False(t, known)
	}
	fileBase, err := observationscope.New(observationscope.Facts{NodeID: "node", InputFile: "/actual/input.pcap"})
	require.NoError(t, err)
	packet.Metadata().InterfaceIndex = 37
	got := originalRecordScope(fileBase, packet)
	_, known := got.InterfaceIndex()
	require.False(t, known, "a file index cannot supply physical interface identity")
	_, known = got.FileInterfaceID()
	require.False(t, known, "generic libpcap supplied no file interface namespace contract")
	require.Equal(t, observationscope.IPv4, got.IPVersion())
	require.Equal(t, base, originalRecordScope(base, nil))
	require.False(t, originalRecordScope(observationscope.Scope{}, packet).Available())
	nonIP := gopacket.NewPacket([]byte{0}, layers.LinkTypeRaw, gopacket.Default)
	nonIP.Metadata().InterfaceIndex = 4
	got = originalRecordScope(base, nonIP)
	require.Equal(t, observationscope.UnknownIPVersion, got.IPVersion())
	index, known := got.InterfaceIndex()
	require.True(t, known)
	require.EqualValues(t, 4, index)
}

func TestOriginalRecordScopeDoesNotInferIPVersionFromDecoderChoice(t *testing.T) {
	base, err := observationscope.New(observationscope.Facts{NodeID: "node", CaptureEpoch: "epoch", InterfaceName: "source"})
	require.NoError(t, err)
	for _, tc := range []struct {
		name    string
		decoder gopacket.Decoder
		raw     []byte
	}{
		{name: "IPv4-label-with-version-six", decoder: layers.LayerTypeIPv4, raw: append([]byte{0x65, 0, 0, 20}, make([]byte, 16)...)},
		{name: "IPv6-label-with-version-four", decoder: layers.LayerTypeIPv6, raw: append([]byte{0x40}, make([]byte, 39)...)},
		{name: "truncated-IPv4-header", decoder: layers.LayerTypeIPv4, raw: []byte{0x45}},
		{name: "truncated-IPv6-header", decoder: layers.LayerTypeIPv6, raw: []byte{0x60}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packet := gopacket.NewPacket(tc.raw, tc.decoder, gopacket.Default)
			packet.Metadata().InterfaceIndex = 37
			got := originalRecordScope(base, packet)
			require.Equal(t, observationscope.UnknownIPVersion, got.IPVersion(), "a chosen decoder alone is not an observed version")
			index, known := got.InterfaceIndex()
			require.True(t, known)
			require.EqualValues(t, 37, index, "malformed network bytes do not erase a supplied physical fact")
		})
	}
}

func observationHandle(t *testing.T, frames [][]byte) *pcap.Handle {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "source.pcap"))
	require.NoError(t, err)
	w := pcapgo.NewWriter(f)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeRaw))
	for _, frame := range frames {
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), CaptureLength: len(frame), Length: len(frame)}, frame))
	}
	require.NoError(t, f.Close())
	handle, err := pcap.OpenOffline(f.Name())
	require.NoError(t, err)
	t.Cleanup(handle.Close)
	return handle
}

func observationVXLANOuterIPv6(t *testing.T) ([]byte, []byte) {
	t.Helper()
	_, inner := interfaceIdentityVXLAN(t)
	ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
	udp := &layers.UDP{SrcPort: 45000, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: 42}, gopacket.Payload(inner)))
	return b.Bytes(), inner
}

func TestCaptureObservationScopePrecedesObserverAndSurvivesTransform(t *testing.T) {
	outer, inner := observationVXLANOuterIPv6(t)
	frames := [][]byte{outer, inner[14:]}
	observerScopes := make(chan observationscope.Scope, 2)
	observerStamps := make(chan observationscope.Scope, 2)
	restore := SetPacketObserver(func(info *PacketInfo) {
		observerScopes <- info.ObservationScope
		observerStamps <- PacketObservationScope(info.Packet)
	})
	defer restore()
	var previousEpoch string
	for activation := 0; activation < 2; activation++ {
		buffer := NewPacketBuffer(t.Context(), 8)
		source := &observationSource{mockPcapInterface: &mockPcapInterface{name: "exact/source/name", handle: observationHandle(t, frames)}}
		var startup error
		InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{SourceNodeID: "node"})
		require.NoError(t, startup)
		buffer.CloseInputs()
		var output []PacketInfo
		for info := range buffer.Receive() {
			output = append(output, info)
		}
		buffer.Close()
		require.Len(t, output, 2)
		for i, info := range output {
			scope := info.ObservationScope
			require.Equal(t, scope, <-observerScopes)
			require.Equal(t, scope, <-observerStamps)
			require.Equal(t, scope, PacketObservationScope(info.Packet))
			require.Equal(t, "exact/source/name", scope.InterfaceName())
			require.Equal(t, "name", info.Interface, "display basename remains compatible")
			require.Equal(t, "node", scope.NodeID())
			require.NotEmpty(t, scope.CaptureEpoch())
			require.Equal(t, output[0].ObservationScope.CaptureEpoch(), scope.CaptureEpoch())
			_, known := scope.Encapsulation()
			require.False(t, known)
			require.IsType(t, &layers.IPv4{}, info.Packet.NetworkLayer())
			wantVersion := observationscope.IPv6
			if i == 1 {
				wantVersion = observationscope.IPv4
			}
			require.Equal(t, wantVersion, scope.IPVersion())
		}
		require.Equal(t, inner, output[0].Packet.Data())
		require.NotEqual(t, previousEpoch, output[0].ObservationScope.CaptureEpoch())
		previousEpoch = output[0].ObservationScope.CaptureEpoch()
	}
}

func TestCaptureObservationScopeOfflineAndUnconfigured(t *testing.T) {
	for _, configured := range []bool{false, true} {
		buffer := NewPacketBuffer(t.Context(), 8)
		path := "/actual/input.pcap"
		source := &offlineObservationSource{&observationSource{mockPcapInterface: &mockPcapInterface{name: path, handle: readinessHandle(t)}}}
		options := CaptureOptions{}
		if configured {
			options.SourceNodeID = "node"
		}
		var startup error
		InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, options)
		require.NoError(t, startup)
		buffer.CloseInputs()
		count := 0
		for info := range buffer.Receive() {
			count++
			scope := info.ObservationScope
			require.Equal(t, configured, scope.Available())
			require.Equal(t, scope, PacketObservationScope(info.Packet))
			if configured {
				require.Equal(t, path, scope.InputFile())
				require.Empty(t, scope.InterfaceName())
				_, known := scope.InterfaceIndex()
				require.False(t, known)
				_, known = scope.FileSectionID()
				require.False(t, known)
				_, known = scope.FileArgumentIndex()
				require.False(t, known)
				_, known = scope.FileInterfaceID()
				require.False(t, known)
			}
		}
		buffer.Close()
		require.Equal(t, 1, count)
	}
}

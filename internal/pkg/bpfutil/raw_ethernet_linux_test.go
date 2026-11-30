//go:build linux

package bpfutil

import (
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

func TestRawEthernetKernelVLANOffload(t *testing.T) {
	if os.Getenv("LIPPYCAT_TEST_KERNEL_CAPTURE_NETNS") != "1" {
		t.Skip("requires isolated network namespace with loopback up")
	}
	open := func(instructions []nativeInstruction) *pcap.Handle {
		h, err := pcap.OpenKernelCapture("lo", 32, false, 100*time.Millisecond, 65536)
		require.NoError(t, err)
		t.Cleanup(h.Close)
		require.NoError(t, h.ValidateKernelBPFInstructionFilter(instructions))
		require.NoError(t, h.SetKernelBPFInstructionFilter(instructions))
		require.NoError(t, h.StartKernelCapture())
		return h
	}
	const tag = 0x9123
	// Independently require both the actual kernel ancillary value and an
	// inner EtherType at raw offset 12. An inline-only tag cannot qualify.
	witness := open([]nativeInstruction{
		ancillary(bpf.ExtVLANTagPresent), {Code: bpfJEQK, Jt: 5},
		ancillary(bpf.ExtVLANTag), {Code: bpfJEQK, K: tag, Jf: 3},
		{Code: loadHalf, K: 12}, {Code: bpfJEQK, K: 0x88b5, Jf: 1},
		{Code: bpfRetK, K: 32}, {Code: bpfRetK},
	})
	native, err := (Predicate{Any: []string{"vlan 291 and ether proto 0x88b5", "ip"}}).CompileLive(func(s string) ([]nativeInstruction, error) {
		return pcap.CompileBPFFilter(layers.LinkTypeEthernet, 32, s)
	})
	require.NoError(t, err)
	wire, err := ForRawEthernetKernel(native)
	require.NoError(t, err)
	managed := open(wire)
	iface, err := net.InterfaceByName("lo")
	require.NoError(t, err)
	socket, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unix.Close(socket)) })
	send := func(outer, inner uint16) []byte {
		frame := make([]byte, 80)
		binary.BigEndian.PutUint16(frame[12:], outer)
		binary.BigEndian.PutUint16(frame[14:], tag)
		binary.BigEndian.PutUint16(frame[16:], inner)
		var protocol [2]byte
		binary.BigEndian.PutUint16(protocol[:], outer)
		require.NoError(t, unix.Sendto(socket, frame, 0, &unix.SockaddrLinklayer{Ifindex: iface.Index, Protocol: binary.NativeEndian.Uint16(protocol[:])}))
		return frame
	}
	send(0x8100, 0x0800) // stripped inner IP must not pass the original scalar IP test
	expected := send(0x88a8, 0x88b5)
	for _, h := range []*pcap.Handle{witness, managed} {
		data, ci, err := h.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, expected[:32], data)
		require.Equal(t, 80, ci.Length)
		require.Equal(t, 32, ci.CaptureLength)
	}
	_, _, err = managed.ReadPacketData()
	require.ErrorIs(t, err, pcap.NextErrorTimeoutExpired)
}

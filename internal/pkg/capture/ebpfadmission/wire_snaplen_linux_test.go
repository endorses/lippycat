package ebpfadmission

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

func TestKernelWirePredicateCapsMediaVerdict(t *testing.T) {
	backend := kernelCounterBackend(t)
	packet := fixture(t, "192.0.2.1", "192.0.2.2", 4000, 5000, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1})
	for _, limit := range []uint32{0, 7, 128} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			raw, err := bpf.Assemble([]bpf.Instruction{bpf.LoadConstant{Dst: bpf.RegA, Val: limit}, bpf.RetA{}})
			require.NoError(t, err)
			p, err := backend.NewWireProgram(0, 32, 1, raw)
			require.NoError(t, err)
			defer func() { require.NoError(t, p.Close()) }()
			legacy, err := backend.NewProgram(0, 32, 1, raw)
			require.NoError(t, err)
			defer func() { require.NoError(t, legacy.Close()) }()
			for _, mode := range []mediaadmission.KernelMode{mediaadmission.KernelOpen, mediaadmission.KernelEnforce} {
				require.NoError(t, backend.SetControl(t.Context(), 0, mediaadmission.Control{Mode: mode}))
				got, _, err := p.Test(testRunFrame(packet))
				require.NoError(t, err)
				want := min(uint32(32), limit)
				if mode == mediaadmission.KernelEnforce {
					want = 0
				}
				require.Equal(t, want, got)
				previous, _, err := legacy.Test(testRunFrame(packet))
				require.NoError(t, err)
				if want > 0 {
					require.EqualValues(t, 32, previous)
				} else {
					require.Zero(t, previous)
				}
			}
		})
	}
}

func TestKernelWirePredicateTrimsStrippedVLANBeforeCopy(t *testing.T) {
	backend := kernelCounterBackend(t)
	require.NoError(t, backend.SetControl(t.Context(), 0, mediaadmission.Control{Mode: mediaadmission.KernelOpen}))
	iface, err := net.InterfaceByName("lo")
	require.NoError(t, err)
	protocol := func(v uint16) uint16 {
		var a [2]byte
		binary.BigEndian.PutUint16(a[:], v)
		return binary.NativeEndian.Uint16(a[:])
	}
	frame := bytes.Repeat([]byte{0x42}, 128)
	binary.BigEndian.PutUint16(frame[12:], 0x8100)
	binary.BigEndian.PutUint16(frame[14:], 37)
	binary.BigEndian.PutUint16(frame[16:], 0x88b5)
	stripped := append(bytes.Clone(frame[:12]), frame[16:]...)
	for _, snap := range []int{15, 32} {
		t.Run(fmt.Sprint(snap), func(t *testing.T) {
			compiled, err := pcap.CompileBPFFilter(layers.LinkTypeEthernet, snap, "vlan 37 and ether proto 0x88b5")
			require.NoError(t, err)
			compiled, err = bpfutil.ForRawEthernetKernel(compiled)
			require.NoError(t, err)
			raw := make([]bpf.RawInstruction, len(compiled))
			for i, in := range compiled {
				raw[i] = bpf.RawInstruction{Op: in.Code, Jt: in.Jt, Jf: in.Jf, K: in.K}
			}
			p, err := backend.NewWireProgram(0, uint32(snap), 1, raw)
			require.NoError(t, err)
			defer func() { require.NoError(t, p.Close()) }()
			socket := func() int {
				fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, unix.Close(fd)) })
				return fd
			}
			rx, tx := socket(), socket()
			require.NoError(t, unix.SetsockoptInt(rx, unix.SOL_SOCKET, unix.SO_ATTACH_BPF, p.FD()))
			require.NoError(t, unix.SetsockoptInt(rx, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1))
			require.NoError(t, unix.Bind(rx, &unix.SockaddrLinklayer{Ifindex: iface.Index, Protocol: protocol(unix.ETH_P_ALL)}))
			timeout := unix.NsecToTimeval(time.Second.Nanoseconds())
			require.NoError(t, unix.SetsockoptTimeval(rx, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout))
			require.NoError(t, unix.Sendto(tx, frame, 0, &unix.SockaddrLinklayer{Ifindex: iface.Index, Protocol: protocol(0x8100)}))
			// A large receive buffer exposes exactly what the socket queued,
			// before any userspace projection can insert or truncate the tag.
			received := make([]byte, len(frame))
			n, _, err := unix.Recvfrom(rx, received, 0)
			require.NoError(t, err)
			require.Equal(t, stripped[:max(12, snap-4)], received[:n])
		})
	}
}

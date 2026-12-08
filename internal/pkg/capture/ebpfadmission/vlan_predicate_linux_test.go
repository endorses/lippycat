package ebpfadmission

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

func TestKernelAdmissionPredicateReadsStrippedVLANTag(t *testing.T) {
	backend := kernelCounterBackend(t)
	require.NoError(t, backend.SetControl(t.Context(), 0, mediaadmission.Control{Mode: mediaadmission.KernelOpen}))
	const tag, tpid, payloadType = 0x9123, 0x88a8, 0x88b5
	// Require the stripped view explicitly. An inline copy of the exact
	// same tagged frame has the wrong EtherType at offset 12.
	raw, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadExtension{Num: bpf.ExtVLANTagPresent},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 1, SkipFalse: 7},
		bpf.LoadExtension{Num: bpf.ExtVLANTag},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: tag, SkipFalse: 5},
		bpf.LoadExtension{Num: bpf.ExtVLANProto},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: tpid, SkipFalse: 3},
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: payloadType, SkipFalse: 1},
		bpf.RetConstant{Val: 64},
		bpf.RetConstant{},
	})
	require.NoError(t, err)
	program, err := backend.NewProgram(0, 64, 1, raw)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, program.Close()) })
	socket := func() int {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, unix.Close(fd)) })
		return fd
	}
	rx, tx := socket(), socket()
	loopback, err := net.InterfaceByName("lo")
	require.NoError(t, err)
	networkOrder := func(v uint16) uint16 {
		var n [2]byte
		binary.BigEndian.PutUint16(n[:], v)
		return binary.NativeEndian.Uint16(n[:])
	}
	require.NoError(t, unix.SetsockoptInt(rx, unix.SOL_SOCKET, unix.SO_ATTACH_BPF, program.FD()))
	require.NoError(t, unix.Bind(rx, &unix.SockaddrLinklayer{Ifindex: loopback.Index, Protocol: networkOrder(unix.ETH_P_ALL)}))
	receive := func(buf []byte) (int, error) {
		// Retry signal interruptions within a single receive window.
		deadline := time.Now().Add(250 * time.Millisecond)
		for {
			flags := 0
			if remaining := time.Until(deadline); remaining > 0 {
				timeout := unix.NsecToTimeval(remaining.Nanoseconds())
				require.NoError(t, unix.SetsockoptTimeval(rx, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout))
			} else {
				flags = unix.MSG_DONTWAIT
			}
			n, _, err := unix.Recvfrom(rx, buf, flags)
			if err != unix.EINTR || flags != 0 {
				return n, err
			}
		}
	}
	send := func(proto, tci uint16, marker byte) {
		frame := make([]byte, 64)
		binary.BigEndian.PutUint16(frame[12:], proto)
		binary.BigEndian.PutUint16(frame[14:], tci)
		binary.BigEndian.PutUint16(frame[16:], payloadType)
		frame[18] = marker
		require.NoError(t, unix.Sendto(tx, frame, 0, &unix.SockaddrLinklayer{Ifindex: loopback.Index, Protocol: networkOrder(proto)}))
	}
	send(0x8100, tag, 1)
	send(tpid, tag+1, 2)
	send(tpid, tag, 3)
	var received [64]byte
	n, err := receive(received[:])
	require.NoError(t, err)
	require.Equal(t, 60, n)
	require.EqualValues(t, payloadType, binary.BigEndian.Uint16(received[12:14]))
	require.EqualValues(t, 3, received[14])
	_, err = receive(received[:])
	require.ErrorIs(t, err, unix.EAGAIN)
}

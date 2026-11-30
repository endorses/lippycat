//go:build linux

package capture_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/afpacket"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Run with LIPPYCAT_TEST_KERNEL_VETH=1 and go test -exec 'unshare -Urn'.
// An independent, untruncated TPACKET ring witnesses each arrival, including
// the frames sent before the capture socket starts receiving.
func TestKernelCaptureEthernetEvidence(t *testing.T) {
	if os.Getenv("LIPPYCAT_TEST_KERNEL_VETH") != "1" {
		t.Skip("requires opt-in private network namespace")
	}
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	loopback, err := net.InterfaceByName("lo")
	require.NoError(t, err)
	require.Zero(t, loopback.Flags&net.FlagUp, "the fresh namespace has an inactive loopback")
	for _, iface := range interfaces {
		if iface.Name == "lo" {
			continue
		}
		// Linux can expose its down default IP-in-IP tunnel in a new namespace.
		require.Equal(t, "tunl0", iface.Name, "run in a fresh network namespace")
		require.Zero(t, iface.Flags&net.FlagUp)
		link, err := netlink.LinkByName(iface.Name)
		require.NoError(t, err)
		require.IsType(t, &netlink.Iptun{}, link)
	}

	attr := netlink.NewLinkAttrs()
	attr.Name = "lc-wire-rx"
	pair := &netlink.Veth{LinkAttrs: attr, PeerName: "lc-wire-tx"}
	require.NoError(t, netlink.LinkAdd(pair))
	t.Cleanup(func() { require.NoError(t, netlink.LinkDel(pair)) })
	peer, err := netlink.LinkByName(pair.PeerName)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(pair))
	require.NoError(t, netlink.LinkSetUp(peer))
	rx, err := net.InterfaceByName(attr.Name)
	require.NoError(t, err)
	tx, err := net.InterfaceByName(pair.PeerName)
	require.NoError(t, err)
	witness, err := afpacket.NewTPacket(afpacket.OptInterface(rx.Name), afpacket.TPacketVersion3, afpacket.OptBlockSize(16384), afpacket.OptNumBlocks(16), afpacket.OptBlockTimeout(time.Millisecond), afpacket.OptPollTimeout(time.Second))
	require.NoError(t, err)
	t.Cleanup(witness.Close)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unix.Close(fd)) })

	for _, snaplen := range []int{64, 15} {
		t.Run(fmt.Sprintf("snapshot-%d", snaplen), func(t *testing.T) {
			handle, err := pcap.OpenKernelCapture(rx.Name, snaplen, false, time.Second, 1<<16)
			require.NoError(t, err)
			t.Cleanup(handle.Close)
			send := func(marker byte, tpid, tci uint16) ([]byte, gopacket.CaptureInfo) {
				t.Helper()
				frame := bytes.Repeat([]byte{marker}, 144)
				copy(frame[:6], rx.HardwareAddr)
				copy(frame[6:12], tx.HardwareAddr)
				frame[9] = marker
				binary.BigEndian.PutUint16(frame[12:14], 0x88b5)
				if tpid != 0 {
					binary.BigEndian.PutUint16(frame[12:14], tpid)
					binary.BigEndian.PutUint16(frame[14:16], tci)
					binary.BigEndian.PutUint16(frame[16:18], 0x88b5)
				}
				require.NoError(t, unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: tx.Index}))
				for {
					got, ci, err := witness.ReadPacketData()
					require.NoError(t, err)
					if len(got) < 14 || !bytes.Equal(got[:12], frame[:12]) {
						continue
					}
					require.Equal(t, rx.Index, ci.InterfaceIndex)
					require.False(t, ci.Timestamp.IsZero())
					if tpid != 0 {
						require.Contains(t, ci.AncillaryData, afpacket.AncillaryVLAN{VLAN: int(tci & 0xfff)}, "exercise real kernel stripping")
						require.Equal(t, append(bytes.Clone(frame[:12]), frame[16:]...), got)
					} else {
						require.Equal(t, frame, got)
					}
					return frame, ci
				}
			}
			send(1, 0, 0)
			instructions, err := handle.CompileBPFFilter("ether dst " + rx.HardwareAddr.String())
			require.NoError(t, err)
			require.NoError(t, handle.SetKernelBPFInstructionFilter(instructions))
			send(2, 0x8100, 0xa025)
			require.NoError(t, handle.StartKernelCapture())
			// The final frame has a valid outer service tag and zero TCI.
			for i, tag := range []struct{ tpid, tci uint16 }{{}, {0x8100, 0xa025}, {0x88a8, 0}} {
				want, arrival := send(byte(i+3), tag.tpid, tag.tci)
				got, ci, err := handle.ReadPacketData()
				require.NoError(t, err)
				require.Equal(t, want[:snaplen], got, "only post-activation bytes can be queued")
				require.Equal(t, snaplen, ci.CaptureLength)
				require.Equal(t, len(want), ci.Length)
				require.Equal(t, arrival.InterfaceIndex, ci.InterfaceIndex)
				require.True(t, arrival.Timestamp.Equal(ci.Timestamp), "same packet timestamp: independent %v, capture %v", arrival.Timestamp, ci.Timestamp)
			}
		})
	}
}

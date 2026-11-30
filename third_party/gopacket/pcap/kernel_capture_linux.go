//go:build linux
// +build linux

package pcap

/*
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <sys/ioctl.h>

static int capture_hardware(int fd, int index) {
	struct ifreq req = {0};
	req.ifr_ifindex = index;
	if (ioctl(fd, SIOCGIFNAME, &req) < 0 || ioctl(fd, SIOCGIFHWADDR, &req) < 0)
		return -errno;
	return req.ifr_hwaddr.sa_family;
}
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"
)

// kernelCapture owns a protocol-zero AF_PACKET socket. The associated pcap_t
// is a dead compiler and has no descriptor capable of receiving traffic.
type kernelCapture struct {
	closing          uint32
	file             *os.File
	raw              syscall.RawConn
	index, hardware  int
	timeout          time.Duration
	mu               sync.Mutex
	active, attached bool
	readMu           sync.Mutex
	frame, control   []byte
	counts           Stats
	statsOverflow    bool
}

// OpenKernelCapture prepares a named raw Ethernet interface without registering
// a packet receiver. StartKernelCapture is the only operation enabling reception.
func OpenKernelCapture(name string, snaplen int, promisc bool, timeout time.Duration, bufferSize int) (_ *Handle, result error) {
	if snaplen <= 0 || snaplen > 1048576 || timeout <= 0 || bufferSize <= 0 {
		return nil, errors.New("pcap: invalid kernel capture settings")
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, ErrKernelCaptureUnsupported
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("pcap: open receive-disabled packet socket: %w", err)
	}
	file := os.NewFile(uintptr(fd), "kernel capture")
	defer func() {
		if result != nil {
			result = errors.Join(result, file.Close())
		}
	}()
	hardware := int(C.capture_hardware(C.int(fd), C.int(iface.Index)))
	if hardware != C.ARPHRD_ETHER && hardware != C.ARPHRD_LOOPBACK {
		return nil, ErrKernelCaptureUnsupported
	}
	// Binding with protocol zero retains the disabled state and pins the
	// device. A later rename cannot redirect policy to another interface.
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: iface.Index}); err != nil {
		return nil, err
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, bufferSize); err != nil {
		return nil, err
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1); err != nil {
		return nil, err
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1); err != nil {
		return nil, err
	}
	if hardware == C.ARPHRD_LOOPBACK {
		// Loopback presents two copies, like libpcap suppress the outgoing one.
		const packetIgnoreOutgoing = 23
		if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, packetIgnoreOutgoing, 1); err != nil {
			return nil, err
		}
	}
	if promisc {
		mreq := unix.PacketMreq{Ifindex: int32(iface.Index), Type: unix.PACKET_MR_PROMISC}
		if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq); err != nil {
			return nil, err
		}
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	if err := file.SetReadDeadline(time.Time{}); err != nil {
		return nil, err
	}
	handle, err := pcapOpenDead(layers.LinkTypeEthernet, snaplen)
	if err != nil {
		return nil, err
	}
	handle.device, handle.deviceIndex = name, iface.Index
	handle.nanoSecsFactor = 1
	metadataSize := unix.CmsgSpace(int(unsafe.Sizeof(unix.Timespec{}))) + unix.CmsgSpace(int(unsafe.Sizeof(unix.TpacketAuxdata{})))
	handle.kernel = &kernelCapture{
		file: file, raw: raw, index: iface.Index, hardware: hardware, timeout: timeout,
		frame: make([]byte, snaplen), control: make([]byte, metadataSize),
	}
	return handle, nil
}

func (k *kernelCapture) socket(action func(int) error) error {
	var result error
	err := k.raw.Control(func(fd uintptr) { result = action(int(fd)) })
	return errors.Join(result, err)
}

func attachKernelFilter(fd int, instructions []BPFInstruction) error {
	if len(instructions) == 0 || len(instructions) > 4096 {
		return errors.New("pcap: invalid kernel capture instruction count")
	}
	program := make([]unix.SockFilter, len(instructions))
	for i, ins := range instructions {
		program[i] = unix.SockFilter{Code: ins.Code, Jt: ins.Jt, Jf: ins.Jf, K: ins.K}
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(program)), Filter: &program[0]})
}

// ValidateKernelBPFInstructionFilter uses the kernel verifier on a separate,
// receive-disabled socket of the same family, type and framing.
func (p *Handle) ValidateKernelBPFInstructionFilter(instructions []BPFInstruction) (result error) {
	if p.kernel == nil {
		return errors.New("pcap: exact kernel admission requires a receive-disabled capture backend")
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, unix.Close(fd)) }()
	return attachKernelFilter(fd, instructions)
}

// SetKernelBPFInstructionFilter installs on the actual socket before activation.
func (p *Handle) SetKernelBPFInstructionFilter(instructions []BPFInstruction) error {
	if p.kernel == nil {
		return errors.New("pcap: exact kernel admission requires a receive-disabled capture backend")
	}
	return p.kernel.attach(func(fd int) error { return attachKernelFilter(fd, instructions) })
}

func (k *kernelCapture) attach(action func(int) error) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.active {
		return errors.New("pcap: capture is already receiving")
	}
	if err := k.socket(action); err != nil {
		return err
	}
	k.attached = true
	return nil
}

// StartKernelCapture registers ETH_P_ALL only after successful kernel installation.
func (p *Handle) StartKernelCapture() error {
	k := p.kernel
	if k == nil {
		return errors.New("pcap: missing receive-disabled capture backend")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.active {
		return nil
	}
	if !k.attached {
		return errors.New("pcap: kernel capture has no filter")
	}
	if err := k.socket(func(fd int) error {
		if int(C.capture_hardware(C.int(fd), C.int(k.index))) != k.hardware {
			return errors.New("pcap: capture framing changed before activation")
		}
		return unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: k.index, Protocol: uint16(C.htons(unix.ETH_P_ALL))})
	}); err != nil {
		return err
	}
	k.active = true
	return nil
}

func (k *kernelCapture) close() {
	atomic.StoreUint32(&k.closing, 1)
	// Handle.Close owns teardown and has no error return.
	_ = k.file.Close()
}

var errKernelStatsOverflow = errors.New("pcap: cumulative kernel capture statistics exceed the supported integer range")

// PACKET_STATISTICS resets both counters on read. Publish a complete snapshot
// or retain overflow for this handle so a subsequent read cannot undercount.
func (k *kernelCapture) addStats(s *unix.TpacketStats) error {
	max := uint64(^uint(0) >> 1)
	if k.statsOverflow || uint64(s.Packets) > max-uint64(k.counts.PacketsReceived) || uint64(s.Drops) > max-uint64(k.counts.PacketsDropped) {
		k.statsOverflow = true
		return errKernelStatsOverflow
	}
	k.counts.PacketsReceived += int(s.Packets)
	k.counts.PacketsDropped += int(s.Drops)
	return nil
}
func (k *kernelCapture) stats() (*Stats, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.statsOverflow {
		return nil, errKernelStatsOverflow
	}
	err := k.socket(func(fd int) error {
		s, err := unix.GetsockoptTpacketStats(fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
		if err != nil {
			return err
		}
		return k.addStats(s)
	})
	if err != nil {
		return nil, err
	}
	s := k.counts
	return &s, nil
}

// RawConn exposes the poller's private closed-file error instead of os.ErrClosed.
// Compare it to the same descriptor's closed sentinel, without replacing other
// read failures merely because Close raced with their delivery.
func (k *kernelCapture) readError(err error) error {
	if err == nil || atomic.LoadUint32(&k.closing) == 0 {
		return err
	}
	if errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) || errors.Is(err, unix.EBADF) {
		return io.EOF
	}
	closed := k.raw.Control(func(uintptr) {})
	if closed != nil && errors.Is(err, closed) {
		return io.EOF
	}
	return err
}

func (k *kernelCapture) read() ([]byte, gopacket.CaptureInfo, error) {
	k.readMu.Lock()
	defer k.readMu.Unlock()
	var ci gopacket.CaptureInfo
	if err := k.file.SetReadDeadline(time.Now().Add(k.timeout)); err != nil {
		return nil, ci, k.readError(err)
	}
	var n, oobn, flags int
	var recvErr error
	err := k.raw.Read(func(fd uintptr) bool {
		n, oobn, flags, _, recvErr = unix.Recvmsg(int(fd), k.frame, k.control, 0)
		return recvErr != unix.EAGAIN && recvErr != unix.EWOULDBLOCK
	})
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return nil, ci, NextErrorTimeoutExpired
	}
	if err != nil && (recvErr == unix.EAGAIN || recvErr == unix.EWOULDBLOCK) {
		recvErr = nil
	} // Last retry before the poller woke.
	if err != nil || recvErr != nil {
		return nil, ci, errors.Join(k.readError(err), k.readError(recvErr))
	}
	if flags&unix.MSG_CTRUNC != 0 {
		return nil, ci, errors.New("pcap: truncated packet metadata")
	}
	msgs, err := unix.ParseSocketControlMessage(k.control[:oobn])
	if err != nil {
		return nil, ci, err
	}
	var aux *unix.TpacketAuxdata
	for _, msg := range msgs {
		if msg.Header.Level == unix.SOL_SOCKET && msg.Header.Type == unix.SO_TIMESTAMPNS && len(msg.Data) >= int(unsafe.Sizeof(unix.Timespec{})) {
			ts := *(*unix.Timespec)(unsafe.Pointer(&msg.Data[0]))
			ci.Timestamp = time.Unix(int64(ts.Sec), int64(ts.Nsec))
		}
		if msg.Header.Level == unix.SOL_PACKET && msg.Header.Type == unix.PACKET_AUXDATA && len(msg.Data) >= int(unsafe.Sizeof(unix.TpacketAuxdata{})) {
			aux = (*unix.TpacketAuxdata)(unsafe.Pointer(&msg.Data[0]))
		}
	}
	if ci.Timestamp.IsZero() || aux == nil || int(aux.Len) < n {
		return nil, ci, errors.New("pcap: missing packet metadata")
	}
	ci.InterfaceIndex = k.index
	data, wireLength, err := projectEthernet(k.frame[:n], len(k.frame), aux)
	if err != nil {
		return nil, ci, err
	}
	ci.Length = wireLength
	ci.CaptureLength = len(data)
	return data, ci, nil
}

// Linux supplies stripped VLAN fields in host byte order. Rebuild the same
// Ethernet bytes used by the kernel policy, including cuts within the tag.
func projectEthernet(raw []byte, snaplen int, aux *unix.TpacketAuxdata) ([]byte, int, error) {
	const vlanValid = 1 << 4
	const tpidValid = 1 << 6
	wire := int(aux.Len)
	if aux.Status&vlanValid == 0 && aux.Vlan_tci == 0 {
		return append([]byte(nil), raw...), wire, nil
	}
	if wire < 12 {
		return nil, 0, errors.New("pcap: invalid VLAN metadata")
	}
	wire += 4
	if len(raw) < 12 {
		return append([]byte(nil), raw...), wire, nil
	}
	n := len(raw) + 4
	if n > snaplen {
		n = snaplen
	}
	data := make([]byte, n)
	copy(data, raw[:12])
	var tag [4]byte
	tpid := uint16(0x8100)
	if aux.Status&tpidValid != 0 {
		tpid = aux.Vlan_tpid
	}
	binary.BigEndian.PutUint16(tag[:2], tpid)
	binary.BigEndian.PutUint16(tag[2:], aux.Vlan_tci)
	copy(data[12:], tag[:])
	if n > 16 {
		copy(data[16:], raw[12:])
	}
	return data, wire, nil
}

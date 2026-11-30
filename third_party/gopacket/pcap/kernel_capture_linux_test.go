//go:build linux
// +build linux

package pcap

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestProjectEthernetStrippedVLAN(t *testing.T) {
	raw := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 8, 0, 1, 2, 3}
	full := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x88, 0xa8, 0, 0, 8, 0, 1, 2, 3}
	aux := unix.TpacketAuxdata{Len: uint32(len(raw)), Status: 1<<4 | 1<<6, Vlan_tpid: 0x88a8}
	for snap := 1; snap <= len(full); snap++ {
		n := snap
		if n > len(raw) {
			n = len(raw)
		}
		got, wire, err := projectEthernet(raw[:n], snap, &aux)
		if err != nil || !bytes.Equal(got, full[:snap]) || wire != len(full) {
			t.Fatalf("snapshot %d: got %x wire %d err %v", snap, got, wire, err)
		}
	}
	aux.Status = 1 << 4
	aux.Vlan_tci = 123
	got, _, err := projectEthernet(raw, 64, &aux)
	if err != nil || !bytes.Equal(got[12:16], []byte{0x81, 0, 0, 123}) {
		t.Fatalf("default VLAN TPID: %x %v", got, err)
	}
}

func TestKernelCaptureDisabledUntilBound(t *testing.T) {
	if os.Getenv("LIPPYCAT_TEST_KERNEL_CAPTURE_NETNS") != "1" {
		t.Skip("requires isolated Linux network namespace with loopback up")
	}
	const snaplen = 48
	handle, err := OpenKernelCapture("lo", snaplen, false, 40*time.Millisecond, 65536)
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close()
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	allowed, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer allowed.Close()
	denied, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer denied.Close()
	send := func(to net.Addr, b byte) {
		t.Helper()
		payload := bytes.Repeat([]byte{b}, 150)
		if _, err := denied.WriteTo(payload, to); err != nil {
			t.Fatal(err)
		}
	}
	noData := func() {
		t.Helper()
		if _, _, err := handle.ReadPacketData(); err != NextErrorTimeoutExpired {
			t.Fatalf("unexpected packet or receive error: %v", err)
		}
	}
	if handle.IsOffline() || !handle.IsKernelCapture() {
		t.Fatal("incorrect capture provenance")
	}
	if err := handle.StartKernelCapture(); err == nil {
		t.Fatal("bind before filter installation succeeded")
	}
	send(allowed.LocalAddr(), 1)
	noData()
	program, err := handle.CompileBPFFilter("udp dst port " + strconv.Itoa(allowed.LocalAddr().(*net.UDPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	if err := handle.ValidateKernelBPFInstructionFilter(program); err != nil {
		t.Fatal(err)
	}
	if err := handle.ValidateKernelBPFInstructionFilter([]BPFInstruction{{Code: 0xffff}}); err == nil {
		t.Fatal("verifier accepted invalid BPF")
	}
	if err := handle.SetKernelBPFInstructionFilter(program); err != nil {
		t.Fatal(err)
	}
	send(allowed.LocalAddr(), 2)
	noData()
	if err := handle.StartKernelCapture(); err != nil {
		t.Fatal(err)
	}
	if err := handle.SetBPFFilter(""); err == nil {
		t.Fatal("userspace filter takeover succeeded")
	}
	send(denied.LocalAddr(), 3)
	send(allowed.LocalAddr(), 4)
	data, ci, err := handle.ReadPacketData()
	if err != nil || len(data) != snaplen || ci.CaptureLength != snaplen || ci.Length != 192 || ci.Timestamp.IsZero() || data[len(data)-1] != 4 {
		t.Fatalf("data %x, info %+v, error %v", data, ci, err)
	}
	noData()
}

func TestKernelCaptureMaximumSnaplen(t *testing.T) {
	if os.Getenv("LIPPYCAT_TEST_KERNEL_CAPTURE_NETNS") != "1" {
		t.Skip("requires isolated Linux network namespace")
	}
	const max = 1048576
	h, err := OpenKernelCapture("lo", max, false, time.Millisecond, 65536)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.SnapLen() != max {
		t.Fatalf("effective snaplen %d", h.SnapLen())
	}
	ins, err := h.CompileBPFFilter("")
	if err != nil || len(ins) != 1 || ins[0].Code != 6 || ins[0].K != max {
		t.Fatalf("accept program %+v err %v", ins, err)
	}
}

func TestKernelCaptureCloseInterruptsPendingRead(t *testing.T) {
	if os.Getenv("LIPPYCAT_TEST_KERNEL_CAPTURE_NETNS") != "1" {
		t.Skip("requires isolated loopback namespace")
	}
	h, err := OpenKernelCapture("lo", 128, false, time.Hour, 65536)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	result := make(chan error, 1)
	go func() { _, _, err := h.ReadPacketData(); result <- err }()
	until := time.Now().Add(2 * time.Second)
	for h.kernel.readMu.TryLock() {
		h.kernel.readMu.Unlock()
		if time.Now().After(until) {
			t.Fatal("reader did not start")
		}
		runtime.Gosched()
	}
	h.Close()
	select {
	case err := <-result:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("interrupted read returned %T %v (closed=%v, netclosed=%v)", err, err, errors.Is(err, os.ErrClosed), errors.Is(err, net.ErrClosed))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("closed socket reader did not exit")
	}
}

func TestKernelCaptureStatsOverflowIsStickyAndAtomic(t *testing.T) {
	max := int(^uint(0) >> 1)
	for _, delta := range []unix.TpacketStats{{Packets: 1}, {Drops: 1}} {
		k := kernelCapture{counts: Stats{PacketsReceived: max - 1, PacketsDropped: max - 1}}
		if err := k.addStats(&unix.TpacketStats{Packets: 1, Drops: 1}); err != nil {
			t.Fatal(err)
		}
		if err := k.addStats(&delta); !errors.Is(err, errKernelStatsOverflow) {
			t.Fatalf("overflow error %v", err)
		}
		if k.counts.PacketsReceived != max || k.counts.PacketsDropped != max {
			t.Fatalf("partial or wrapped update %+v", k.counts)
		}
		if s, err := k.stats(); s != nil || !errors.Is(err, errKernelStatsOverflow) {
			t.Fatalf("post-overflow stats %+v error %v", s, err)
		}
	}
}

//go:build !linux
// +build !linux

package pcap

import (
	"time"

	"github.com/google/gopacket"
)

type kernelCapture struct{}

func OpenKernelCapture(string, int, bool, time.Duration, int) (*Handle, error) {
	return nil, ErrKernelCaptureUnsupported
}
func (*Handle) ValidateKernelBPFInstructionFilter([]BPFInstruction) error {
	return ErrKernelCaptureUnsupported
}
func (*Handle) SetKernelBPFInstructionFilter([]BPFInstruction) error {
	return ErrKernelCaptureUnsupported
}
func (*Handle) StartKernelCapture() error     { return ErrKernelCaptureUnsupported }
func (*kernelCapture) close()                 {}
func (*kernelCapture) stats() (*Stats, error) { return nil, ErrKernelCaptureUnsupported }
func (*kernelCapture) read() ([]byte, gopacket.CaptureInfo, error) {
	return nil, gopacket.CaptureInfo{}, ErrKernelCaptureUnsupported
}

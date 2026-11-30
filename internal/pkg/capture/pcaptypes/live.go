package pcaptypes

import (
	"errors"
	"math"
	"time"

	"github.com/google/gopacket/pcap"
	"github.com/spf13/viper"
)

// DefaultPcapBufferSize is the default kernel buffer size for packet capture.
// 16MB is suitable for high-traffic interfaces like bridges.
// The default libpcap value (~2MB) causes kernel drops on busy interfaces.
const DefaultPcapBufferSize = 16 * 1024 * 1024 // 16MB

type liveInterface struct {
	Device            string
	handle            *pcap.Handle
	socketAdmission   bool
	snaplen           int
	promiscuous       *bool
	readTimeoutMS     *int
	kernelBufferBytes *int
}

// ResolveKernelBufferBytes checks the libpcap byte range and resolves the
// existing nonpositive sentinel to the default configured receive buffer.
func ResolveKernelBufferBytes(requested int) (int, error) {
	if requested > math.MaxInt32 {
		return 0, errors.New("pcap_buffer_size exceeds the libpcap signed 32-bit byte range")
	}
	if requested <= 0 {
		return DefaultPcapBufferSize, nil
	}
	return requested, nil
}

func (iface *liveInterface) ConfigureKernelBuffer(requested int) error {
	size, err := ResolveKernelBufferBytes(requested)
	if err != nil {
		return err
	}
	iface.kernelBufferBytes = &size
	return nil
}

func (iface *liveInterface) kernelBufferSize() int {
	if iface.kernelBufferBytes != nil {
		return *iface.kernelBufferBytes
	}
	if size := viper.GetInt("pcap_buffer_size"); size > 0 {
		return size
	}
	return DefaultPcapBufferSize
}

// ConfigureReadTimeout owns a checked millisecond request for the next activation.
func (iface *liveInterface) ConfigureReadTimeout(milliseconds int) error {
	if _, err := ResolveReadTimeout(milliseconds); err != nil {
		return err
	}
	iface.readTimeoutMS = &milliseconds
	return nil
}

func (iface *liveInterface) readTimeout() (time.Duration, error) {
	if iface.readTimeoutMS != nil {
		return ResolveReadTimeout(*iface.readTimeoutMS)
	}
	// Existing shared callers retain their nonpositive default sentinel.
	milliseconds := viper.GetInt("pcap_timeout_ms")
	if milliseconds <= 0 {
		milliseconds = DefaultPcapReadTimeoutMS
	}
	return ResolveReadTimeout(milliseconds)
}

// ConfigurePromiscuous selects an explicit mode for the next activation.
// The value is owned by the interface; false does not fall back to global state.
func (iface *liveInterface) ConfigurePromiscuous(value bool) error {
	iface.promiscuous = &value
	return nil
}

func (iface *liveInterface) promiscuousMode() bool {
	if iface.promiscuous != nil {
		return *iface.promiscuous
	}
	return viper.GetViper().GetBool("promiscuous")
}

// SetKernelHandle opens a backend that cannot receive until its policy is installed.
func (iface *liveInterface) SetKernelHandle() error { return iface.open(true) }

// ConfigureSocketAdmission selects a drainable live ring and host timestamps.
// It is called before handle activation only for explicitly enabled admission.
func (iface *liveInterface) ConfigureSocketAdmission() error {
	iface.socketAdmission = true
	return nil
}

// ConfigureSnaplen selects the capture byte limit for the next activation.
func (iface *liveInterface) ConfigureSnaplen(value int) error {
	if err := ValidateSnaplen(value); err != nil {
		return err
	}
	iface.snaplen = value
	return nil
}

func (iface *liveInterface) SetHandle() error { return iface.open(false) }

func (iface *liveInterface) open(kernel bool) error {
	timeout, err := iface.readTimeout()
	if err != nil {
		return err
	}
	// Close existing handle if it exists to prevent leaks
	if iface.handle != nil {
		iface.handle.Close()
		iface.handle = nil
	}

	promiscuous := iface.promiscuousMode()
	snapshotLen := iface.snaplen
	if snapshotLen == 0 {
		snapshotLen = DefaultLiveSnapshotLen
	}
	if err := ValidateSnaplen(snapshotLen); err != nil {
		return err
	}

	bufferSize := iface.kernelBufferSize()

	if kernel {
		iface.handle, err = pcap.OpenKernelCapture(iface.Device, snapshotLen, promiscuous, timeout, bufferSize)
		return err
	}

	// Use inactive handle to set buffer size before activation
	inactive, err := pcap.NewInactiveHandle(iface.Device)
	if err != nil {
		return err
	}
	defer inactive.CleanUp()

	if err := inactive.SetSnapLen(snapshotLen); err != nil {
		return err
	}
	if err := inactive.SetPromisc(promiscuous); err != nil {
		return err
	}
	if err := inactive.SetTimeout(timeout); err != nil {
		return err
	}
	if err := inactive.SetBufferSize(bufferSize); err != nil {
		return err
	}

	if iface.socketAdmission {
		if err := inactive.SetImmediateMode(true); err != nil {
			return err
		}
		host, err := pcap.TimestampSourceFromString("host")
		if err != nil {
			return err
		}
		if err := inactive.SetTimestampSource(host); err != nil {
			return err
		}
	}

	handle, err := inactive.Activate()
	if err != nil {
		return err
	}

	if handle.SnapLen() != snapshotLen {
		effective := handle.SnapLen()
		handle.Close()
		return &SnaplenMismatchError{Requested: snapshotLen, Effective: effective}
	}
	iface.handle = handle
	return nil
}

func (iface liveInterface) Handle() (*pcap.Handle, error) {
	var err error
	if iface.handle == nil {
		err = errors.New("interface has no handle")
	}
	return iface.handle, err
}

func (iface liveInterface) Name() string {
	return iface.Device
}

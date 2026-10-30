package pcaptypes

import (
	"errors"
	"time"

	"github.com/google/gopacket/pcap"
	"github.com/spf13/viper"
)

// DefaultPcapBufferSize is the default kernel buffer size for packet capture.
// 16MB is suitable for high-traffic interfaces like bridges.
// The default libpcap value (~2MB) causes kernel drops on busy interfaces.
const DefaultPcapBufferSize = 16 * 1024 * 1024 // 16MB

type liveInterface struct {
	Device          string
	handle          *pcap.Handle
	socketAdmission bool
	snaplen         int
	promiscuous     *bool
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

func (iface *liveInterface) SetHandle() error {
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

	// Use configurable timeout to allow graceful shutdown and prevent orphaned goroutines
	// BlockForever causes capture goroutines to hang when context is cancelled
	// Default 200ms is responsive enough for shutdown while being infrequent enough to avoid choppiness
	// Configure via pcap_timeout_ms in config file or LIPPYCAT_PCAP_TIMEOUT_MS env var
	timeoutMs := viper.GetInt("pcap_timeout_ms")
	if timeoutMs <= 0 {
		timeoutMs = 200 // Default 200ms
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond

	// Configurable kernel buffer size for high-traffic interfaces
	// Default 16MB prevents kernel drops on busy interfaces like bridges
	// Configure via pcap_buffer_size in config file or LIPPYCAT_PCAP_BUFFER_SIZE env var
	bufferSize := viper.GetInt("pcap_buffer_size")
	if bufferSize <= 0 {
		bufferSize = DefaultPcapBufferSize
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

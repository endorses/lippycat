package pcaptypes

import (
	"errors"
	"os"

	"github.com/google/gopacket/pcap"
)

type offlineInterface struct {
	file   *os.File
	path   string
	handle *pcap.Handle
}

// SetCaptureFileHandle opens only file data for callers requiring proven source provenance.
func (iface *offlineInterface) SetCaptureFileHandle() error { return iface.SetHandle() }

func (iface *offlineInterface) SetHandle() error {
	handle, err := pcap.OpenOffline(iface.Name())
	iface.handle = handle
	return err
}

func (iface offlineInterface) Handle() (*pcap.Handle, error) {
	var err error
	if iface.handle == nil {
		err = errors.New("interface has no handle")
	}
	return iface.handle, err
}

func (iface offlineInterface) Name() string {
	if iface.path != "" {
		return iface.path
	}
	if iface.file != nil {
		return iface.file.Name()
	}
	return "offline"
}

func (iface offlineInterface) IsOffline() bool { return true }

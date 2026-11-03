package pcaptypes

import (
	"os"

	"github.com/google/gopacket/pcap"
)

type PcapInterface interface {
	SetHandle() error
	Handle() (*pcap.Handle, error)
	Name() string
}

func CreateLiveInterface(device string) PcapInterface {
	var result PcapInterface
	iface := liveInterface{Device: device}
	result = PcapInterface(&iface)
	return result
}

func CreateOfflineInterface(f *os.File) PcapInterface {
	var result PcapInterface
	iface := offlineInterface{file: f}
	result = PcapInterface(&iface)
	return result
}

// CreateOfflinePathInterface describes an input without opening a file or handle.
// The finite offline reader owns the actual open/close lifetime.
func CreateOfflinePathInterface(path string) PcapInterface {
	return &offlineInterface{path: path}
}

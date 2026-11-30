//go:build hunter || all

package capture

import (
	"errors"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type startupTestInterface struct {
	path    string
	handle  *pcap.Handle
	entered chan struct{}
	opened  chan struct{}
	release chan struct{}
	failure error
}

func (i *startupTestInterface) Name() string                  { return "startup-test" }
func (i *startupTestInterface) Handle() (*pcap.Handle, error) { return i.handle, nil }
func (i *startupTestInterface) IsOffline() bool               { return true }
func (f *startupTestInterface) SetCaptureFileHandle() error   { return f.SetHandle() }

func (i *startupTestInterface) SetHandle() error {
	if i.entered != nil {
		close(i.entered)
	}
	if i.release != nil {
		<-i.release
	}
	if i.failure != nil {
		return i.failure
	}
	var err error
	i.handle, err = pcap.OpenOffline(i.path)
	if i.opened != nil {
		close(i.opened)
	}
	return err
}

func startupCapturePath(t *testing.T, packets int) string {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "startup-*.pcap")
	require.NoError(t, err)
	writer := pcapgo.NewWriter(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	frame := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(frame, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: []byte{0, 0, 0, 0, 0, 1}, DstMAC: []byte{0, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}},
		&layers.UDP{SrcPort: 1234, DstPort: 4321}, gopacket.Payload("startup")))
	for range packets {
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(frame.Bytes()), Length: len(frame.Bytes())}, frame.Bytes()))
	}
	require.NoError(t, file.Close())
	return file.Name()
}

func TestOrdinaryStartWaitsForEverySourceAndRollsBack(t *testing.T) {
	peer := &startupTestInterface{path: startupCapturePath(t, 1), opened: make(chan struct{})}
	pending := &startupTestInterface{entered: make(chan struct{}), release: make(chan struct{}), failure: os.ErrPermission}
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(pending.release) }) })
	manager := New(Config{BufferSize: 8, BaseFilter: "udp", CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{peer, pending}
	}}, t.Context())
	t.Cleanup(manager.Stop)
	result := make(chan error, 1)
	go func() { result <- manager.Start(nil) }()
	<-pending.entered
	<-peer.opened
	select {
	case err := <-result:
		t.Fatalf("ordinary capture reported startup before every source completed: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	release.Do(func() { close(pending.release) })
	err := <-result
	require.ErrorContains(t, err, "initialize packet capture")
	require.ErrorIs(t, err, os.ErrPermission)
	require.Contains(t, err.Error(), "startup-test")
	require.False(t, manager.CaptureActive())
	require.ErrorIs(t, peer.handle.SetBPFFilter("udp"), io.EOF, "a prepared peer must close before startup returns")
	select {
	case packet := <-manager.packetBuffer.Receive():
		t.Fatalf("failed ordinary startup admitted a packet: %s", packet.Interface)
	default:
	}
}

func TestOrdinaryStartReturnsSourceAndFilterFailures(t *testing.T) {
	for _, test := range []struct {
		name, filter string
		failure      error
		empty        bool
	}{
		{name: "empty", empty: true},
		{name: "open-failure", failure: errors.New("backend failed")},
		{name: "filter-failure", filter: "SECRET invalid ("},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager := New(Config{BufferSize: 8, BaseFilter: test.filter, CaptureInterfaces: func() []pcaptypes.PcapInterface {
				if test.empty {
					return nil
				}
				return []pcaptypes.PcapInterface{&startupTestInterface{path: startupCapturePath(t, 1), failure: test.failure}}
			}}, t.Context())
			t.Cleanup(manager.Stop)
			err := manager.Start(nil)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "SECRET")
			require.False(t, manager.CaptureActive())
			if test.filter != "" {
				require.Nil(t, manager.captureDone, "invalid syntax must fail before launching a generation")
				require.Nil(t, manager.packetBuffer)
			} else {
				select {
				case <-manager.captureDone:
				default:
					t.Fatal("failed startup returned with capture still running")
				}
			}
		})
	}
}

func TestOrdinaryStartReportsSuccessAfterFilterInstallation(t *testing.T) {
	manager := New(Config{BufferSize: 8, BaseFilter: "tcp", CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&startupTestInterface{path: startupCapturePath(t, 1)}}
	}}, t.Context())
	t.Cleanup(manager.Stop)
	require.NoError(t, manager.Start(nil))
	<-manager.captureDone
	require.False(t, manager.packetBuffer.IsClosed(), "manager owns its persistent buffer across capture generations")
	select {
	case packet := <-manager.packetBuffer.Receive():
		t.Fatalf("success admitted a packet excluded by the configured BPF: %s", packet.Interface)
	default:
	}
}

var _ pcaptypes.PcapInterface = (*startupTestInterface)(nil)

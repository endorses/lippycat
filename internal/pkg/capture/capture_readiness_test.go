package capture

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
)

func readinessHandle(t *testing.T) *pcap.Handle {
	t.Helper()
	f := createTestPcapFile(t, 1)
	path := f.Name()
	require.NoError(t, f.Close())
	t.Cleanup(func() { require.NoError(t, os.Remove(path)) })
	handle, err := pcap.OpenOffline(path)
	require.NoError(t, err)
	t.Cleanup(handle.Close)
	return handle
}

func TestCaptureReadinessGatesAllInterfacesAndClosesFailedGeneration(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	buffer := NewPacketBuffer(ctx, 8)
	defer buffer.Close()
	handle := readinessHandle(t)
	pending := &pendingCaptureInterface{entered: make(chan struct{}), release: make(chan struct{})}
	ready := make(chan error, 1)
	done := make(chan struct{})
	var calls atomic.Int32
	go func() {
		defer close(done)
		InitWithBufferReady(ctx, []pcaptypes.PcapInterface{&mockPcapInterface{name: "ready", handle: handle}, pending}, "udp", buffer, func(_ []layers.LinkType, err error) {
			calls.Add(1)
			ready <- err
		})
	}()
	<-pending.entered
	select {
	case err := <-ready:
		t.Fatalf("premature readiness: %v", err)
	case packet := <-buffer.Receive():
		t.Fatalf("partial interface generation captured a packet: %s", packet.Interface)
	case <-time.After(30 * time.Millisecond):
	}
	close(pending.release)
	require.Error(t, <-ready)
	<-done
	require.EqualValues(t, 1, calls.Load())
	_, _, err := handle.ReadPacketData()
	require.ErrorIs(t, err, io.EOF, "successful peer handle must close when any interface fails")
	require.False(t, buffer.IsClosed(), "the external owner retains buffer ownership")
}

func TestCaptureReadinessRejectsFilterAndReportsActualLinkType(t *testing.T) {
	for _, valid := range []bool{false, true} {
		t.Run(map[bool]string{false: "invalid", true: "valid"}[valid], func(t *testing.T) {
			buffer := NewPacketBuffer(t.Context(), 8)
			defer buffer.Close()
			handle := readinessHandle(t)
			filter := "udp and SECRET_INVALID_SELECTOR ("
			if valid {
				filter = "udp"
			}
			called := 0
			InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{&mockPcapInterface{name: "offline-test", handle: handle}}, filter, buffer, func(links []layers.LinkType, err error) {
				called++
				if valid {
					require.NoError(t, err)
					require.Equal(t, []layers.LinkType{layers.LinkTypeEthernet}, links)
				} else {
					require.Error(t, err)
					require.NotContains(t, err.Error(), "SECRET")
					require.Empty(t, links)
				}
			})
			require.Equal(t, 1, called)
		})
	}
}

func TestCaptureReadinessRejectsEmptyNilAndFailedInterfaces(t *testing.T) {
	for _, ifaces := range [][]pcaptypes.PcapInterface{nil, {nil}, {&mockPcapInterface{name: "synthetic", setError: errors.New("SECRET")}}} {
		buffer := NewPacketBuffer(t.Context(), 1)
		calls := 0
		InitWithBufferReady(t.Context(), ifaces, "", buffer, func(_ []layers.LinkType, err error) {
			calls++
			require.Error(t, err)
			require.NotContains(t, err.Error(), "SECRET")
		})
		require.Equal(t, 1, calls)
		buffer.Close()
	}
}

func TestCaptureReadinessClosesPartialHandleOnSetupError(t *testing.T) {
	buffer := NewPacketBuffer(t.Context(), 1)
	defer buffer.Close()
	handle := readinessHandle(t)
	iface := &mockPcapInterface{name: "partial", handle: handle, setError: errors.New("setup failed")}
	InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{iface}, "udp", buffer, func(_ []layers.LinkType, err error) { require.Error(t, err) })
	_, _, err := handle.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}

func TestCaptureSkipsHandleMetadataAfterCancellation(t *testing.T) {
	for _, prepared := range []bool{false, true} {
		t.Run(map[bool]string{false: "unprepared", true: "prepared"}[prepared], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			handle := readinessHandle(t)
			iface := &mockPcapInterface{name: "cancelled", handle: handle}
			buffer := NewPacketBuffer(ctx, 1)
			defer buffer.Close()
			cancel()
			handle.Close()
			var handleMu sync.Mutex
			// Shutdown won before the reader started. Metadata/filter calls on
			// this closed handle would race with Close or crash inside libpcap.
			if prepared {
				captureFromPreparedHandle(ctx, iface, handle, buffer, nil, nil, nil, &handleMu)
			} else {
				captureFromInterface(ctx, iface, "udp", buffer, nil, nil, nil, &handleMu)
			}
		})
	}
}

type signalledCaptureInterface struct {
	pcaptypes.PcapInterface
	opened chan struct{}
}

func (i *signalledCaptureInterface) SetHandle() error {
	err := i.PcapInterface.SetHandle()
	close(i.opened)
	return err
}

func TestOrdinaryCaptureEntryPointsGateAndRollBackEverySource(t *testing.T) {
	for _, entry := range []string{"legacy-buffer", "checked-buffer", "checked-owned-buffer"} {
		t.Run(entry, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			buffer := NewPacketBuffer(ctx, 8)
			defer buffer.Close()
			handle := readinessHandle(t)
			pending := &pendingCaptureInterface{entered: make(chan struct{}), release: make(chan struct{})}
			var release sync.Once
			defer release.Do(func() { close(pending.release) })
			peer := &signalledCaptureInterface{PcapInterface: &mockPcapInterface{name: "prepared", handle: handle}, opened: make(chan struct{})}
			ifaces := []pcaptypes.PcapInterface{peer, pending}
			done := make(chan error, 1)
			var processed atomic.Bool
			go func() {
				switch entry {
				case "legacy-buffer":
					InitWithBuffer(ctx, ifaces, "udp", buffer, nil, nil)
					done <- nil
				case "checked-buffer":
					done <- InitWithBufferChecked(ctx, ifaces, "udp", buffer, nil, nil)
				case "checked-owned-buffer":
					done <- InitWithContextAndTelemetryChecked(ctx, ifaces, "udp", func(<-chan PacketInfo, *TCPAssembler) { processed.Store(true) }, nil, nil, nil)
				}
			}()
			<-pending.entered
			<-peer.opened
			select {
			case err := <-done:
				t.Fatalf("capture returned before every source completed setup: %v", err)
			case packet := <-buffer.Receive():
				t.Fatalf("partial capture generation admitted a packet: %s", packet.Interface)
			case <-time.After(30 * time.Millisecond):
			}
			release.Do(func() { close(pending.release) })
			err := <-done
			if entry != "legacy-buffer" {
				require.ErrorContains(t, err, "open interface")
			}
			require.False(t, processed.Load(), "processors must not start after source setup fails")
			require.ErrorIs(t, handle.SetBPFFilter("udp"), io.EOF, "rollback must close a previously opened source")
			require.False(t, buffer.IsClosed(), "startup failure retains external buffer ownership")
			select {
			case packet := <-buffer.Receive():
				t.Fatalf("failed generation admitted a packet: %s", packet.Interface)
			default:
			}
		})
	}
}

func TestCheckedCaptureRejectsSourceAndFilterFailures(t *testing.T) {
	for _, test := range []struct {
		name   string
		filter string
		cause  error
		iface  func(*testing.T) pcaptypes.PcapInterface
	}{
		{name: "no-source"},
		{name: "nil-source", iface: func(*testing.T) pcaptypes.PcapInterface { return nil }},
		{name: "open-failure", cause: os.ErrPermission, iface: func(*testing.T) pcaptypes.PcapInterface {
			return &mockPcapInterface{name: "failed", setError: os.ErrPermission}
		}},
		{name: "handle-failure", cause: os.ErrInvalid, iface: func(t *testing.T) pcaptypes.PcapInterface {
			return &mockPcapInterface{name: "failed", handle: readinessHandle(t), handleError: os.ErrInvalid}
		}},
		{name: "filter-failure", filter: "SECRET invalid (", iface: func(t *testing.T) pcaptypes.PcapInterface {
			return &mockPcapInterface{name: "failed", handle: readinessHandle(t)}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			buffer := NewPacketBuffer(t.Context(), 8)
			defer buffer.Close()
			var ifaces []pcaptypes.PcapInterface
			if test.iface != nil {
				ifaces = []pcaptypes.PcapInterface{test.iface(t)}
			}
			err := InitWithBufferChecked(t.Context(), ifaces, test.filter, buffer, nil, nil)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "SECRET", "startup diagnostics must not echo selectors")
			if test.cause != nil {
				require.ErrorIs(t, err, test.cause)
				require.Contains(t, err.Error(), "failed", "source identity must identify the local setup failure")
			}
		})
	}
}

func TestOrdinaryCaptureReadsEveryOfflineSourceThroughEOF(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var ifaces []pcaptypes.PcapInterface
	for _, count := range []int{3, 40} {
		file := createTestPcapFile(t, count)
		t.Cleanup(func() {
			require.NoError(t, file.Close())
			require.NoError(t, os.Remove(file.Name()))
		})
		ifaces = append(ifaces, pcaptypes.CreateOfflineInterface(file))
	}
	count := 0
	err := InitWithContextAndTelemetryChecked(ctx, ifaces, "udp", func(packets <-chan PacketInfo, _ *TCPAssembler) {
		for range packets {
			count++
		}
	}, nil, nil, nil)
	require.NoError(t, err)
	require.Equal(t, 43, count, "EOF on one source must not cancel another input")
}

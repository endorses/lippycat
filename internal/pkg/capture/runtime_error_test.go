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
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
)

type runtimeOfflineInterface struct{ *mockPcapInterface }

func (*runtimeOfflineInterface) IsOffline() bool { return true }

func runtimeFileSource(t *testing.T, truncated, offline bool) pcaptypes.PcapInterface {
	t.Helper()
	file := createTestPcapFile(t, 1)
	path := file.Name()
	require.NoError(t, file.Close())
	t.Cleanup(func() { require.NoError(t, os.Remove(path)) })
	if truncated {
		require.NoError(t, os.Truncate(path, 24+16+1))
	}
	handle, err := pcap.OpenOffline(path)
	require.NoError(t, err)
	t.Cleanup(handle.Close)
	source := &mockPcapInterface{name: path, handle: handle}
	if offline {
		return &runtimeOfflineInterface{source}
	}
	return source
}

func TestCheckedCapturePreservesRuntimeResultAfterReadiness(t *testing.T) {
	for _, tc := range []struct {
		name               string
		truncated, offline bool
		fault              bool
	}{{"clean offline EOF", false, true, false}, {"unexpected live EOF", false, false, true}, {"truncated offline record", true, true, true}, {"truncated live record", true, false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			buffer := NewPacketBuffer(context.Background(), 8)
			defer buffer.Close()
			var ready atomic.Bool
			var readyCalls, failures atomic.Int32
			var callback error
			source := runtimeFileSource(t, tc.truncated, tc.offline)
			result := InitWithBufferReadyChecked(context.Background(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { require.NoError(t, err); readyCalls.Add(1); ready.Store(true) }, CaptureOptions{OnRuntimeError: func(err error) {
				if !ready.Load() {
					t.Error("runtime error preceded readiness")
				}
				failures.Add(1)
				callback = err
			}})
			require.Equal(t, int32(1), readyCalls.Load())
			require.False(t, buffer.IsClosed(), "external source owner retains buffer")
			if !tc.fault {
				require.NoError(t, result)
				require.Zero(t, failures.Load())
				return
			}
			require.Error(t, result)
			require.Equal(t, int32(1), failures.Load())
			require.Same(t, callback, result)
			var typed *RuntimeError
			require.ErrorAs(t, result, &typed)
			require.Equal(t, source.Name(), typed.Source)
			if !tc.truncated {
				require.ErrorIs(t, result, io.EOF)
			} else {
				require.NotErrorIs(t, result, io.EOF)
			}
			_, err := source.Handle()
			require.NoError(t, err)
			handle, _ := source.Handle()
			_, _, err = handle.ReadPacketData()
			require.ErrorIs(t, err, io.EOF, "checked return joins handle cleanup")
		})
	}
}

type scriptedPacketReader struct {
	read func() (gopacket.Packet, error)
}

func (r scriptedPacketReader) NextPacket() (gopacket.Packet, error) { return r.read() }

func TestCheckedReaderRetriesOnlyTransientAndPreservesSafeCause(t *testing.T) {
	packet := gopacket.NewPacket([]byte{1}, gopacket.LayerTypePayload, gopacket.Default)
	var calls int
	cause := errors.New("SECRET_BACKEND_SELECTOR")
	reader := scriptedPacketReader{read: func() (gopacket.Packet, error) {
		calls++
		switch calls {
		case 1:
			return nil, pcap.NextErrorTimeoutExpired
		case 2:
			return packet, nil
		default:
			return nil, cause
		}
	}}
	got, err := nextCapturePacket(context.Background(), reader, "source", false)
	require.NoError(t, err)
	require.Same(t, packet, got)
	require.Equal(t, 2, calls)
	_, err = nextCapturePacket(context.Background(), reader, "source", false)
	require.ErrorIs(t, err, cause)
	require.NotContains(t, err.Error(), "SECRET")
	require.Equal(t, 3, calls, "permanent error must not be silently retried")
}

func TestCheckedReaderCancellationDoesNotInventRuntimeFault(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	entered, release := make(chan struct{}), make(chan struct{})
	reader := scriptedPacketReader{read: func() (gopacket.Packet, error) { close(entered); <-release; return nil, io.EOF }}
	done := make(chan error, 1)
	go func() { _, err := nextCapturePacket(ctx, reader, "source", false); done <- err }()
	<-entered
	cancel()
	select {
	case <-done:
		t.Fatal("returned before in-flight reader joined")
	default:
	}
	close(release)
	require.NoError(t, <-done)
}

func TestPreparedReaderReportsFaultBeforeStatsAndHandleCleanup(t *testing.T) {
	handle := readinessHandle(t)
	source := &mockPcapInterface{name: "source", handle: handle}
	buffer := NewPacketBuffer(context.Background(), 1)
	defer buffer.Close()
	cause := errors.New("read failed")
	var callback error
	var callbackUnlocked bool
	var handleMu sync.Mutex
	reader := scriptedPacketReader{read: func() (gopacket.Packet, error) { return nil, cause }}
	v6 := NewIPv6Defragmenter()
	defer v6.Close()
	err := captureFromPreparedReader(context.Background(), source, handle, buffer, NewIPv4Defragmenter(), v6, newTelemetryCollector(nil), &handleMu, reader, CaptureOptions{OnRuntimeError: func(err error) {
		callback = err
		callbackUnlocked = handleMu.TryLock()
		if callbackUnlocked {
			handleMu.Unlock()
		}
	}})
	require.Same(t, callback, err)
	require.True(t, callbackUnlocked, "callback cannot hold handle lock")
	require.ErrorIs(t, err, cause)
	require.False(t, buffer.IsClosed())
}

func TestRuntimeCaptureFailureCancelsMixedSourcesAndNotifiesOnce(t *testing.T) {
	sourceA := runtimeFileSource(t, true, true)
	sourceB := runtimeFileSource(t, true, false)
	buffer := NewPacketBuffer(context.Background(), 8)
	defer buffer.Close()
	var count atomic.Int32
	var first error
	err := InitWithBufferReadyChecked(context.Background(), []pcaptypes.PcapInterface{sourceA, sourceB}, "", buffer, func(_ []layers.LinkType, err error) { require.NoError(t, err) }, CaptureOptions{OnRuntimeError: func(err error) { first = err; count.Add(1) }})
	require.Error(t, err)
	require.Same(t, first, err)
	require.Equal(t, int32(1), count.Load())
	for _, source := range []pcaptypes.PcapInterface{sourceA, sourceB} {
		handle, err := source.Handle()
		require.NoError(t, err)
		_, _, err = handle.ReadPacketData()
		require.ErrorIs(t, err, io.EOF)
	}
}

func TestSignalCaptureCheckedReturnsStartupFailure(t *testing.T) {
	cause := errors.New("setup failed")
	source := &mockPcapInterface{name: "source", setError: cause}
	var processed atomic.Bool
	err := RunWithSignalHandlerChecked([]pcaptypes.PcapInterface{source}, "", func(<-chan PacketInfo) { processed.Store(true) })
	require.ErrorIs(t, err, cause)
	require.False(t, processed.Load())
}

func TestRuntimeFailureCallbackPrecedesCleanupAndRetainsFirstCause(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	source := runtimeFileSource(t, true, false)
	buffer := NewPacketBuffer(context.Background(), 8)
	defer buffer.Close()
	closeEntered, closeRelease := make(chan struct{}), make(chan struct{})
	var release sync.Once
	defer release.Do(func() { close(closeRelease) })
	cleanupCause := errors.New("SECRET_CLOSE_FAILURE")
	var generationCtx context.Context
	installer := testFilterInstaller{prepare: func(inner context.Context, _ *pcap.Handle, _, _ string) (PreparedFilter, error) {
		generationCtx = inner
		return &testPreparedFilter{activate: func() error { return nil }, close: func() error { close(closeEntered); <-closeRelease; return cleanupCause }}, nil
	}}
	ready := make(chan error, 1)
	notified := make(chan error, 1)
	done := make(chan error, 1)
	go func() {
		done <- InitWithBufferReadyChecked(ctx, []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { ready <- err }, CaptureOptions{FilterInstaller: installer, OnRuntimeError: func(err error) {
			if generationCtx.Err() != nil {
				t.Error("generation canceled before fault notification")
			}
			notified <- err
			cancel()
		}})
	}()
	require.NoError(t, <-ready)
	var first error
	select {
	case first = <-notified:
	case <-time.After(time.Second):
		t.Fatal("runtime notification missing")
	}
	select {
	case <-closeEntered:
	case <-time.After(time.Second):
		t.Fatal("cleanup did not start")
	}
	select {
	case <-done:
		t.Fatal("capture returned before cleanup joined")
	default:
	}
	release.Do(func() { close(closeRelease) })
	result := <-done
	require.Same(t, first, result)
	require.NotErrorIs(t, result, cleanupCause, "secondary cleanup failure cannot replace original read failure")
	require.False(t, buffer.IsClosed())
}

func TestCheckedCaptureCancellationAfterReadinessIsNotRuntimeFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	source := runtimeFileSource(t, false, false)
	buffer := NewPacketBuffer(context.Background(), 8)
	defer buffer.Close()
	var failures atomic.Int32
	var readyCalls int
	result := InitWithBufferReadyChecked(ctx, []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { require.NoError(t, err); readyCalls++; cancel() }, CaptureOptions{OnRuntimeError: func(error) { failures.Add(1) }})
	require.NoError(t, result)
	require.Equal(t, 1, readyCalls)
	require.Zero(t, failures.Load())
	handle, err := source.Handle()
	require.NoError(t, err)
	_, _, err = handle.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}

func TestSignalCaptureCheckedReturnsRuntimeFailure(t *testing.T) {
	source := runtimeFileSource(t, true, true)
	var first error
	result := RunWithSignalHandlerChecked([]pcaptypes.PcapInterface{source}, "", func(packets <-chan PacketInfo) {
		for range packets {
		}
	}, CaptureOptions{OnRuntimeError: func(err error) { first = err }})
	require.Error(t, result)
	require.Same(t, first, result)
	var failure *RuntimeError
	require.ErrorAs(t, result, &failure)
}

type activationOfflineRuntimeSource struct {
	pcaptypes.PcapInterface
	offline atomic.Bool
}

func (s *activationOfflineRuntimeSource) IsOffline() bool { return s.offline.Load() }

func TestCheckedCaptureReturnsPostActivationCleanupFailure(t *testing.T) {
	// The synthetic socket-admission source declares the real offline backend
	// only after Activate, so its EOF is normal and cleanup is the first fault.
	source := &activationOfflineRuntimeSource{PcapInterface: runtimeFileSource(t, false, false)}
	cause := errors.New("SECRET_BACKEND_CLOSE")
	installer := testFilterInstaller{prepare: func(context.Context, *pcap.Handle, string, string) (PreparedFilter, error) {
		return &testPreparedFilter{activate: func() error { source.offline.Store(true); return nil }, close: func() error { return cause }}, nil
	}}
	buffer := NewPacketBuffer(context.Background(), 8)
	defer buffer.Close()
	var callback error
	var ready bool
	result := InitWithBufferReadyChecked(context.Background(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { require.NoError(t, err); ready = true }, CaptureOptions{FilterInstaller: installer, OnRuntimeError: func(err error) {
		if !ready {
			t.Error("cleanup notification preceded readiness")
		}
		callback = err
	}})
	require.Same(t, callback, result)
	require.ErrorIs(t, result, cause)
	require.NotContains(t, result.Error(), "SECRET_BACKEND_CLOSE")
	var failure *RuntimeError
	require.ErrorAs(t, result, &failure)
	require.Equal(t, "close socket admission", failure.Operation)
	require.False(t, buffer.IsClosed())
}

func TestCheckedReaderPreservesPermanentErrorRacingCancellation(t *testing.T) {
	for _, cause := range []error{pcap.NextErrorReadError, io.ErrUnexpectedEOF, errors.New("SECRET_PERMANENT_BACKEND"), errors.Join(io.ErrUnexpectedEOF, context.Canceled)} {
		t.Run(cause.Error(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reader := scriptedPacketReader{read: func() (gopacket.Packet, error) { cancel(); return nil, cause }}
			packet, result := nextCapturePacket(ctx, reader, "source", true)
			require.Nil(t, packet)
			require.ErrorIs(t, result, cause)
			require.NotContains(t, result.Error(), "SECRET_PERMANENT_BACKEND")
		})
	}
}

func TestCheckedReaderIgnoresOnlyCancellationReadOutcomes(t *testing.T) {
	for _, cause := range []error{io.EOF, io.ErrClosedPipe, os.ErrClosed, pcap.NextErrorTimeoutExpired, context.Canceled} {
		ctx, cancel := context.WithCancel(context.Background())
		reader := scriptedPacketReader{read: func() (gopacket.Packet, error) { cancel(); return nil, cause }}
		packet, result := nextCapturePacket(ctx, reader, "source", false)
		require.Nil(t, packet)
		require.NoError(t, result)
		cancel()
	}
}

func TestCheckedReaderNeverRetriesOrCompletesMixedPermanentCauses(t *testing.T) {
	for _, cause := range []error{errors.Join(pcap.NextErrorReadError, pcap.NextErrorTimeoutExpired), errors.Join(io.EOF, io.ErrUnexpectedEOF)} {
		for _, canceled := range []bool{false, true} {
			ctx, cancel := context.WithCancel(context.Background())
			var calls int
			reader := scriptedPacketReader{read: func() (gopacket.Packet, error) {
				calls++
				if canceled {
					cancel()
				}
				if calls == 1 {
					return nil, cause
				}
				return nil, io.EOF
			}}
			_, result := nextCapturePacket(ctx, reader, "source", true)
			require.ErrorIs(t, result, cause)
			require.Equal(t, 1, calls, "a permanent joined cause must not be retried or treated as clean EOF")
			cancel()
		}
	}
}

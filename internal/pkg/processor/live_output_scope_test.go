//go:build processor || tap || all

package processor

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

// A pipe-backed libpcap reader keeps the live source open until the test has
// observed actual output. It supplies distinct physical interface identities
// without requiring privileged capture or claiming finite replay semantics.
type liveOutputScopeInterface struct {
	name   string
	reader *os.File
	handle *pcap.Handle
}

func (i *liveOutputScopeInterface) Name() string                { return i.name }
func (f *liveOutputScopeInterface) SetCaptureFileHandle() error { return f.SetHandle() }

func (i *liveOutputScopeInterface) SetHandle() error {
	var err error
	i.handle, err = pcap.OpenOfflineFile(i.reader)
	return err
}
func (i *liveOutputScopeInterface) Handle() (*pcap.Handle, error) { return i.handle, nil }

func TestProcessorStartProjectsLiveScopedCallOutputsWithoutMergingDomains(t *testing.T) {
	const callID = "negotiation-selected-call"
	raw := liTestSIPFrame(t, []byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: "+callID+"\r\nFrom: <sip:a@example.test>;tag=from\r\nTo: <sip:b@example.test>;tag=to\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"), false)
	at := time.Now().Truncate(time.Microsecond)
	var devices []pcaptypes.PcapInterface
	var streams []*pcapgo.Writer
	var closeInputs []func() error
	for _, name := range []string{"scope-a", "scope-b"} {
		reader, writer, err := os.Pipe()
		require.NoError(t, err)
		closeInput := sync.OnceValue(writer.Close)
		closeInputs = append(closeInputs, closeInput)
		t.Cleanup(func() {
			require.NoError(t, closeInput())
			if err := reader.Close(); err != nil && !errors.Is(err, syscall.EBADF) && !errors.Is(err, os.ErrClosed) {
				t.Errorf("close transferred capture reader: %v", err)
			}
		})
		stream := pcapgo.NewWriter(writer)
		require.NoError(t, stream.WriteFileHeader(65535, layers.LinkTypeEthernet))
		streams = append(streams, stream)
		devices = append(devices, &liveOutputScopeInterface{name: name, reader: reader})
	}
	ready := make(chan struct{})
	local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "live-output", ProtocolMode: "voip", BufferSize: 16, BatchBuffer: 4, BatchSize: 1,
		CaptureInterfaces: func() []pcaptypes.PcapInterface { close(ready); return devices },
	})
	nativeConfig := voipprocessor.DefaultConfig()
	nativeConfig.LiveCorrelationIsolation = true
	adapter := voipprocessor.NewSourceAdapter(voipprocessor.New(nativeConfig))
	local.SetVoIPProcessor(adapter)
	cfg := DefaultPcapWriterConfig()
	cfg.Enabled, cfg.OutputDir = true, t.TempDir()
	completed := make(chan CallMetadata, 2)
	cfg.OnCallComplete = func(meta CallMetadata) { completed <- meta }
	p, err := newTestProcessor(t, Config{ProcessorID: "live-output", ListenAddr: "127.0.0.1:0", PcapWriterConfig: cfg})
	require.NoError(t, err)
	p.SetPacketSource(local)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- p.Start(ctx) }()
	// Register after the Processor cleanup so failure also releases blocked
	// native reads before Shutdown tries to join them.
	t.Cleanup(func() {
		cancel()
		for _, closeInput := range closeInputs {
			require.NoError(t, closeInput())
		}
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Error("live processor did not join")
		}
	})
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("processor did not activate local capture")
	}
	for _, stream := range streams {
		require.NoError(t, stream.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}, raw))
	}
	var keys, paths []string
	require.Eventually(t, func() bool {
		keys, paths = nil, nil
		writer := p.sessionOutputManager.writer
		writer.mu.RLock()
		defer writer.mu.RUnlock()
		for key, call := range writer.writers {
			call.mu.Lock()
			if call.sipPacketCount == 1 {
				keys, paths = append(keys, key), append(paths, call.sipFilePath)
			}
			call.mu.Unlock()
		}
		return len(keys) == 2
	}, 5*time.Second, time.Millisecond, "both live physical domains must write their actual SIP packet")
	require.Nil(t, cfg.CallIDDisplay, "startup projection must not mutate caller configuration")
	require.NotEqual(t, keys[0], keys[1])
	require.NotEqual(t, paths[0], paths[1], "exclusive collision handling must preserve both domains")
	for index, key := range keys {
		scope, original, ok := splitScopedCallKey(key)
		require.True(t, ok)
		_, live := splitLiveCallScope(scope)
		require.True(t, live)
		require.Equal(t, callID, original)
		require.Contains(t, filepath.Base(paths[index]), callID)
		require.NotContains(t, filepath.Base(paths[index]), scopedCallPrefix)
		_, err := p.sessionOutputManager.writer.FinalizeCall(key, CallFinalizationProtocolComplete)
		require.NoError(t, err)
		select {
		case metadata := <-completed:
			require.Equal(t, callID, metadata.CallID, "completion receives the original display identity")
		case <-time.After(5 * time.Second):
			t.Fatal("call completion callback did not run")
		}
		file, err := os.Open(paths[index])
		require.NoError(t, err)
		reader, err := pcapgo.NewReader(file)
		require.NoError(t, err)
		got, ci, err := reader.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, raw, got)
		require.True(t, at.Equal(ci.Timestamp))
		_, _, err = reader.ReadPacketData()
		require.ErrorIs(t, err, io.EOF)
		require.NoError(t, file.Close())
	}
}

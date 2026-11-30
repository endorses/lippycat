//go:build tui || all

package tui

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/internal/pkg/pcap"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/endorses/lippycat/internal/pkg/tui/store"
	"github.com/stretchr/testify/require"
)

type blockedClosingWriter struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *blockedClosingWriter) WritePacket(components.PacketDisplay) error {
	return errors.New("missing physical timestamp")
}
func (w *blockedClosingWriter) Close() error {
	w.once.Do(func() { close(w.started) })
	<-w.release
	return errors.New("missing physical timestamp")
}
func (w *blockedClosingWriter) PacketCount() int { return 1 }
func (w *blockedClosingWriter) FilePath() string { return "blocked.pcap" }

func TestStreamingFailureRetainsJoiningOwnerAcrossModelCopies(t *testing.T) {
	original := markedPacketModel(t)
	current := original
	writer := &blockedClosingWriter{started: make(chan struct{}), release: make(chan struct{})}
	current.activeWriter, current.savePath = writer, "blocked.pcap"
	current.uiState.StreamingSave = true
	current.writeStreamingPacket(residentFilePacket())
	<-writer.started
	require.Nil(t, current.activeWriter)
	require.True(t, original.streamingSaves.retiring(), "the original model retains the closing writer")
	require.True(t, current.exportRunning())
	path := filepath.Join(t.TempDir(), "existing.pcap")
	require.NoError(t, os.WriteFile(path, []byte("original"), 0600))
	for _, result := range []SaveCompleteMsg{
		runMarkedSave(t, current.startStreamingSave(path)),
		runMarkedSave(t, current.startOneShotSave(path)),
	} {
		require.Error(t, result.Error)
	}
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "original", string(content))
	shutdown := make(chan struct{})
	go func() { original.Shutdown(); close(shutdown) }()
	select {
	case <-shutdown:
		t.Fatal("Shutdown returned before the retiring writer completed")
	case <-time.After(20 * time.Millisecond):
	}
	close(writer.release)
	<-shutdown
	require.False(t, current.streamingSaves.retiring())
	require.Error(t, runMarkedSave(t, current.startStreamingSave(path)).Error, "shutdown fences new writers")
}

func TestStreamingStopStartsCleanupBeforeCompletionCommandRuns(t *testing.T) {
	m := markedPacketModel(t)
	writer := &blockedClosingWriter{started: make(chan struct{}), release: make(chan struct{})}
	m.activeWriter, m.savePath = writer, "blocked.pcap"
	cmd := m.stopStreamingSave()
	<-writer.started // Abandoning cmd does not abandon Close.
	require.True(t, m.streamingSaves.retiring())
	close(writer.release)
	result := runMarkedSave(t, cmd)
	require.ErrorContains(t, result.Error, "missing physical timestamp")
	require.Equal(t, uint64(0), result.PacketsSaved)
	require.False(t, m.streamingSaves.retiring())
}

func TestStreamingFeederFailureIsDeliveredAndJoined(t *testing.T) {
	m := markedPacketModel(t)
	writer := &blockedClosingWriter{started: make(chan struct{}), release: make(chan struct{})}
	state, err := m.streamingSaves.start("blocked.pcap", func() (pcap.PcapWriter, error) { return writer, nil })
	require.NoError(t, err)
	m.activeWriter, m.savePath = writer, state.path
	m.uiState.StreamingSave = true
	go state.feed([]components.PacketDisplay{residentFilePacket()})
	msg, ok := state.waitFailure().(streamingSaveFailedMsg)
	require.True(t, ok)
	<-writer.started
	m.uiState.Tabs.SetActive(3)
	m.uiState.SettingsView = components.NewSettingsView("any", 100, false, "", "")
	m.uiState.SettingsView.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.uiState.SettingsView.Update(tea.KeyMsg{Type: tea.KeyEnter})
	require.True(t, m.uiState.SettingsView.IsEditingInterface())
	updated, _ := m.Update(msg)
	m = updated.(Model)
	require.True(t, m.uiState.SettingsView.IsEditingInterface())
	require.Nil(t, m.activeWriter, "a snapshot failure reaches the UI without another arriving packet")
	require.Contains(t, m.uiState.Toast.View(), "Recording stopped")
	require.True(t, m.streamingSaves.retiring())
	close(writer.release)
	require.Error(t, state.join())
	select {
	case <-state.feederDone:
	default:
		t.Fatal("joining state did not join the retained-packet feeder")
	}
}

func TestDelayedStreamingStopCannotHideNewRecording(t *testing.T) {
	m := markedPacketModel(t)
	m.packetStore = store.NewPacketStore(5)
	m.packetStore.AddPacket(residentFilePacket())
	m.startStreamingSave(filepath.Join(t.TempDir(), "first.pcap"))
	require.Eventually(t, func() bool { return m.activeWriter.PacketCount() == 1 }, time.Second, time.Millisecond)
	old := runMarkedSave(t, m.stopStreamingSave())
	require.NoError(t, old.Error)
	m.activeWriter = nil // The ordinary keyboard stop clears the visible writer.
	m.startStreamingSave(filepath.Join(t.TempDir(), "second.pcap"))
	current := m.activeWriter
	require.NotNil(t, current)
	require.Contains(t, m.uiState.Header.View(), "REC")
	m, _ = m.handleSaveCompleteMsg(old)
	require.Same(t, current, m.activeWriter)
	require.Contains(t, m.uiState.Header.View(), "REC")
	require.True(t, m.uiState.StreamingSave)
	require.NoError(t, m.closeStreamingSaves())
}

func TestCompletedStreamingFailureDoesNotBlockOfflineOpen(t *testing.T) {
	m, open := offlineLifecycleModel(t)
	writer := &blockedClosingWriter{started: make(chan struct{}), release: make(chan struct{})}
	m.activeWriter, m.savePath = writer, "blocked.pcap"
	m.writeStreamingPacket(residentFilePacket())
	<-writer.started
	state := m.streamingSaves.current()
	close(writer.release)
	require.Error(t, state.join())
	require.Same(t, state, m.streamingSaves.current(), "completed identity remains available to reject stale messages")
	m, cmd := m.openOffline(open)
	result := offlineWorker(t, cmd)().(offlineOpenCompleteMsg)
	require.NoError(t, result.err, "a completed save failure must not become a permanent mode-open failure")
	m, cleanup := m.completeOffline(result)
	require.NotNil(t, m.offlineSession)
	if cleanup != nil {
		cleanup()
	}
}

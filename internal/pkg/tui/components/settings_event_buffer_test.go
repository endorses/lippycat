//go:build tui || all

package components

import (
	"path/filepath"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestSettingsEventBufferMouseEditing(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	for _, mode := range []CaptureMode{CaptureModeLive, CaptureModeRemote} {
		s := NewSettingsView("any", 10000, false, "", "")
		s.SetCaptureMode(mode)
		s.SetSize(160, 50)
		point := settingsInputPoint(t, &s, "Event Buffer Size:")
		point.Y += 5
		s.Update(point)
		s.Update(point)
		require.True(t, s.IsEditing())
		s.Update(tea.KeyMsg{Type: tea.KeyCtrlU})
		s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("123")})
		cmd := s.Update(tea.KeyMsg{Type: tea.KeyEnter})
		require.NotNil(t, cmd)
		require.Equal(t, UpdateEventBufferSizeMsg{Size: 123}, cmd())
		require.Equal(t, 10000, s.GetBufferSize())
		require.Equal(t, 123, s.GetEventBufferSize())
	}
}

func TestSettingsEventBufferVisibleOnShortTerminal(t *testing.T) {
	for _, mode := range []CaptureMode{CaptureModeLive, CaptureModeRemote} {
		s := NewSettingsView("any", 10000, false, "", "")
		s.SetCaptureMode(mode)
		s.SetSize(100, 12)
		field := 4
		if mode == CaptureModeRemote {
			field = 3
		}
		for range field {
			s.Update(tea.KeyMsg{Type: tea.KeyDown})
		}
		require.Contains(t, s.View(), "Event Buffer Size:")
		s.Update(tea.KeyMsg{Type: tea.KeyEnter})
		require.True(t, s.IsEditing())
		require.Contains(t, s.View(), "Event Buffer Size:")
	}
}

func TestSettingsEventBufferSurvivesFormRebuilds(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.SetConfigFile(filepath.Join(t.TempDir(), "config.yaml"))
	s := NewSettingsView("any", 10000, false, "", "")
	s.currentMode.SetEventBufferSize(123)
	s.SetCaptureMode(CaptureModeRemote)
	s.SetNodesFile("nodes.yaml")
	require.Equal(t, 123, s.GetEventBufferSize())
	s.Update(FileSelectedMsg{Paths: []string{"other-nodes.yaml"}})
	require.Equal(t, 123, s.GetEventBufferSize())
	s.InstallCaptureConfiguration(RestartCaptureMsg{Mode: CaptureModeOffline, BufferSize: 567})
	require.Equal(t, 123, s.GetEventBufferSize())
	s.InstallCaptureConfiguration(RestartCaptureMsg{Mode: CaptureModeRemote, BufferSize: 567, EventBufferSize: 999})
	require.Equal(t, 999, s.GetEventBufferSize())
	s.SaveBufferSize()
	require.Equal(t, 567, viper.GetInt("watch.buffer_size"))
	require.Equal(t, 999, viper.GetInt("watch.event_buffer_size"))
}
